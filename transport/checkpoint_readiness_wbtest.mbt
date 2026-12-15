///|
async test "checkpoint health and direct checks wait for a durable policy at the target" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"allow", }
    let revoke : PolicySnapshot = { revision: 3UL, payload: b"deny", }
    CheckpointStore::initialize(dir, first).close()
    let mut calls = 0
    with_checkpoint_server(
      dir,
      data => {
        let decision = build_checkpoint_decision(data)
        @authz.Service::new(
          _ => {
            calls += 1
            decision
          },
          allowed_headers=[],
          identity_headers=[],
        )
      },
      live => {
        with_async_channel(live.server, (channel, _) => {
          let request = request_prefix + b"a"
          let waiting : async () -> Unit = () => {
            assert_health_state(channel, b"\x08\x02")
            assert_eq(channel.unary(check_path, request).grpc_status, 14)
            assert_eq(calls, 0)
          }
          waiting()
          assert_true(live.apply({ ..first, revision: 2UL, }) is Applied)
          waiting()
          let invalid = { ..revoke, payload: b"bad", }
          assert_true(
            checkpoint_operation_fails(() => ignore(live.apply(invalid))),
          )
          let pending = dir + "/policy.pending"
          @fs.mkdir(pending)
          assert_true(
            checkpoint_operation_fails(() => ignore(live.apply(revoke))),
          )
          @fs.rmdir(pending)
          waiting()
          guard live.revision_readiness() is Some(before) else {
            fail("missing snapshot")
          }
          assert_eq(before.installed, 2UL)
          assert_eq(before.minimum, 3UL)
          assert_false(before.ready)
          assert_true(live.apply(revoke) is Applied)
          assert_health_state(channel, b"\x08\x01")
          assert_eq(
            channel.unary(check_path, request).one(),
            versioned_deny_reply,
          )
          assert_eq(calls, 1)
          assert_false(before.ready)
          assert_eq(
            read_committed_checkpoint(dir + "/policy.snapshot").identity(),
            revoke.identity(),
          )
        })
      },
      requirement=MinimumRevision(1UL),
      ready_at_revision=3UL,
    )
  })
}

///|
async test "an async writer waiting for the lock must satisfy the latest target at commit" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"allow", }
    CheckpointStore::initialize(dir, first).close()
    with_checkpoint_async_server(
      dir,
      data => {
        let decision = build_checkpoint_decision(data)
        @authz.AsyncService::new(_ => decision, allowed_headers=[], identity_headers=[])
      },
      live => {
        with_async_channel(live.server, (channel, _) => {
          let request = request_prefix + b"a"
          assert_health_state(channel, b"\x08\x01")
          assert_eq(
            channel.unary(check_path, request).one(),
            versioned_allow_reply,
          )
          live.raise_ready_revision(2UL)
          let entered = @async.Semaphore(1, initial_value=0)
          @async.with_task_group(group => {
            live.store.mutex.acquire()
            let writer = group.spawn(() => {
              entered.release()
              live.apply({ ..first, revision: 2UL, })
            })
            entered.acquire()
            let waiting = live.update_metrics().queued
            live.raise_ready_revision(3UL)
            live.store.mutex.release()
            assert_eq(waiting, 1UL)
            assert_true(writer.wait() is Applied)
          })
          assert_health_state(channel, b"\x08\x02")
          assert_eq(channel.unary(check_path, request).grpc_status, 14)
          live.raise_ready_revision(3UL)
          let lower = Ok(live.raise_ready_revision(2UL)) catch {
            err => Err(err)
          }
          assert_true(lower is Err(ReadyRevisionRegression(3UL)))
          assert_eq(channel.unary(check_path, request).grpc_status, 14)
          assert_true(
            live.apply({ revision: 4UL, payload: b"deny", }) is Applied,
          )
          assert_health_state(channel, b"\x08\x01")
          assert_eq(
            channel.unary(check_path, request).one(),
            versioned_deny_reply,
          )
        })
      },
      ready_at_revision=1UL,
    )
  })
}

///|
async test "a raised target blocks new checks while an admitted async check finishes" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"allow", }
    CheckpointStore::initialize(dir, first).close()
    let entered = @async.Semaphore(1, initial_value=0)
    let release = @async.Semaphore(1, initial_value=0)
    with_checkpoint_async_server(
      dir,
      data => {
        let decision = build_checkpoint_decision(data)
        @authz.AsyncService::new(
          _ => {
            if data == b"allow" {
              entered.release()
              release.acquire()
            }
            decision
          },
          allowed_headers=[],
          identity_headers=[],
        )
      },
      live => {
        with_async_channel(live.server, (channel, _) => {
          let request = request_prefix + b"a"
          @async.with_task_group(group => {
            let admitted = group.spawn(() => channel.unary(check_path, request))
            entered.acquire()
            live.raise_ready_revision(2UL)
            assert_eq(channel.unary(check_path, request).grpc_status, 14)
            assert_true(
              live.apply({ revision: 2UL, payload: b"deny", }) is Applied,
            )
            assert_eq(
              channel.unary(check_path, request).one(),
              versioned_deny_reply,
            )
            release.release()
            assert_eq(admitted.wait().one(), versioned_allow_reply)
            assert_eq(live.discarded_results(), None)
            assert_eq(live.revision_readiness().unwrap().rejected_behind, 1UL)
          })
        })
      },
      ready_at_revision=1UL,
      policy_timeout_ms=5000,
      max_in_flight=2,
    )
  })
}

///|
async test "revision readiness compares the full UInt64 range and never reopens a drained writer" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 0UL, payload: b"deny", }
    CheckpointStore::initialize(dir, first).close()
    with_checkpoint_server(
      dir,
      _ => {
        @authz.Service::new(_ => Deny(403), allowed_headers=[], identity_headers=[])
      },
      live => {
        assert_true(live.revision_readiness() is Some({ ready: true, .. }))
        live.raise_ready_revision(18446744073709551615UL)
        assert_true(
          live.apply({ ..first, revision: 18446744073709551614UL, }) is Applied,
        )
        assert_true(live.revision_readiness() is Some({ ready: false, .. }))
        assert_true(live.drain_updates())
        let result = Ok(
          live.apply({ ..first, revision: 18446744073709551615UL, }),
        ) catch {
          err => Err(err)
        }
        assert_true(result is Err(UpdatesDraining))
        assert_true(live.revision_readiness() is Some({ ready: false, .. }))
      },
      ready_at_revision=0UL,
    )
  })
}

///|
async test "startup requirements still apply and automatic readiness cannot replace a manual gate" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    CheckpointStore::initialize(dir, first).close()
    let manual = Readiness::new()
    let mut builds = 0
    let build : (Bytes) -> @authz.Service raise = _ => {
      builds += 1
      @authz.Service::new(_ => Deny(403), allowed_headers=[], identity_headers=[])
    }
    let conflict = Ok(
      with_checkpoint_server(
        dir,
        build,
        _ => (),
        readiness=manual,
        ready_at_revision=1UL,
      ),
    ) catch {
      err => Err(err)
    }
    assert_true(conflict is Err(ConflictingReadinessModes))
    let stale = Ok(
      with_checkpoint_server(
        dir,
        build,
        _ => (),
        requirement=MinimumRevision(2UL),
        ready_at_revision=3UL,
      ),
    ) catch {
      err => Err(err)
    }
    assert_true(stale is Err(RevisionBelowMinimum(2UL, 1UL)))
    assert_eq(builds, 0)
    with_checkpoint_server(
      dir,
      build,
      live => {
        assert_true(live.revision_readiness() is None)
        let result = Ok(live.raise_ready_revision(5UL)) catch {
          err => Err(err)
        }
        assert_true(result is Err(RevisionReadinessDisabled))
        assert_true(live.apply({ ..first, revision: 6UL, }) is Applied)
        assert_eq(manual.state(), NotReady)
        manual.set_ready(true)
        assert_eq(manual.state(), Ready)
      },
      readiness=manual,
    )
  })
}

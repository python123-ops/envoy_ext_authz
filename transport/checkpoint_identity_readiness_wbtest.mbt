///|
async test "matching revision alone never admits a grant with a different payload" {
  with_checkpoint_directory(dir => {
    let grant : PolicySnapshot = { revision: 7UL, payload: b"allow", }
    let revoke : PolicySnapshot = { ..grant, payload: b"deny", }
    CheckpointStore::initialize(dir, grant).close()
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
          let blocked : async () -> Unit = () => {
            assert_health_state(channel, b"\x08\x02")
            assert_eq(channel.unary(check_path, request).grpc_status, 14)
            assert_eq(calls, 0)
          }
          blocked()
          let downgrade = Ok(live.raise_ready_revision(8UL)) catch {
            err => Err(err)
          }
          assert_true(downgrade is Err(ConflictingReadinessModes))
          let conflict = Ok(live.advance_ready_identity(grant.identity())) catch {
            err => Err(err)
          }
          assert_true(conflict is Err(ReadyIdentityConflict(7UL)))
          live.advance_ready_identity(revoke.identity())
          guard live.revision_readiness() is Some(before) else {
            fail("missing target")
          }
          assert_eq(before.exact_identity, Some(revoke.identity()))
          assert_false(before.ready)
          assert_eq(before.state(), DigestMismatch)
          assert_eq(live.current_identity(), grant.identity())
          assert_true(live.apply(grant) is AlreadyCurrent)
          blocked()
          let next = { ..revoke, revision: 8UL, }
          live.advance_ready_identity(next.identity())
          let pending = dir + "/policy.pending"
          @fs.mkdir(pending)
          assert_true(
            checkpoint_operation_fails(() => ignore(live.apply(next))),
          )
          @fs.rmdir(pending)
          blocked()
          assert_true(live.apply(next) is Applied)
          assert_true(
            live.revision_readiness().unwrap().state() is TargetSatisfied,
          )
          assert_health_state(channel, b"\x08\x01")
          assert_eq(
            channel.unary(check_path, request).one(),
            versioned_deny_reply,
          )
          assert_eq(calls, 1)
          assert_false(before.ready)
          assert_eq(before.state(), DigestMismatch)
        })
      },
      ready_at_identity=revoke.identity(),
      requirement=ExactIdentity(grant.identity()),
    )
  })
}

///|
async test "async readiness withdraws on a newer revision even for identical bytes" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = {
      revision: 9007199254740992UL,
      payload: b"allow",
    }
    let next = { ..first, revision: 9007199254740993UL, }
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
          assert_true(live.apply(next) is Applied)
          assert_eq(live.revision_readiness().unwrap().state(), AheadOfTarget)
          assert_health_state(channel, b"\x08\x02")
          assert_eq(channel.unary(check_path, request).grpc_status, 14)
          live.advance_ready_identity(next.identity())
          live.advance_ready_identity(next.identity())
          let lower = Ok(live.advance_ready_identity(first.identity())) catch {
            err => Err(err)
          }
          assert_true(lower is Err(ReadyRevisionRegression(9007199254740993UL)))
          assert_health_state(channel, b"\x08\x01")
          assert_eq(
            channel.unary(check_path, request).one(),
            versioned_allow_reply,
          )
          assert_eq(live.update_metrics().applied, 1UL)
        })
      },
      ready_at_identity=first.identity(),
    )
  })
}

///|
async test "a queued commit uses the latest exact target without opening admission early" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    let grant : PolicySnapshot = { revision: 2UL, payload: b"allow", }
    let revoked = { ..first, revision: 3UL, }
    CheckpointStore::initialize(dir, first).close()
    with_checkpoint_server(
      dir,
      data => {
        let decision = build_checkpoint_decision(data)
        @authz.Service::new(_ => decision, allowed_headers=[], identity_headers=[])
      },
      live => {
        let entered = @async.Semaphore(1, initial_value=0)
        @async.with_task_group(group => {
          live.store.mutex.acquire()
          let writer = group.spawn(() => {
            entered.release()
            live.apply(grant)
          })
          entered.acquire()
          let queued = live.update_metrics().queued
          live.advance_ready_identity(revoked.identity())
          live.store.mutex.release()
          assert_eq(queued, 1UL)
          assert_true(writer.wait() is Applied)
        })
        assert_true(
          live.revision_readiness()
          is Some({ ready: false, installed: 2UL, .. }),
        )
        assert_true(live.apply(revoked) is Applied)
        assert_true(
          live.revision_readiness() is Some({ ready: true, installed: 3UL, .. }),
        )
      },
      ready_at_identity=grant.identity(),
    )
  })
}

///|
async test "exact readiness cannot be mixed with manual or minimum revision gates" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    CheckpointStore::initialize(dir, first).close()
    let mut builds = 0
    let build : (Bytes) -> @authz.Service raise = _ => {
      builds += 1
      @authz.Service::new(_ => Deny(403), allowed_headers=[], identity_headers=[])
    }
    let manual = Ok(
      with_checkpoint_server(
        dir,
        build,
        _ => (),
        readiness=Readiness::new(),
        ready_at_identity=first.identity(),
      ),
    ) catch {
      err => Err(err)
    }
    let mixed = Ok(
      with_checkpoint_server(
        dir,
        build,
        _ => (),
        ready_at_revision=1UL,
        ready_at_identity=first.identity(),
      ),
    ) catch {
      err => Err(err)
    }
    assert_true(manual is Err(ConflictingReadinessModes))
    assert_true(mixed is Err(ConflictingReadinessModes))
    assert_eq(builds, 0)
    with_checkpoint_server(
      dir,
      build,
      live => {
        let result = Ok(live.advance_ready_identity(first.identity())) catch {
          err => Err(err)
        }
        assert_true(result is Err(ConflictingReadinessModes))
        assert_eq(live.revision_readiness().unwrap().state(), BehindTarget)
        assert_true(
          live.revision_readiness()
          is Some({ exact_identity: None, ready: false, .. }),
        )
      },
      ready_at_revision=2UL,
    )
  })
}

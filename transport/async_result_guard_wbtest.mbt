///|
async test "replacing a service invalidates pending grants and denials exactly once" {
  let entered = @async.Semaphore(1, initial_value=0)
  let release = @async.Semaphore(2, initial_value=0)
  let old = @authz.AsyncService::new(
    request => {
      entered.release()
      release.acquire()
      if request.path == "/a" {
        Allow([])
      } else {
        Deny(403)
      }
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let next = @authz.AsyncService::new(_ => Deny(403), allowed_headers=[], identity_headers=[])
  let capacity = PolicyCapacity::new(2)
  let live = new_reloadable_async_server(
    old,
    reject_stale_results=true,
    shared_capacity=capacity,
    policy_timeout_ms=10000,
  )
  with_async_channel(live.server, (channel, _) => {
    @async.with_task_group(group => {
      let grant = group.spawn(() => {
        channel.unary(check_path, request_prefix + b"a")
      })
      entered.acquire()
      let deny = group.spawn(() => {
        channel.unary(check_path, request_prefix + b"n")
      })
      entered.acquire()
      assert_eq(capacity.snapshot().in_flight, 2)
      live.replace_service(next)
      live.replace_service(next)
      assert_eq(live.discarded_results(), Some(0UL))
      release.release()
      release.release()
      for result in [grant.wait(), deny.wait()] {
        assert_eq(result.grpc_status, 14)
        assert_true(result.messages.is_empty())
      }
      assert_eq(live.discarded_results(), Some(2UL))
      assert_eq(capacity.snapshot().in_flight, 0)
      assert_eq(
        channel.unary(check_path, request_prefix + b"a").one(),
        versioned_deny_reply,
      )
    })
  })
}

///|
async test "a timed out check keeps its deadline status after replacement" {
  let entered = @async.Semaphore(1, initial_value=0)
  let stalled = @async.Semaphore(1, initial_value=0)
  let slow = @authz.AsyncService::new(
    _ => {
      entered.release()
      stalled.acquire()
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let next = @authz.AsyncService::new(_ => Deny(403), allowed_headers=[], identity_headers=[])
  let live = new_reloadable_async_server(
    slow,
    reject_stale_results=true,
    max_in_flight=1,
    policy_timeout_ms=150,
  )
  with_async_channel(live.server, (channel, _) => {
    let req = request_prefix + b"a"
    @async.with_task_group(group => {
      let check = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      live.replace_service(next)
      let result = check.wait()
      assert_eq(result.grpc_status, 4)
      assert_true(result.messages.is_empty())
      assert_eq(live.discarded_results(), Some(0UL))
      assert_eq(channel.unary(check_path, req).one(), versioned_deny_reply)
    })
  })
}

///|
async test "withdrawal followed by recovery cannot revive an older async result" {
  let entered = @async.Semaphore(1, initial_value=0)
  let release = @async.Semaphore(1, initial_value=0)
  let service = @authz.AsyncService::new(
    _ => {
      entered.release()
      release.acquire()
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let ready = Readiness::new()
  ready.set_ready(true)
  let live = new_versioned_async_server(
    service,
    revision=18446744073709551615UL,
    readiness=ready,
    reject_stale_results=true,
    policy_timeout_ms=10000,
  )
  with_async_channel(live.server, (channel, _) => {
    let req = request_prefix + b"a"
    @async.with_task_group(group => {
      let old = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      ready.set_ready(false)
      assert_eq(channel.unary(check_path, req).grpc_status, 14)
      ready.set_ready(true)
      release.release()
      assert_eq(old.wait().grpc_status, 14)
      let current = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      ready.set_ready(true)
      assert_true(live.replace_if_newer(service, revision=1UL) is Stale)
      assert_true(
        live.replace_if_newer(service, revision=18446744073709551615UL)
        is AlreadyCurrent,
      )
      release.release()
      assert_eq(current.wait().one(), versioned_allow_reply)
      assert_eq(live.discarded_results(), Some(1UL))
      assert_eq(ready.snapshot().not_ready_rejected, 1UL)
    })
  })
}

///|
async test "a failed checkpoint write preserves pending results and a committed change invalidates them" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"allow", }
    let next : PolicySnapshot = { revision: 2UL, payload: b"deny", }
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
          let req = request_prefix + b"a"
          @async.with_task_group(group => {
            let valid = group.spawn(() => channel.unary(check_path, req))
            entered.acquire()
            let pending = dir + "/policy.pending"
            @fs.mkdir(pending)
            assert_true(
              checkpoint_operation_fails(() => ignore(live.apply(next))),
            )
            @fs.rmdir(pending)
            release.release()
            assert_eq(valid.wait().one(), versioned_allow_reply)
            let obsolete = group.spawn(() => channel.unary(check_path, req))
            entered.acquire()
            live.advance_ready_identity(next.identity())
            assert_true(live.apply(next) is Applied)
            assert_health_state(channel, b"\x08\x01")
            release.release()
            assert_eq(obsolete.wait().grpc_status, 14)
            assert_eq(live.discarded_results(), Some(1UL))
            assert_eq(live.revision_readiness().unwrap().rejected_behind, 0UL)
            assert_eq(
              channel.unary(check_path, req).one(),
              versioned_deny_reply,
            )
          })
        })
      },
      ready_at_identity=first.identity(),
      reject_stale_results=true,
      policy_timeout_ms=10000,
    )
  })
}

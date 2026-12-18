///|
async test "drain lets a check finish during grace and signals only survivors of the captured generation" {
  let entered = @async.Semaphore(1, initial_value=0)
  let old_gate = @async.Semaphore(1, initial_value=0)
  let newer_gate = @async.Semaphore(1, initial_value=0)
  let policy = (gate : @async.Semaphore) => {
    @authz.AsyncService::new(
      _ => {
        entered.release()
        gate.acquire()
        Allow([])
      },
      allowed_headers=[],
      identity_headers=[],
    )
  }
  let live = new_reloadable_async_server(
    policy(old_gate),
    manual_stale_cancellation=true,
    policy_timeout_ms=5000,
  )
  with_async_channel(live.server, (channel, _) => {
    let req = request_prefix + b"a"
    @async.with_task_group(group => {
      let first = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      let second = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      live.replace_service(policy(newer_gate))
      let snapshot = live.stale_checks().unwrap()
      let newer = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      let started = @async.Semaphore(1, initial_value=0)
      let drain = group.spawn(() => {
        started.release()
        snapshot.drain(grace_ms=100, cleanup_ms=1000)
      })
      started.acquire()
      live.replace_service(policy(newer_gate))
      old_gate.release()
      assert_eq(drain.wait(), Some({ initial: 2, signalled: 1, remaining: 0, }))
      assert_eq(first.wait().grpc_status, 14)
      assert_eq(second.wait().grpc_status, 14)
      assert_eq(live.cancelled_stale_checks(), Some(1UL))
      assert_eq(live.discarded_results(), Some(1UL))
      let later = live.stale_checks().unwrap()
      assert_eq(later.pending(), 1)
      assert_eq(
        snapshot.drain(grace_ms=0, cleanup_ms=0),
        Some({ initial: 0, signalled: 0, remaining: 0, }),
      )
      newer_gate.release()
      assert_eq(
        later.drain(grace_ms=1000, cleanup_ms=0),
        Some({ initial: 1, signalled: 0, remaining: 0, }),
      )
      assert_eq(newer.wait().grpc_status, 14)
      assert_eq(live.discarded_results(), Some(2UL))
    })
  })
}

///|
async test "a cancelled grace waiter leaves its captured evaluations untouched" {
  let entered = @async.Semaphore(1, initial_value=0)
  let release = @async.Semaphore(1, initial_value=0)
  let policy = @authz.AsyncService::new(
    _ => {
      entered.release()
      release.acquire()
      Deny(403)
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let live = new_reloadable_async_server(
    policy,
    manual_stale_cancellation=true,
    policy_timeout_ms=5000,
  )
  with_async_channel(live.server, (channel, _) => {
    @async.with_task_group(group => {
      let request = group.spawn(() => {
        channel.unary(check_path, request_prefix + b"a")
      })
      entered.acquire()
      live.replace_service(policy)
      let snapshot = live.stale_checks().unwrap()
      let cancelled = @async.with_timeout_opt(15, () => {
        snapshot.drain(grace_ms=1000, cleanup_ms=1000)
      })
      assert_true(cancelled is None)
      assert_eq(snapshot.pending(), 1)
      assert_eq(
        snapshot.drain(grace_ms=-1, cleanup_ms=-1),
        Some({ initial: 1, signalled: 1, remaining: 1, }),
      )
      assert_true(snapshot.wait(timeout_ms=1000))
      assert_eq(request.wait().grpc_status, 14)
      assert_eq(live.cancelled_stale_checks(), Some(1UL))
    })
  })
}

///|
async test "drain requires manual mode even when the selected snapshot is empty" {
  let policy = @authz.AsyncService::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  for auto in [true, false] {
    let server = new_reloadable_async_server(
      policy,
      reject_stale_results=true,
      cancel_stale_checks=auto,
    )
    let checks = server.stale_checks().unwrap()
    assert_eq(checks.drain(grace_ms=1000, cleanup_ms=1000), None)
    @async.with_task_group(group => {
      assert_true(checks.start_drain(group, grace_ms=0, cleanup_ms=0) is None)
    })
  }
}

///|
async test "a stale handle ignores current traffic and later policy replacements" {
  let entered = @async.Semaphore(1, initial_value=0)
  let first = @async.Semaphore(1, initial_value=0)
  let second = @async.Semaphore(1, initial_value=0)
  let current = @async.Semaphore(1, initial_value=0)
  let policy = (blocked : @async.Semaphore) => {
    @authz.AsyncService::new(
      _ => {
        entered.release()
        blocked.acquire()
        Allow([])
      },
      allowed_headers=[],
      identity_headers=[],
    )
  }
  let budget = PolicyCapacity::new(3)
  let live = new_versioned_async_server(
    policy(first),
    revision=1UL,
    reject_stale_results=true,
    shared_capacity=budget,
    policy_timeout_ms=5000,
  )
  with_async_channel(live.server, (channel, _) => {
    let req = request_prefix + b"a"
    @async.with_task_group(group => {
      let one = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      let empty = live.stale_checks().unwrap()
      assert_true(empty.wait(timeout_ms=0))
      assert_true(
        live.replace_if_newer(policy(second), revision=2UL) is Applied,
      )
      let earlier = live.stale_checks().unwrap()
      assert_eq(earlier.pending(), 1)
      assert_eq(empty.pending(), 0)
      let two = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      assert_true(
        live.replace_if_newer(policy(current), revision=3UL) is Applied,
      )
      let both = live.stale_checks().unwrap()
      assert_eq(both.pending(), 2)
      assert_eq(earlier.pending(), 1)
      let three = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      assert_eq(budget.snapshot().in_flight, 3)
      assert_eq(live.stale_checks().unwrap().pending(), 2)
      assert_false(both.wait(timeout_ms=0))
      assert_false(both.wait(timeout_ms=-1))
      first.release()
      assert_true(earlier.wait(timeout_ms=1000))
      assert_eq(one.wait().grpc_status, 14)
      assert_false(both.wait(timeout_ms=10))
      assert_eq(both.pending(), 1)
      second.release()
      assert_true(both.wait(timeout_ms=1000))
      assert_eq(two.wait().grpc_status, 14)
      assert_eq(live.stale_checks().unwrap().pending(), 0)
      assert_eq(budget.snapshot().in_flight, 1)
      current.release()
      assert_eq(three.wait().one(), versioned_allow_reply)
      assert_true(both.wait(timeout_ms=0))
      assert_eq(live.discarded_results(), Some(2UL))
    })
  })
}

///|
async test "shared readiness withdrawal separates listeners and wakes all remaining waiters" {
  let ready = Readiness::new()
  ready.set_ready(true)
  let entered = @async.Semaphore(1, initial_value=0)
  let release = @async.Semaphore(2, initial_value=0)
  let policy = @authz.AsyncService::new(
    _ => {
      entered.release()
      release.acquire()
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let live = new_reloadable_async_server(
    policy,
    readiness=ready,
    reject_stale_results=true,
    policy_timeout_ms=5000,
  )
  let peer = new_reloadable_async_server(
    policy,
    readiness=ready,
    reject_stale_results=true,
  )
  with_async_channel(live.server, (channel, _) => {
    @async.with_task_group(group => {
      let req = request_prefix + b"a"
      let a = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      let b = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      ready.set_ready(false)
      ready.set_ready(true)
      let checks = live.stale_checks().unwrap()
      assert_eq(checks.pending(), 2)
      assert_eq(peer.stale_checks().unwrap().pending(), 0)
      let first = group.spawn(() => checks.wait(timeout_ms=1500))
      let second = group.spawn(() => checks.wait(timeout_ms=1500))
      assert_true(
        @async.with_timeout_opt(15, () => checks.wait(timeout_ms=1000)) is None,
      )
      release.release()
      release.release()
      assert_true(first.wait())
      assert_true(second.wait())
      assert_eq(a.wait().grpc_status, 14)
      assert_eq(b.wait().grpc_status, 14)
      assert_eq(checks.pending(), 0)
      assert_true(live.result_guard.unwrap().previous.is_empty())
    })
  })
}

///|
async test "untracked listeners never report a successful drain" {
  let sync = new_reloadable_server(
    @authz.Service::new(_ => Deny(403), allowed_headers=[], identity_headers=[]),
  )
  assert_true(sync.stale_checks() is None)
  let policy = @authz.AsyncService::new(_ => Deny(403), allowed_headers=[], identity_headers=[])
  let unguarded = new_versioned_async_server(policy, revision=0UL)
  assert_true(unguarded.stale_checks() is None)
}

///|
async test "a client disconnect completes a captured batch without a discarded result" {
  let entered = @async.Semaphore(1, initial_value=0)
  let blocked = @async.Semaphore(1, initial_value=0)
  let policy = @authz.AsyncService::new(
    _ => {
      entered.release()
      blocked.acquire()
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let live = new_reloadable_async_server(
    policy,
    reject_stale_results=true,
    policy_timeout_ms=5000,
  )
  with_async_channel(live.server, (_, port) => {
    @async.with_task_group(group => {
      let peer = @grpc.MuxChannel::connect("127.0.0.1", port)
      let pump = group.spawn(() => peer.read_pump())
      let pending = group.spawn(() => {
        peer.unary(check_path, request_prefix + b"s")
      })
      entered.acquire()
      live.replace_service(policy)
      let checks = live.stale_checks().unwrap()
      assert_eq(checks.pending(), 1)
      peer.close()
      pump.wait()
      ignore(pending.wait())
      assert_true(checks.wait(timeout_ms=1000))
      assert_eq(live.discarded_results(), Some(0UL))
    })
  })
}

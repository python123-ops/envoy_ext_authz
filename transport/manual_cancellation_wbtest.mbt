///|
async test "manual cancellation only signals obsolete batches in the captured snapshot" {
  let entered = @async.Semaphore(1, initial_value=0)
  let release = @async.Semaphore(1, initial_value=0)
  let policy = @authz.AsyncService::new(
    _ => {
      entered.release()
      release.acquire()
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let live = new_versioned_async_server(
    policy,
    revision=1UL,
    manual_stale_cancellation=true,
    policy_timeout_ms=5000,
  )
  with_async_channel(live.server, (channel, _) => {
    let req = request_prefix + b"a"
    @async.with_task_group(group => {
      let first = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      let empty = live.stale_checks().unwrap()
      assert_true(live.replace_if_newer(policy, revision=2UL) is Applied)
      let earlier = live.stale_checks().unwrap()
      let second = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      assert_true(live.replace_if_newer(policy, revision=3UL) is Applied)
      let both = live.stale_checks().unwrap()
      let current = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      assert_eq(empty.request_cancel(), Some(0))
      assert_false(earlier.wait(timeout_ms=10))
      assert_eq(both.pending(), 2)
      assert_eq(earlier.request_cancel(), Some(1))
      assert_eq(earlier.request_cancel(), Some(0))
      assert_true(earlier.wait(timeout_ms=1000))
      assert_eq(first.wait().grpc_status, 14)
      assert_eq(both.pending(), 1)
      assert_eq(both.request_cancel(), Some(1))
      assert_true(both.wait(timeout_ms=1000))
      assert_eq(second.wait().grpc_status, 14)
      assert_eq(both.request_cancel(), Some(0))
      release.release()
      assert_eq(current.wait().one(), versioned_allow_reply)
      assert_eq(live.cancelled_stale_checks(), Some(2UL))
      assert_eq(live.discarded_results(), Some(0UL))
    })
  })
}

///|
async test "manual cancellation after readiness recovery is local to the listener" {
  let ready = Readiness::new()
  ready.set_ready(true)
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
  let listener = () => {
    new_reloadable_async_server(
      policy,
      readiness=ready,
      manual_stale_cancellation=true,
      policy_timeout_ms=5000,
    )
  }
  let live = listener()
  let peer = listener()
  with_async_channel(live.server, (channel, _) => {
    with_async_channel(peer.server, (other, _) => {
      let req = request_prefix + b"a"
      @async.with_task_group(group => {
        let one = group.spawn(() => channel.unary(check_path, req))
        entered.acquire()
        let two = group.spawn(() => channel.unary(check_path, req))
        entered.acquire()
        let third = group.spawn(() => other.unary(check_path, req))
        entered.acquire()
        ready.set_ready(false)
        ready.set_ready(true)
        let checks = live.stale_checks().unwrap()
        assert_eq(checks.request_cancel(), Some(2))
        assert_eq(live.stale_checks().unwrap().request_cancel(), Some(0))
        assert_true(checks.wait(timeout_ms=1000))
        assert_eq(one.wait().grpc_status, 14)
        assert_eq(two.wait().grpc_status, 14)
        assert_eq(live.cancelled_stale_checks(), Some(2UL))
        let remaining = peer.stale_checks().unwrap()
        assert_eq(remaining.pending(), 1)
        release.release()
        assert_eq(third.wait().grpc_status, 14)
        assert_eq(remaining.request_cancel(), Some(0))
        assert_eq(peer.cancelled_stale_checks(), Some(0UL))
        assert_eq(peer.discarded_results(), Some(1UL))
      })
    })
  })
}

///|
test "manual cancellation requires opt-in and excludes automatic cancellation" {
  let policy = @authz.AsyncService::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  let guarded = new_reloadable_async_server(policy, reject_stale_results=true)
  assert_eq(guarded.stale_checks().unwrap().request_cancel(), None)
  assert_eq(guarded.cancelled_stale_checks(), None)
  let auto = new_reloadable_async_server(policy, cancel_stale_checks=true)
  assert_eq(auto.stale_checks().unwrap().request_cancel(), None)
  let conflict = Ok(
    new_reloadable_async_server(
      policy,
      cancel_stale_checks=true,
      manual_stale_cancellation=true,
    ),
  ) catch {
    e => Err(e)
  }
  assert_true(conflict is Err(ConflictingStaleCancellationModes))
}

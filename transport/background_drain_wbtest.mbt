///|
async test "background drain isolates a later withdrawal and has a repeatable report" {
  let ready = Readiness::new()
  ready.set_ready(true)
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
  let live = new_reloadable_async_server(
    service,
    readiness=ready,
    manual_stale_cancellation=true,
    policy_timeout_ms=5000,
  )
  with_async_channel(live.server, (channel, _) => {
    @async.with_task_group(group => {
      let req = request_prefix + b"a"
      let old = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      live.replace_service(service)
      let checks = live.stale_checks().unwrap()
      let later = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      let task = checks
        .start_drain(group, grace_ms=20, cleanup_ms=1000)
        .unwrap()
      assert_eq(task.try_wait(), None)
      ready.set_ready(false)
      ready.set_ready(true)
      let report = task.wait()
      assert_eq(report, { initial: 1, signalled: 1, remaining: 0, })
      assert_eq(task.try_wait(), Some(report))
      assert_eq(task.wait(), report)
      assert_eq(old.wait().grpc_status, 14)
      assert_eq(checks.pending(), 0)
      assert_eq(live.stale_checks().unwrap().pending(), 1)
      release.release()
      assert_eq(later.wait().grpc_status, 14)
      assert_eq(live.discarded_results(), Some(1UL))
      assert_eq(live.cancelled_stale_checks(), Some(1UL))
    })
  })
}

///|
async test "leaving the owner group or cancelling its drain keeps grace work alive" {
  let batch = CheckBatch::new((1UL, 0UL), manual=true)
  batch.pending = 1
  let checks : StaleChecks = {
    batches: [batch],
    manual: true,
    captured: batch.pending,
  }
  for stop in [false, true] {
    let exited = @async.with_timeout_opt(500, () => {
      @async.with_task_group(owner => {
        let task = checks
          .start_drain(owner, grace_ms=5000, cleanup_ms=1000)
          .unwrap()
        @async.pause()
        assert_eq(task.try_wait(), None)
        if stop {
          task.cancel()
          @async.pause()
        }
        42
      })
    })
    assert_eq(exited, Some(42))
    assert_false(batch.cancel_requested)
    assert_eq(checks.pending(), 1)
  }
}

///|
async test "background drain counts at submission and overlapping tasks signal once" {
  let batch = CheckBatch::new((1UL, 0UL), manual=true)
  let checks : StaleChecks = {
    batches: [batch],
    manual: true,
    captured: batch.pending,
  }
  @async.with_task_group(group => {
    let empty = checks
      .start_drain(group, grace_ms=5000, cleanup_ms=1000)
      .unwrap()
    assert_eq(empty.wait(), { initial: 0, signalled: 0, remaining: 0, })
    let held = CheckBatch::new((2UL, 0UL), manual=true)
    held.pending = 2
    let active : StaleChecks = {
      batches: [held],
      manual: true,
      captured: held.pending,
    }
    let first = active.start_drain(group, grace_ms=20, cleanup_ms=0).unwrap()
    let second = active.start_drain(group, grace_ms=20, cleanup_ms=0).unwrap()
    held.pending -= 1
    let a = first.wait()
    let b = second.wait()
    assert_eq(a.initial, 2)
    assert_eq(b.initial, 2)
    assert_eq(a.signalled + b.signalled, 1)
    assert_eq(a.remaining, 1)
    assert_eq(b.remaining, 1)
    held.pending = 0
    held.idle.broadcast()
    assert_eq(active.pending(), 0)
    assert_eq(first.try_wait(), Some(a))
  })
}

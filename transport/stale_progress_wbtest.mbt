///|
async test "overlapping snapshots see the same signal but only their own cleanup" {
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
    @async.with_task_group(group => {
      let req = request_prefix + b"a"
      let old = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      let empty = live.stale_checks().unwrap()
      assert_true(live.replace_if_newer(policy, revision=2UL) is Applied)
      let first = live.stale_checks().unwrap()
      let second = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      assert_true(live.replace_if_newer(policy, revision=3UL) is Applied)
      let both = live.stale_checks().unwrap()
      assert_eq(empty.progress(), {
        captured: 0,
        pending: 0,
        cancel_requested: Some(0),
      })
      assert_eq(first.progress(), {
        captured: 1,
        pending: 1,
        cancel_requested: Some(0),
      })
      let before = both.progress()
      assert_eq(first.request_cancel(), Some(1))
      assert_eq(before, { captured: 2, pending: 2, cancel_requested: Some(0), })
      assert_eq(both.progress(), {
        captured: 2,
        pending: 2,
        cancel_requested: Some(1),
      })
      assert_true(first.wait(timeout_ms=1000))
      assert_eq(old.wait().grpc_status, 14)
      assert_eq(first.progress(), {
        captured: 1,
        pending: 0,
        cancel_requested: Some(0),
      })
      assert_eq(both.progress(), {
        captured: 2,
        pending: 1,
        cancel_requested: Some(0),
      })
      assert_eq(live.stale_checks().unwrap().progress().captured, 1)
      let worker = both.start_drain(group, grace_ms=1000, cleanup_ms=0).unwrap()
      release.release()
      let report = worker.wait()
      assert_eq(report, { initial: 1, signalled: 0, remaining: 0, })
      assert_eq(second.wait().grpc_status, 14)
      assert_eq(both.progress(), {
        captured: 2,
        pending: 0,
        cancel_requested: Some(0),
      })
    })
  })
}

///|
async test "early signals and a timed out report have independent live counts" {
  let batch = CheckBatch::new((1UL, 0UL), manual=true)
  batch.pending = 2
  let checks : StaleChecks = { batches: [batch], captured: 2, manual: true, }
  @async.with_task_group(group => {
    let worker = checks.start_drain(group, grace_ms=15, cleanup_ms=0).unwrap()
    assert_eq(checks.request_cancel(), Some(2))
    assert_eq(checks.request_cancel(), Some(0))
    let report = worker.wait()
    assert_eq(report, { initial: 2, signalled: 0, remaining: 2, })
    batch.pending -= 1
    assert_eq(checks.progress(), {
      captured: 2,
      pending: 1,
      cancel_requested: Some(1),
    })
    batch.pending -= 1
    batch.idle.broadcast()
    assert_eq(checks.progress(), {
      captured: 2,
      pending: 0,
      cancel_requested: Some(0),
    })
    assert_eq(worker.try_wait(), Some(report))
  })
}

///|
test "progress distinguishes an empty manual snapshot from unsupported signalling" {
  let service = @authz.AsyncService::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  for auto in [true, false] {
    let live = new_reloadable_async_server(
      service,
      reject_stale_results=true,
      cancel_stale_checks=auto,
    )
    let snapshot = live.stale_checks().unwrap()
    assert_eq(snapshot.progress(), {
      captured: 0,
      pending: 0,
      cancel_requested: None,
    })
    assert_eq(snapshot.request_cancel(), None)
  }
}

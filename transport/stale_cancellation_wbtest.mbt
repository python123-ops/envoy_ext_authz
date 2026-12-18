///|
async test "a replacement cancels every obsolete lookup and returns the shared budget after cleanup" {
  let entered = @async.Semaphore(4, initial_value=0)
  let blocked = @async.Semaphore(1, initial_value=0)
  let metrics = @authz.CheckMetrics::new()
  let budget = PolicyCapacity::new(4)
  let mut cleaned = 0
  let old = @authz.AsyncService::new(
    _ => {
      defer {
        cleaned += 1
      }
      entered.release()
      blocked.acquire()
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let next = @authz.AsyncService::new(_ => Deny(403), allowed_headers=[], identity_headers=[])
  let live = new_reloadable_async_server(
    old.with_metrics(metrics),
    shared_capacity=budget,
    cancel_stale_checks=true,
    policy_timeout_ms=3000,
  )
  with_async_channel(live.server, (channel, _) => {
    let request = request_prefix + b"a"
    @async.with_task_group(group => {
      for _ in 0..<4 {
        group.spawn_bg(() => {
          let result = channel.unary(check_path, request)
          assert_eq(result.grpc_status, 14)
          assert_true(result.messages.is_empty())
        })
      }
      for _ in 0..<4 {
        entered.acquire()
      }
      assert_eq(budget.snapshot().in_flight, 4)
      assert_eq(channel.unary(check_path, request).grpc_status, 8)
      live.replace_service(next)
      live.replace_service(next)
    })
    assert_eq(cleaned, 4)
    assert_eq(metrics.snapshot().cancelled, 4UL)
    assert_eq(metrics.snapshot().in_flight, 0UL)
    assert_eq(budget.snapshot().in_flight, 0)
    assert_eq(live.cancelled_stale_checks(), Some(4UL))
    assert_eq(live.discarded_results(), Some(0UL))
    assert_eq(channel.unary(check_path, request).one(), versioned_deny_reply)
  })
}

///|
async test "withdrawal wakes an old check even after immediate recovery and retirement drains the next one" {
  let ready = Readiness::new()
  ready.set_ready(true)
  let entered = @async.Semaphore(1, initial_value=0)
  let blocked = @async.Semaphore(1, initial_value=0)
  let budget = PolicyCapacity::new(1)
  let policy = @authz.AsyncService::new(
    req => {
      if req.path == "/s" {
        entered.release()
        blocked.acquire()
      }
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let live = new_versioned_async_server(
    policy,
    revision=8UL,
    readiness=ready,
    max_in_flight=1,
    shared_capacity=budget,
    cancel_stale_checks=true,
    policy_timeout_ms=3000,
  )
  with_async_channel(live.server, (channel, _) => {
    let slow = request_prefix + b"s"
    let fast = request_prefix + b"a"
    @async.with_task_group(group => {
      let first = group.spawn(() => channel.unary(check_path, slow))
      entered.acquire()
      ready.set_ready(false)
      ready.set_ready(true)
      assert_eq(first.wait().grpc_status, 14)
      assert_eq(channel.unary(check_path, fast).one(), versioned_allow_reply)
      let second = group.spawn(() => channel.unary(check_path, slow))
      entered.acquire()
      assert_true(ready.retire_and_wait(budget, timeout_ms=1000))
      assert_eq(second.wait().grpc_status, 14)
      assert_eq(live.cancelled_stale_checks(), Some(2UL))
      assert_eq(budget.snapshot().in_flight, 0)
      assert_eq(channel.unary(check_path, fast).grpc_status, 14)
      assert_eq(live.cancelled_stale_checks(), Some(2UL))
    })
  })
}

///|
async test "ignored writes, repeated readiness and failed publication leave suspended work intact" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 5UL, payload: b"allow", }
    CheckpointStore::initialize(dir, first).close()
    let entered = @async.Semaphore(1, initial_value=0)
    let release = @async.Semaphore(1, initial_value=0)
    with_checkpoint_async_server(
      dir,
      bytes => {
        let decision = build_checkpoint_decision(bytes)
        @authz.AsyncService::new(
          _ => {
            entered.release()
            release.acquire()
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
            let current = group.spawn(() => channel.unary(check_path, req))
            entered.acquire()
            live.advance_ready_identity(first.identity())
            assert_true(live.apply(first) is AlreadyCurrent)
            assert_true(live.apply({ ..first, revision: 4UL, }) is Stale)
            let pending = dir + "/policy.pending"
            @fs.mkdir(pending)
            assert_true(
              checkpoint_operation_fails(() => {
                ignore(live.apply({ ..first, revision: 6UL, }))
              }),
            )
            @fs.rmdir(pending)
            release.release()
            assert_eq(current.wait().one(), versioned_allow_reply)
            assert_eq(live.cancelled_stale_checks(), Some(0UL))
            let old = group.spawn(() => channel.unary(check_path, req))
            entered.acquire()
            assert_true(live.apply({ ..first, revision: 6UL, }) is Applied)
            assert_eq(old.wait().grpc_status, 14)
            assert_eq(live.cancelled_stale_checks(), Some(1UL))
            assert_eq(live.discarded_results(), Some(0UL))
          })
        })
      },
      ready_at_identity=first.identity(),
      cancel_stale_checks=true,
      policy_timeout_ms=3000,
    )
  })
}

///|
async test "a protected callback retains its slot until it can unwind" {
  for manual in [false, true] {
    check_protected_cancellation(manual~)
  }
}

///|
async fn check_protected_cancellation(manual~ : Bool) -> Unit {
  let entered = @async.Semaphore(1, initial_value=0)
  let release = @async.Semaphore(1, initial_value=0)
  let budget = PolicyCapacity::new(1)
  let mut cleaned = false
  let policy = @authz.AsyncService::new(
    _ => {
      defer {
        cleaned = true
      }
      @async.protect_from_cancel(() => {
        entered.release()
        release.acquire()
      })
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let next = @authz.AsyncService::new(_ => Deny(403), allowed_headers=[], identity_headers=[])
  let live = new_reloadable_async_server(
    policy,
    shared_capacity=budget,
    cancel_stale_checks=!manual,
    manual_stale_cancellation=manual,
    policy_timeout_ms=3000,
  )
  with_async_channel(live.server, (channel, _) => {
    let req = request_prefix + b"a"
    @async.with_task_group(group => {
      let old = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      live.replace_service(next)
      let busy = channel.unary(check_path, req)
      let occupied = budget.snapshot().in_flight
      let premature = cleaned
      let stale = live.stale_checks().unwrap()
      let pending = stale.pending()
      let attempt = @async.with_timeout_opt(15, () => {
        stale.drain(grace_ms=0, cleanup_ms=1000)
      })
      let drained = stale.wait(timeout_ms=10)
      let duplicate = live.stale_checks().unwrap().request_cancel()
      let retry = stale.drain(grace_ms=0, cleanup_ms=10)
      let held = budget.snapshot().in_flight
      let progress = stale.progress()
      release.release()
      assert_eq(progress, {
        captured: 1,
        pending: 1,
        cancel_requested: if manual {
          Some(1)
        } else {
          None
        },
      })
      assert_eq(
        retry,
        if manual {
          Some({ initial: 1, signalled: 0, remaining: 1, })
        } else {
          None
        },
      )
      // A cancelled cleanup waiter cannot undo a signal already delivered.
      assert_eq(attempt, if manual { None } else { Some(None) })
      assert_eq(duplicate, if manual { Some(0) } else { None })
      assert_eq(held, 1)
      assert_eq(pending, 1)
      assert_false(drained)
      assert_true(stale.wait(timeout_ms=1000))
      assert_eq(stale.pending(), 0)
      assert_eq(stale.progress(), {
        captured: 1,
        pending: 0,
        cancel_requested: if manual {
          Some(0)
        } else {
          None
        },
      })
      assert_eq(busy.grpc_status, 8)
      assert_eq(occupied, 1)
      assert_false(premature)
      assert_eq(old.wait().grpc_status, 14)
      assert_true(cleaned)
      assert_eq(budget.snapshot().in_flight, 0)
      assert_eq(live.cancelled_stale_checks(), Some(1UL))
      assert_eq(channel.unary(check_path, req).one(), versioned_deny_reply)
    })
  })
}

///|
async test "client disconnect removes cancellation waiters without counting a policy change" {
  let entered = @async.Semaphore(1, initial_value=0)
  let blocked = @async.Semaphore(1, initial_value=0)
  let ready = Readiness::new()
  ready.set_ready(true)
  let budget = PolicyCapacity::new(1)
  let policy = @authz.AsyncService::new(
    req => {
      if req.path == "/s" {
        entered.release()
        blocked.acquire()
      }
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let live = new_reloadable_async_server(
    policy,
    readiness=ready,
    shared_capacity=budget,
    cancel_stale_checks=true,
    policy_timeout_ms=3000,
  )
  with_async_channel(live.server, (channel, port) => {
    @async.with_task_group(group => {
      let other = @grpc.MuxChannel::connect("127.0.0.1", port)
      let pump = group.spawn(() => other.read_pump())
      let pending = group.spawn(() => {
        other.unary(check_path, request_prefix + b"s")
      })
      entered.acquire()
      other.close()
      pump.wait()
      ignore(pending.wait())
    })
    assert_true(
      @async.with_timeout_opt(1000, () => budget.wait_idle()) is Some(_),
    )
    ready.set_ready(false)
    live.replace_service(policy)
    ready.set_ready(true)
    assert_eq(
      channel.unary(check_path, request_prefix + b"a").one(),
      versioned_allow_reply,
    )
    assert_eq(live.cancelled_stale_checks(), Some(0UL))
    assert_eq(live.stale_checks().unwrap().pending(), 0)
  })
}

///|
async test "a policy deadline releases capacity without counting a stale cancellation" {
  let blocked = @async.Semaphore(1, initial_value=0)
  let slow = @authz.AsyncService::new(
    _ => {
      blocked.acquire()
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let ready = Readiness::new()
  ready.set_ready(true)
  let live = new_reloadable_async_server(
    slow,
    readiness=ready,
    max_in_flight=1,
    cancel_stale_checks=true,
    policy_timeout_ms=100,
  )
  with_async_channel(live.server, (channel, _) => {
    let req = request_prefix + b"s"
    assert_eq(channel.unary(check_path, req).grpc_status, 4)
    ready.set_ready(false)
    ready.set_ready(true)
    blocked.release()
    assert_eq(channel.unary(check_path, req).one(), versioned_allow_reply)
    assert_eq(live.cancelled_stale_checks(), Some(0UL))
    assert_eq(live.discarded_results(), Some(0UL))
  })
}

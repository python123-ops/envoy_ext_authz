///|
test "a listener rejection takes precedence even when the shared budget is paused" {
  let budget = PolicyCapacity::new(0)
  assert_false(budget.try_acquire(listener_full=true))
  assert_eq(budget.snapshot().listener_rejected, 1UL)
  assert_eq(budget.snapshot().rejected, 0UL)
  assert_false(budget.try_acquire())
  assert_eq(budget.snapshot().rejected, 1UL)
  budget.set_limit(1)
  assert_true(budget.try_acquire())
  budget.release()
  assert_eq(budget.snapshot().listener_rejected, 1UL)
}

///|
async test "bounded retirement can poll, time out, and observe completion on retry" {
  let budget = PolicyCapacity::new(1)
  let readiness = Readiness::new()
  assert_true(budget.try_acquire())
  assert_false(readiness.retire_and_wait(budget, timeout_ms=-1))
  assert_false(readiness.retire_and_wait(budget, timeout_ms=0))
  assert_false(readiness.retire_and_wait(budget, timeout_ms=5))
  assert_eq(budget.snapshot().in_flight, 1)
  @async.with_task_group(group => {
    let entered = @async.Semaphore(1, initial_value=0)
    let pending = group.spawn(() => {
      entered.release()
      readiness.retire_and_wait(budget, timeout_ms=5000)
    })
    entered.acquire()
    assert_true(pending.try_wait() is None)
    budget.release()
    assert_true(pending.wait())
  })
  assert_true(readiness.retire_and_wait(budget, timeout_ms=0))
}

///|
async test "all idle waiters recheck occupancy and finish after the last release" {
  let budget = PolicyCapacity::new(2)
  budget.wait_idle()
  assert_true(budget.try_acquire() && budget.try_acquire())
  @async.with_task_group(group => {
    let entered = @async.Semaphore(2, initial_value=0)
    let wait : async () -> Unit = () => {
      entered.release()
      budget.wait_idle()
    }
    let first = group.spawn(wait)
    let second = group.spawn(wait)
    entered.acquire()
    entered.acquire()
    budget.release()
    @async.pause()
    assert_true(first.try_wait() is None && second.try_wait() is None)
    budget.release()
    assert_true(budget.try_acquire())
    @async.pause()
    assert_true(first.try_wait() is None && second.try_wait() is None)
    budget.release()
    first.wait()
    second.wait()
  })
}

///|
async test "timing out an idle waiter leaves the budget and subsequent waits usable" {
  let budget = PolicyCapacity::new(1)
  assert_true(budget.try_acquire())
  assert_true(@async.with_timeout_opt(10, () => budget.wait_idle()) is None)
  assert_eq(budget.snapshot().in_flight, 1)
  budget.release()
  budget.wait_idle()
  assert_true(budget.try_acquire())
  budget.release()
}

///|
test "metrics reflect a pause while a check retains its reservation" {
  let budget = PolicyCapacity::new(1)
  assert_true(budget.try_acquire())
  budget.set_limit(0)
  assert_false(budget.try_acquire())
  let text = budget.prometheus_text()
  for
    sample in [
      "envoy_ext_authz_capacity_limit 0", "envoy_ext_authz_capacity_in_flight 1",
      "envoy_ext_authz_capacity_in_flight_peak 1", "envoy_ext_authz_capacity_rejected_total 1",
    ] {
    assert_true(text.contains("\n" + sample + "\n"))
  }
  budget.release()
  budget.set_limit(1)
  assert_true(
    budget
    .prometheus_text()
    .contains("\nenvoy_ext_authz_capacity_in_flight 0\n"),
  )
  assert_true(budget.try_acquire())
  budget.release()
}

///|
test "shared capacity rejects invalid limits without changing active reservations" {
  let invalid = Ok(PolicyCapacity::new(-1)) catch { e => Err(e) }
  assert_true(invalid is Err(InvalidMaxInFlight))
  let cap = PolicyCapacity::new(1)
  assert_true(cap.try_acquire())
  let failed = Ok(cap.set_limit(-1)) catch { e => Err(e) }
  assert_true(failed is Err(InvalidMaxInFlight))
  assert_eq(cap.snapshot().limit, 1)
  assert_eq(cap.snapshot().in_flight, 1)
  cap.release()
}

///|
test "shrinking below occupancy waits until there is room and preserves peak" {
  let cap = PolicyCapacity::new(2)
  assert_true(cap.try_acquire() && cap.try_acquire())
  let full = cap.snapshot()
  cap.set_limit(1)
  assert_false(cap.try_acquire())
  cap.release()
  assert_false(cap.try_acquire())
  cap.release()
  assert_true(cap.try_acquire())
  cap.set_limit(0)
  cap.release()
  assert_false(cap.try_acquire())
  cap.set_limit(2147483647)
  assert_true(cap.try_acquire())
  cap.release()
  assert_eq(full.in_flight, 2)
  assert_eq(full.rejected, 0UL)
  assert_eq(cap.snapshot().peak_in_flight, 2)
  assert_eq(cap.snapshot().rejected, 3UL)
}

///|
async test "readiness precedes shared capacity and a paused versioned listener can resume" {
  let service = @authz.AsyncService::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  let budget = PolicyCapacity::new(0)
  let readiness = Readiness::new()
  let live = new_versioned_async_server(
    service,
    revision=0UL,
    readiness~,
    shared_capacity=budget,
  )
  with_async_channel(live.server, (channel, _) => {
    let req = request_prefix + b"f"
    assert_eq(channel.unary(check_path, req).grpc_status, 14)
    assert_eq(budget.snapshot().rejected, 0UL)
    readiness.set_ready(true)
    assert_eq(channel.unary(check_path, req).grpc_status, 8)
    assert_eq(live.replace_if_newer(service, revision=1UL), Applied)
    assert_eq(channel.unary(check_path, req).grpc_status, 8)
    budget.set_limit(1)
    assert_eq(channel.unary(check_path, req).grpc_status, 0)
    assert_eq(budget.snapshot().in_flight, 0)
    assert_eq(budget.snapshot().rejected, 2UL)
  })
}

///|
async test "shrinking a live shared budget preserves admitted work across policy reload" {
  let entered = @async.Semaphore(1, initial_value=0)
  let release = @async.Semaphore(1, initial_value=0)
  let old = @authz.AsyncService::new(
    _ => {
      entered.release()
      release.acquire()
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let next = @authz.AsyncService::new(_ => Deny(403), allowed_headers=[], identity_headers=[])
  let cap = PolicyCapacity::new(2)
  let live = new_reloadable_async_server(
    old,
    shared_capacity=cap,
    policy_timeout_ms=6000,
  )
  with_async_channel(live.server, (channel, _) => {
    @async.with_task_group(group => {
      let req = request_prefix + b"x"
      let pending = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      cap.set_limit(0)
      live.replace_service(next)
      assert_eq(channel.unary(check_path, req).grpc_status, 8)
      cap.set_limit(1)
      assert_eq(channel.unary(check_path, req).grpc_status, 8)
      cap.set_limit(2)
      assert_eq(channel.unary(check_path, req).one(), versioned_deny_reply)
      release.release()
      assert_eq(pending.wait().one(), versioned_allow_reply)
      assert_eq(cap.snapshot().in_flight, 0)
      assert_eq(cap.snapshot().peak_in_flight, 2)
    })
  })
}

///|
async test "checkpoint replacement retains paused admission and restored policy can use a fresh budget" {
  let directory = @fs.tmpdir(prefix="authz-capacity-")
  defer @fs.rmdir(directory, recursive=true)
  CheckpointStore::initialize(directory, { revision: 0UL, payload: b"allow", }).close()
  let build = (payload : Bytes) => {
    let decision = build_checkpoint_decision(payload)
    @authz.AsyncService::new(_ => decision, allowed_headers=[], identity_headers=[])
  }
  let req = request_prefix + b"x"
  let paused = PolicyCapacity::new(0)
  with_checkpoint_async_server(directory, build, shared_capacity=paused, live => {
    with_async_channel(live.server, (channel, _) => {
      assert_eq(channel.unary(check_path, req).grpc_status, 8)
      assert_eq(live.apply({ revision: 1UL, payload: b"deny", }), Applied)
      assert_eq(channel.unary(check_path, req).grpc_status, 8)
    })
  })
  let fresh = PolicyCapacity::new(1)
  with_checkpoint_async_server(directory, build, shared_capacity=fresh, live => {
    with_async_channel(live.server, (channel, _) => {
      assert_eq(live.current_revision(), 1UL)
      assert_eq(channel.unary(check_path, req).one(), versioned_deny_reply)
    })
  })
  assert_eq(paused.snapshot().rejected, 2UL)
  assert_eq(fresh.snapshot().rejected, 0UL)
}

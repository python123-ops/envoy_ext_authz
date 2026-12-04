///|
test "sync service metrics count encoded decisions and check errors exactly once" {
  let metrics = @envoy_ext_authz.CheckMetrics::new()
  let other = @envoy_ext_authz.CheckMetrics::new()
  let mut decision : @envoy_ext_authz.Decision = Allow([])
  let mut during_policy = 0UL
  let original = @envoy_ext_authz.Service::new(
    req => {
      during_policy = metrics.snapshot().in_flight
      if req.headers.get("authorization") == Some("t") {
        decision
      } else {
        Unavailable
      }
    },
    allowed_headers=["authorization"],
    identity_headers=[],
  )
  let observed = original
    .with_metrics(metrics)
    .with_bearer_challenge("api")
    .without_upstream_authorization()
  let independent = observed.with_metrics(other)
  assert_eq(original.check(bearer_request), b"\x0a\x00\x1a\x00")
  assert_eq(during_policy, 0UL)
  assert_eq(metrics.snapshot().allowed, 0UL)
  assert_eq(
    observed.check(bearer_request),
    b"\x0a\x00\x1a\x0f*\x0dauthorization",
  )
  assert_eq(during_policy, 1UL)
  decision = Deny(401)
  assert_eq(observed.check(bearer_request), api_challenge)
  assert_eq(independent.check(bearer_request), api_challenge)
  assert_eq(during_policy, 0UL)
  assert_eq(other.snapshot().unauthenticated, 1UL)
  decision = Deny(403)
  assert_eq(observed.check(bearer_request), plain_403)
  let invalid_decisions : Array[@envoy_ext_authz.Decision] = [
    Deny(429),
    Allow([("x-auth-injected", "value")]),
  ]
  for invalid in invalid_decisions {
    decision = invalid
    let result = Ok(observed.check(bearer_request)) catch { e => Err(e) }
    assert_true(result is Err(InvalidDecision))
  }
  decision = Unavailable
  let unavailable = Ok(observed.check(bearer_request)) catch { e => Err(e) }
  let malformed = Ok(observed.check(b"")) catch { e => Err(e) }
  let large = Ok(observed.check(Bytes::make(65537, b'\x00'))) catch {
    e => Err(e)
  }
  assert_true(unavailable is Err(PolicyUnavailable))
  assert_true(malformed is Err(InvalidRequest))
  assert_true(large is Err(RequestTooLarge))
  let result = metrics.snapshot()
  assert_eq(result.allowed, 1UL)
  assert_eq(result.unauthenticated, 1UL)
  assert_eq(result.forbidden, 1UL)
  assert_eq(result.invalid_decision, 2UL)
  assert_eq(result.policy_unavailable, 1UL)
  assert_eq(result.invalid_request, 1UL)
  assert_eq(result.request_too_large, 1UL)
  assert_eq(result.cancelled, 0UL)
  assert_eq(result.in_flight, 0UL)
}

///|
async test "shared metrics track suspended checks, backend failures and structured cancellation" {
  let metrics = @envoy_ext_authz.CheckMetrics::new()
  let entered = @async.Semaphore(2, initial_value=0)
  let gate = @async.Semaphore(1, initial_value=0)
  let pending = @envoy_ext_authz.AsyncService::new(
      _ => {
        entered.release()
        gate.acquire()
        Allow([])
      },
      allowed_headers=[],
      identity_headers=[],
    )
    .with_metrics(metrics)
    .with_bearer_challenge("orders")
    .without_upstream_authorization()
  let broken_backend = @envoy_ext_authz.AsyncService::with_jwt_fields(
    (_, _, _) => {
      @async.pause()
      raise @envoy_ext_authz.CheckError::InvalidRequest
    },
    payload_key="orders",
    string_claims=["sub"],
    string_list_claims=[],
    allowed_headers=[],
    identity_headers=[],
  ).with_metrics(metrics)
  let sync = @envoy_ext_authz.Service::new(_ => Deny(403), allowed_headers=[], identity_headers=[]).with_metrics(
    metrics,
  )
  @async.with_timeout(3000, () => {
    @async.with_task_group(group => {
      let first = group.spawn(() => pending.check(bearer_request))
      let second = group.spawn(() => pending.check(bearer_request))
      entered.acquire()
      entered.acquire()
      assert_eq(metrics.snapshot().in_flight, 2UL)
      first.cancel()
      let stopped = Ok(first.wait()) catch { e => Err(e) }
      assert_true(stopped is Err(@async.WaitedTaskAlreadyCancelled))
      let after_cancel = metrics.snapshot()
      assert_eq(after_cancel.cancelled, 1UL)
      assert_eq(after_cancel.in_flight, 1UL)
      assert_eq(after_cancel.peak_in_flight, 2UL)
      assert_eq(after_cancel.allowed, 0UL)
      assert_eq(after_cancel.policy_unavailable, 0UL)
      assert_eq(sync.check(bearer_request), plain_403)
      let backend = Ok(broken_backend.check(jwt_check())) catch { e => Err(e) }
      let malformed = Ok(broken_backend.check(jwt_check(metadata=b"\x0a\x02x"))) catch {
        e => Err(e)
      }
      assert_true(backend is Err(PolicyUnavailable))
      assert_true(malformed is Err(InvalidRequest))
      assert_eq(metrics.snapshot().in_flight, 1UL)
      gate.release()
      assert_eq(second.wait(), b"\x0a\x00\x1a\x0f*\x0dauthorization")
    })
  })
  let result = metrics.snapshot()
  assert_eq(result.allowed, 1UL)
  assert_eq(result.forbidden, 1UL)
  assert_eq(result.invalid_request, 1UL)
  assert_eq(result.policy_unavailable, 1UL)
  assert_eq(result.cancelled, 1UL)
  assert_eq(result.in_flight, 0UL)
  assert_eq(
    result.unauthenticated + result.request_too_large + result.invalid_decision,
    0UL,
  )
}

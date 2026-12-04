///|
test "metrics handles share updates and snapshots retain their previous values" {
  let metrics = CheckMetrics::new()
  let shared = metrics
  let fresh = CheckMetrics::new()
  let initial = metrics.snapshot()
  metrics.begin()
  shared.begin()
  let both = metrics.snapshot()
  shared.finish(CheckCancelled)
  metrics.finish(CheckAllowed)
  assert_eq(initial.in_flight, 0UL)
  assert_eq(initial.peak_in_flight, 0UL)
  assert_eq(both.in_flight, 2UL)
  assert_eq(both.cancelled, 0UL)
  assert_eq(both.allowed, 0UL)
  let completed = shared.snapshot()
  assert_eq(completed.in_flight, 0UL)
  assert_eq(completed.peak_in_flight, 2UL)
  assert_eq(fresh.snapshot().peak_in_flight, 0UL)
  assert_eq(completed.cancelled, 1UL)
  assert_eq(completed.allowed, 1UL)
  assert_eq(fresh.snapshot().allowed, 0UL)
}

///|
test "an unused handle exports zero for all ten series" {
  let samples = CheckMetrics::new()
    .prometheus_text()
    .split("\n")
    .filter(line => !line.is_empty() && !line.has_prefix("#"))
    .collect()
  assert_eq(samples.length(), 10)
  for sample in samples {
    assert_true(sample.has_suffix(" 0"))
  }
}

///|
test "Prometheus export preserves exact unsigned counts and fixed outcome series" {
  let metrics = CheckMetrics::new()
  let outcomes = [
    CheckAllowed,
    CheckUnauthenticated,
    CheckForbidden,
    CheckInvalidRequest,
    CheckRequestTooLarge,
    CheckInvalidDecision,
    CheckPolicyUnavailable,
    CheckCancelled,
  ]
  for index, outcome in outcomes {
    for _ in 0..<=index {
      metrics.begin()
      metrics.finish(outcome)
    }
  }
  metrics.begin()
  let snapshot = metrics.snapshot()
  assert_eq(snapshot.allowed, 1UL)
  assert_eq(snapshot.unauthenticated, 2UL)
  assert_eq(snapshot.forbidden, 3UL)
  assert_eq(snapshot.invalid_request, 4UL)
  assert_eq(snapshot.request_too_large, 5UL)
  assert_eq(snapshot.invalid_decision, 6UL)
  assert_eq(snapshot.policy_unavailable, 7UL)
  assert_eq(snapshot.cancelled, 8UL)
  assert_eq(snapshot.in_flight, 1UL)
  metrics.allowed = 18446744073709551615UL
  let expected =
    #|# HELP envoy_ext_authz_checks_total Total completed SDK authorization checks by outcome.
    #|# TYPE envoy_ext_authz_checks_total counter
    #|envoy_ext_authz_checks_total{outcome="allowed"} 18446744073709551615
    #|envoy_ext_authz_checks_total{outcome="unauthenticated"} 2
    #|envoy_ext_authz_checks_total{outcome="forbidden"} 3
    #|envoy_ext_authz_checks_total{outcome="invalid_request"} 4
    #|envoy_ext_authz_checks_total{outcome="request_too_large"} 5
    #|envoy_ext_authz_checks_total{outcome="invalid_decision"} 6
    #|envoy_ext_authz_checks_total{outcome="policy_unavailable"} 7
    #|envoy_ext_authz_checks_total{outcome="cancelled"} 8
    #|# HELP envoy_ext_authz_checks_in_flight SDK authorization checks currently executing.
    #|# TYPE envoy_ext_authz_checks_in_flight gauge
    #|envoy_ext_authz_checks_in_flight 1
    #|# HELP envoy_ext_authz_checks_in_flight_peak Maximum concurrent SDK authorization checks observed by this metrics handle.
    #|# TYPE envoy_ext_authz_checks_in_flight_peak gauge
    #|envoy_ext_authz_checks_in_flight_peak 1
    #|
  assert_eq(metrics.prometheus_text(), expected)
}

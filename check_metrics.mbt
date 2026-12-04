///|
priv enum CheckOutcome {
  CheckAllowed
  CheckUnauthenticated
  CheckForbidden
  CheckInvalidRequest
  CheckRequestTooLarge
  CheckInvalidDecision
  CheckPolicyUnavailable
  CheckCancelled
}

///|
/// Counts of completed SDK checks by outcome and the number still executing.
pub struct CheckMetricsSnapshot {
  allowed : UInt64
  unauthenticated : UInt64
  forbidden : UInt64
  invalid_request : UInt64
  request_too_large : UInt64
  invalid_decision : UInt64
  policy_unavailable : UInt64
  cancelled : UInt64
  in_flight : UInt64
  peak_in_flight : UInt64
}

///|
/// Counters shared by services on one event loop. Updates and snapshots are synchronous.
pub struct CheckMetrics {
  priv mut allowed : UInt64
  priv mut unauthenticated : UInt64
  priv mut forbidden : UInt64
  priv mut invalid_request : UInt64
  priv mut request_too_large : UInt64
  priv mut invalid_decision : UInt64
  priv mut policy_unavailable : UInt64
  priv mut cancelled : UInt64
  priv mut in_flight : UInt64
  priv mut peak_in_flight : UInt64
}

///|
/// Start with zero completed and zero in-flight checks.
pub fn CheckMetrics::new() -> CheckMetrics {
  {
    allowed: 0UL,
    unauthenticated: 0UL,
    forbidden: 0UL,
    invalid_request: 0UL,
    request_too_large: 0UL,
    invalid_decision: 0UL,
    policy_unavailable: 0UL,
    cancelled: 0UL,
    in_flight: 0UL,
    peak_in_flight: 0UL,
  }
}

///|
fn CheckMetrics::begin(self : CheckMetrics) -> Unit {
  self.in_flight += 1UL
  if self.in_flight > self.peak_in_flight {
    self.peak_in_flight = self.in_flight
  }
}

///|
fn CheckMetrics::finish(self : CheckMetrics, outcome : CheckOutcome) -> Unit {
  self.in_flight -= 1UL
  match outcome {
    CheckAllowed => self.allowed += 1UL
    CheckUnauthenticated => self.unauthenticated += 1UL
    CheckForbidden => self.forbidden += 1UL
    CheckInvalidRequest => self.invalid_request += 1UL
    CheckRequestTooLarge => self.request_too_large += 1UL
    CheckInvalidDecision => self.invalid_decision += 1UL
    CheckPolicyUnavailable => self.policy_unavailable += 1UL
    CheckCancelled => self.cancelled += 1UL
  }
}

///|
/// Copy every counter and the gauge at one point on the event loop.
pub fn CheckMetrics::snapshot(self : CheckMetrics) -> CheckMetricsSnapshot {
  {
    allowed: self.allowed,
    unauthenticated: self.unauthenticated,
    forbidden: self.forbidden,
    invalid_request: self.invalid_request,
    request_too_large: self.request_too_large,
    invalid_decision: self.invalid_decision,
    policy_unavailable: self.policy_unavailable,
    cancelled: self.cancelled,
    in_flight: self.in_flight,
    peak_in_flight: self.peak_in_flight,
  }
}

///|
/// Render the fixed outcome series and in-flight gauge in Prometheus text format.
pub fn CheckMetrics::prometheus_text(self : CheckMetrics) -> String {
  let s = self.snapshot()
  (
    $|# HELP envoy_ext_authz_checks_total Total completed SDK authorization checks by outcome.
    $|# TYPE envoy_ext_authz_checks_total counter
    $|envoy_ext_authz_checks_total{outcome="allowed"} \{s.allowed}
    $|envoy_ext_authz_checks_total{outcome="unauthenticated"} \{s.unauthenticated}
    $|envoy_ext_authz_checks_total{outcome="forbidden"} \{s.forbidden}
    $|envoy_ext_authz_checks_total{outcome="invalid_request"} \{s.invalid_request}
    $|envoy_ext_authz_checks_total{outcome="request_too_large"} \{s.request_too_large}
    $|envoy_ext_authz_checks_total{outcome="invalid_decision"} \{s.invalid_decision}
    $|envoy_ext_authz_checks_total{outcome="policy_unavailable"} \{s.policy_unavailable}
    $|envoy_ext_authz_checks_total{outcome="cancelled"} \{s.cancelled}
    $|# HELP envoy_ext_authz_checks_in_flight SDK authorization checks currently executing.
    $|# TYPE envoy_ext_authz_checks_in_flight gauge
    $|envoy_ext_authz_checks_in_flight \{s.in_flight}
    $|# HELP envoy_ext_authz_checks_in_flight_peak Maximum concurrent SDK authorization checks observed by this metrics handle.
    $|# TYPE envoy_ext_authz_checks_in_flight_peak gauge
    $|envoy_ext_authz_checks_in_flight_peak \{s.peak_in_flight}
    $|
  )
}

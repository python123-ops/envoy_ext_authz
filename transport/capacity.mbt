///|
/// Shared admission budget for asynchronous listeners on one event loop.
pub struct PolicyCapacity {
  priv idle : @cond_var.Cond
  priv mut limit : Int32
  priv mut in_flight : Int32
  priv mut peak : Int32
  priv mut rejected : UInt64
  priv mut listener_rejected : UInt64
}

///|
pub struct PolicyCapacitySnapshot {
  limit : Int32
  in_flight : Int32
  peak_in_flight : Int32
  rejected : UInt64
  listener_rejected : UInt64
}

///|
/// A zero limit pauses admission. A negative limit is invalid.
pub fn PolicyCapacity::new(
  limit : Int32,
) -> PolicyCapacity raise AsyncServerConfigError {
  guard limit >= 0 else { raise InvalidMaxInFlight }
  {
    idle: @cond_var.Cond(),
    limit,
    in_flight: 0,
    peak: 0,
    rejected: 0UL,
    listener_rejected: 0UL,
  }
}

///|
/// Wait until no policy holds a reservation in this budget. For shutdown,
/// withdraw admission on every listener sharing it before waiting.
/// Response transmission may continue after a policy releases its reservation.
pub async fn PolicyCapacity::wait_idle(self : PolicyCapacity) -> Unit noraise {
  while self.in_flight > 0 {
    self.idle.wait()
  }
}

///|
/// Apply the new limit to subsequent checks. Admitted work keeps its slot.
pub fn PolicyCapacity::set_limit(
  self : PolicyCapacity,
  limit : Int32,
) -> Unit raise AsyncServerConfigError {
  guard limit >= 0 else { raise InvalidMaxInFlight }
  self.limit = limit
}

///|
/// Rejections count checks refused by this budget after listener-local admission checks.
/// Listener rejections count checks stopped by the local limit on any attached listener.
pub fn PolicyCapacity::snapshot(
  self : PolicyCapacity,
) -> PolicyCapacitySnapshot {
  {
    limit: self.limit,
    in_flight: self.in_flight,
    peak_in_flight: self.peak,
    rejected: self.rejected,
    listener_rejected: self.listener_rejected,
  }
}

///|
/// Render capacity gauges and the two admission rejection counters.
pub fn PolicyCapacity::prometheus_text(self : PolicyCapacity) -> String {
  let s = self.snapshot()
  (
    $|# HELP envoy_ext_authz_capacity_limit Current admission limit of this shared budget.
    $|# TYPE envoy_ext_authz_capacity_limit gauge
    $|envoy_ext_authz_capacity_limit \{s.limit}
    $|# HELP envoy_ext_authz_capacity_in_flight Checks holding a slot in this budget.
    $|# TYPE envoy_ext_authz_capacity_in_flight gauge
    $|envoy_ext_authz_capacity_in_flight \{s.in_flight}
    $|# HELP envoy_ext_authz_capacity_in_flight_peak Maximum simultaneous reservations since this budget was created.
    $|# TYPE envoy_ext_authz_capacity_in_flight_peak gauge
    $|envoy_ext_authz_capacity_in_flight_peak \{s.peak_in_flight}
    $|# HELP envoy_ext_authz_capacity_rejected_total Checks refused by this shared budget.
    $|# TYPE envoy_ext_authz_capacity_rejected_total counter
    $|envoy_ext_authz_capacity_rejected_total \{s.rejected}
    $|# HELP envoy_ext_authz_capacity_listener_rejected_total Checks refused by a listener-local concurrency limit before shared admission.
    $|# TYPE envoy_ext_authz_capacity_listener_rejected_total counter
    $|envoy_ext_authz_capacity_listener_rejected_total \{s.listener_rejected}
    $|
  )
}

///|
fn PolicyCapacity::try_acquire(
  self : PolicyCapacity,
  listener_full~ : Bool = false,
) -> Bool {
  if listener_full {
    self.listener_rejected += 1UL
    return false
  }
  if self.in_flight >= self.limit {
    self.rejected += 1UL
    return false
  }
  self.in_flight += 1
  self.peak = self.peak.max(self.in_flight)
  true
}

///|
fn PolicyCapacity::release(self : PolicyCapacity) -> Unit {
  self.in_flight -= 1
  if self.in_flight == 0 {
    self.idle.broadcast()
  }
}

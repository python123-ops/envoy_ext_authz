///|
/// Shared admission budget for asynchronous listeners on one event loop.
pub struct PolicyCapacity {
  priv mut limit : Int32
  priv mut in_flight : Int32
  priv mut peak : Int32
  priv mut rejected : UInt64
}

///|
pub struct PolicyCapacitySnapshot {
  limit : Int32
  in_flight : Int32
  peak_in_flight : Int32
  rejected : UInt64
}

///|
/// A zero limit pauses admission. A negative limit is invalid.
pub fn PolicyCapacity::new(
  limit : Int32,
) -> PolicyCapacity raise AsyncServerConfigError {
  guard limit >= 0 else { raise InvalidMaxInFlight }
  { limit, in_flight: 0, peak: 0, rejected: 0UL, }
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
pub fn PolicyCapacity::snapshot(
  self : PolicyCapacity,
) -> PolicyCapacitySnapshot {
  {
    limit: self.limit,
    in_flight: self.in_flight,
    peak_in_flight: self.peak,
    rejected: self.rejected,
  }
}

///|
fn PolicyCapacity::try_acquire(self : PolicyCapacity) -> Bool {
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
}

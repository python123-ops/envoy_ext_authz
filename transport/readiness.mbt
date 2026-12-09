///|
/// Shared readiness state for servers created through this handle. Health
/// probes and admission to Authorization.Check read the same status.
pub struct Readiness {
  priv health : @health.HealthService
  priv mut retired : Bool
}

///|
/// Start with both the overall server and the authorization service NOT_SERVING.
pub fn Readiness::new() -> Readiness {
  let state = { health: @health.HealthService::new(), retired: false, }
  state.set_ready(false)
  state
}

///|
/// Update both gRPC health names and admission for subsequent checks.
/// Policy calls already admitted continue to completion or cancellation.
pub fn Readiness::set_ready(self : Readiness, ready : Bool) -> Unit {
  if self.retired {
    return
  }
  let status : @health.ServingStatus = if ready { Serving } else { NotServing }
  self.health.set_status("", status)
  self.health.set_status(authorization_service_name, status)
}

///|
/// Permanently withdraw this handle and all listeners sharing it from service.
/// Subsequent readiness updates have no effect. Admitted checks continue, and
/// the owner can close the listener after traffic has drained.
pub fn Readiness::retire(self : Readiness) -> Unit {
  self.set_ready(false)
  self.retired = true
}

///|
/// Withdraw this readiness handle permanently and wait for the supplied shared
/// policy budget. Use the same readiness and budget on all participating
/// listeners. A nonpositive timeout checks occupancy immediately. False means
/// the wait expired with work outstanding. Admitted policies continue running.
pub async fn Readiness::retire_and_wait(
  self : Readiness,
  budget : PolicyCapacity,
  timeout_ms~ : Int32,
) -> Bool {
  self.retire()
  if budget.snapshot().in_flight == 0 {
    return true
  }
  if timeout_ms <= 0 {
    return false
  }
  @async.with_timeout_opt(timeout_ms, () => budget.wait_idle()) is Some(_)
}

///|
/// Register Authorization.Check and grpc.health.v1.Health (Check and Watch).
pub fn Readiness::new_server(
  self : Readiness,
  service : @authz.Service,
) -> @grpc.GrpcServer {
  make_server(() => service, Some(self))
}

///|
/// Register an async authorization policy and gRPC health on the same server.
/// Readiness is checked before a policy takes an in-flight slot.
pub fn Readiness::new_async_server(
  self : Readiness,
  service : @authz.AsyncService,
  policy_timeout_ms~ : Int32 = default_policy_timeout_ms,
  max_in_flight~ : Int32 = default_max_in_flight,
  shared_capacity? : PolicyCapacity,
) -> @grpc.GrpcServer raise AsyncServerConfigError {
  make_async_server(
    () => service,
    Some(self),
    policy_timeout_ms,
    max_in_flight,
    shared_capacity,
  )
}

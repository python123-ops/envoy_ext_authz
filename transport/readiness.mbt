///|
/// Shared readiness state for servers created through this handle. Health
/// probes and admission to Authorization.Check read the same status.
pub struct Readiness {
  priv health : @health.HealthService
  priv mut retired : Bool
}

///|
/// Temporarily unready listeners can resume. Retired listeners cannot.
#derive(Eq, Debug)
pub(all) enum ReadinessState {
  NotReady
  Ready
  Retired
}

///|
/// Inspect the current admission state independently of policy capacity.
pub fn Readiness::state(self : Readiness) -> ReadinessState {
  if self.retired {
    Retired
  } else if self.health.check(authorization_service_name) is Serving {
    Ready
  } else {
    NotReady
  }
}

///|
/// Render all three fixed readiness series. Only the current state has value 1.
pub fn Readiness::prometheus_text(self : Readiness) -> String {
  let (not_ready, ready, retired) = match self.state() {
    NotReady => (1, 0, 0)
    Ready => (0, 1, 0)
    Retired => (0, 0, 1)
  }
  (
    $|# HELP envoy_ext_authz_readiness_state Current admission state of the authorization listeners sharing this handle.
    $|# TYPE envoy_ext_authz_readiness_state gauge
    $|envoy_ext_authz_readiness_state{state="not_ready"} \{not_ready}
    $|envoy_ext_authz_readiness_state{state="ready"} \{ready}
    $|envoy_ext_authz_readiness_state{state="retired"} \{retired}
    $|
  )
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

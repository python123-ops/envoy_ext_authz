///|
/// Shared readiness state for servers created through this handle. Health
/// probes and admission to Authorization.Check read the same status.
pub struct Readiness {
  priv health : @health.HealthService
  priv mut retired : Bool
  priv mut withdrawals : UInt64
  priv withdrawn : @cond_var.Cond
  priv mut not_ready_rejected : UInt64
  priv mut retired_rejected : UInt64
  priv on_not_ready : (() -> Unit)?
}

///|
pub struct ReadinessSnapshot {
  state : ReadinessState
  not_ready_rejected : UInt64
  retired_rejected : UInt64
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
/// Observe the gate and its cumulative refusals across all listeners sharing this handle.
pub fn Readiness::snapshot(self : Readiness) -> ReadinessSnapshot {
  {
    state: self.state(),
    not_ready_rejected: self.not_ready_rejected,
    retired_rejected: self.retired_rejected,
  }
}

///|
fn Readiness::try_admit(self : Readiness) -> Bool {
  match self.state() {
    Ready => true
    NotReady => {
      self.not_ready_rejected += 1UL
      if self.on_not_ready is Some(record) {
        record()
      }
      false
    }
    Retired => {
      self.retired_rejected += 1UL
      false
    }
  }
}

///|
/// Render the current readiness state and checks refused by the readiness gate.
pub fn Readiness::prometheus_text(self : Readiness) -> String {
  let s = self.snapshot()
  let (not_ready, ready, retired) = match s.state {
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
    $|# HELP envoy_ext_authz_readiness_rejected_total Authorization checks refused by readiness state at admission.
    $|# TYPE envoy_ext_authz_readiness_rejected_total counter
    $|envoy_ext_authz_readiness_rejected_total{state="not_ready"} \{s.not_ready_rejected}
    $|envoy_ext_authz_readiness_rejected_total{state="retired"} \{s.retired_rejected}
    $|
  )
}

///|
/// Start with both the overall server and the authorization service NOT_SERVING.
pub fn Readiness::new() -> Readiness {
  new_readiness()
}

///|
fn new_readiness(on_not_ready? : () -> Unit) -> Readiness {
  let state = {
    health: @health.HealthService::new(),
    retired: false,
    withdrawals: 0UL,
    withdrawn: @cond_var.Cond(),
    not_ready_rejected: 0UL,
    retired_rejected: 0UL,
    on_not_ready,
  }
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
  if !ready && self.state() is Ready {
    self.withdrawals += 1UL
    self.withdrawn.broadcast()
  }
  let status : @health.ServingStatus = if ready { Serving } else { NotServing }
  self.health.set_status("", status)
  self.health.set_status(authorization_service_name, status)
}

///|
/// Permanently withdraw this handle and all listeners sharing it from service.
/// Subsequent readiness updates have no effect. Listeners configured with
/// cancel_stale_checks also request cancellation of admitted checks.
pub fn Readiness::retire(self : Readiness) -> Unit {
  self.set_ready(false)
  self.retired = true
}

///|
/// Withdraw this readiness handle permanently and wait for the supplied shared
/// policy budget. Use the same readiness and budget on all participating
/// listeners. A nonpositive timeout checks occupancy immediately. False means
/// the wait expired with work outstanding, including cancellation cleanup.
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

///|
/// A gRPC server whose Check handler can switch to a new authorization service.
pub struct ReloadableServer[T] {
  server : @grpc.GrpcServer
  priv set_service : (T) -> Unit
  priv result_guard : AsyncResultGuard?
}

///|
/// Count completed policy responses discarded before sending. None means
/// this listener does not check for replacements or withdrawals at completion.
pub fn[T] ReloadableServer::discarded_results(
  self : ReloadableServer[T],
) -> UInt64? {
  self.result_guard.map(g => g.discarded)
}

///|
/// Replace the service for subsequent checks. Calls already executing keep
/// their captured service through authorization and response validation.
pub fn[T] ReloadableServer::replace_service(
  self : ReloadableServer[T],
  next : T,
) -> Unit {
  (self.set_service)(next)
  if self.result_guard is Some(g) {
    g.replacements += 1UL
  }
}

///|
/// Create a server with a replaceable synchronous service. Passing readiness
/// registers gRPC health checks and gates admission on the supplied state.
pub fn new_reloadable_server(
  initial : @authz.Service,
  readiness? : Readiness,
) -> ReloadableServer[@authz.Service] {
  let mut current = initial
  let server = make_server(() => current, readiness)
  { server, set_service: next => current = next, result_guard: None, }
}

///|
/// Create an asynchronous server with a replaceable service. All service
/// versions share the server's readiness, concurrency limit and timeout.
/// With reject_stale_results, a replacement or readiness withdrawal during
/// evaluation invalidates both allow and deny responses with UNAVAILABLE.
pub fn new_reloadable_async_server(
  initial : @authz.AsyncService,
  readiness? : Readiness,
  policy_timeout_ms~ : Int32 = default_policy_timeout_ms,
  max_in_flight~ : Int32 = default_max_in_flight,
  shared_capacity? : PolicyCapacity,
  reject_stale_results~ : Bool = false,
) -> ReloadableServer[@authz.AsyncService] raise AsyncServerConfigError {
  let mut current = initial
  let result_guard : AsyncResultGuard? = if reject_stale_results {
    Some({ replacements: 0UL, discarded: 0UL, })
  } else {
    None
  }
  let server = make_async_server(
    () => current,
    readiness,
    policy_timeout_ms,
    max_in_flight,
    shared_capacity,
    result_guard?,
  )
  { server, set_service: next => current = next, result_guard, }
}

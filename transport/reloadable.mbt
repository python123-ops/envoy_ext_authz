///|
/// A gRPC server whose Check handler can switch to a new authorization service.
pub struct ReloadableServer[T] {
  server : @grpc.GrpcServer
  priv set_service : (T) -> Unit
}

///|
/// Replace the service for subsequent checks. Calls already executing keep
/// their captured service through authorization and response validation.
pub fn[T] ReloadableServer::replace_service(
  self : ReloadableServer[T],
  next : T,
) -> Unit {
  (self.set_service)(next)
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
  { server, set_service: next => current = next, }
}

///|
/// Create an asynchronous server with a replaceable service. All service
/// versions share the server's readiness, concurrency limit and timeout.
pub fn new_reloadable_async_server(
  initial : @authz.AsyncService,
  readiness? : Readiness,
  policy_timeout_ms~ : Int32 = default_policy_timeout_ms,
  max_in_flight~ : Int32 = default_max_in_flight,
  shared_capacity? : PolicyCapacity,
) -> ReloadableServer[@authz.AsyncService] raise AsyncServerConfigError {
  let mut current = initial
  let server = make_async_server(
    () => current,
    readiness,
    policy_timeout_ms,
    max_in_flight,
    shared_capacity,
  )
  { server, set_service: next => current = next, }
}

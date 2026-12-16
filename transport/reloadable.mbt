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
/// Count pending checks stopped by replacement or readiness withdrawal.
/// None means neither immediate nor manual cancellation is enabled.
pub fn[T] ReloadableServer::cancelled_stale_checks(
  self : ReloadableServer[T],
) -> UInt64? {
  guard self.result_guard is Some(g) && (g.replaced is Some(_) || g.manual) else {
    return None
  }
  Some(g.cancelled)
}

///|
/// Replace the service for subsequent checks. Existing calls either finish
/// with their captured service or receive cancellation when opted in.
pub fn[T] ReloadableServer::replace_service(
  self : ReloadableServer[T],
  next : T,
) -> Unit {
  (self.set_service)(next)
  if self.result_guard is Some(g) {
    g.replacements += 1UL
    if g.replaced is Some(signal) {
      signal.broadcast()
    }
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
/// cancel_stale_checks also cancels pending evaluations and implies the
/// result check. Capacity is held until the policy's cleanup completes.
/// manual_stale_cancellation enables the result check and lets the caller
/// request cancellation on a stale snapshot. Choose at most one mode.
pub fn new_reloadable_async_server(
  initial : @authz.AsyncService,
  readiness? : Readiness,
  policy_timeout_ms~ : Int32 = default_policy_timeout_ms,
  max_in_flight~ : Int32 = default_max_in_flight,
  shared_capacity? : PolicyCapacity,
  reject_stale_results~ : Bool = false,
  cancel_stale_checks~ : Bool = false,
  manual_stale_cancellation~ : Bool = false,
) -> ReloadableServer[@authz.AsyncService] raise AsyncServerConfigError {
  if cancel_stale_checks && manual_stale_cancellation {
    raise ConflictingStaleCancellationModes
  }
  let mut current = initial
  let result_guard : AsyncResultGuard? = if reject_stale_results ||
    cancel_stale_checks ||
    manual_stale_cancellation {
    Some({
      readiness,
      manual: manual_stale_cancellation,
      current: CheckBatch::new((0UL, 0UL), manual=manual_stale_cancellation),
      previous: Map([]),
      replacements: 0UL,
      discarded: 0UL,
      cancelled: 0UL,
      replaced: if cancel_stale_checks {
        Some(@cond_var.Cond())
      } else {
        None
      },
    })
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

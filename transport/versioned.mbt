///|
/// Result of comparing a proposed policy revision with the installed revision.
#derive(Eq, Debug)
pub(all) enum PolicyUpdate {
  Applied
  AlreadyCurrent
  Stale
}

///|
priv struct PolicyInstallation[T] {
  handle : ReloadableServer[T]
  mut revision : UInt64
}

///|
/// A gRPC server that accepts policy replacements in increasing revision order.
pub struct VersionedServer[T] {
  server : @grpc.GrpcServer
  priv policy : PolicyInstallation[T]
}

///|
fn[T] versioned(
  handle : ReloadableServer[T],
  revision : UInt64,
) -> VersionedServer[T] {
  { server: handle.server, policy: { handle, revision, }, }
}

///|
/// Return the revision of the installed authorization service.
pub fn[T] VersionedServer::current_revision(
  self : VersionedServer[T],
) -> UInt64 {
  self.policy.revision
}

///|
/// Count discarded responses for this listener across installed revisions.
pub fn[T] VersionedServer::discarded_results(
  self : VersionedServer[T],
) -> UInt64? {
  self.policy.handle.discarded_results()
}

///|
/// Count stale checks cancelled across installed revisions on this listener.
pub fn[T] VersionedServer::cancelled_stale_checks(
  self : VersionedServer[T],
) -> UInt64? {
  self.policy.handle.cancelled_stale_checks()
}

///|
/// Install the proposed service only when its revision is greater. An equal
/// revision returns AlreadyCurrent without comparing service contents.
/// Comparison and installation run synchronously on the server's event loop.
pub fn[T] VersionedServer::replace_if_newer(
  self : VersionedServer[T],
  next : T,
  revision~ : UInt64,
) -> PolicyUpdate {
  let current = self.policy.revision
  if revision < current {
    Stale
  } else if revision == current {
    AlreadyCurrent
  } else {
    self.policy.handle.replace_service(next)
    self.policy.revision = revision
    Applied
  }
}

///|
/// Start a synchronous service at the supplied policy revision.
pub fn new_versioned_server(
  initial : @authz.Service,
  revision~ : UInt64,
  readiness? : Readiness,
) -> VersionedServer[@authz.Service] {
  versioned(new_reloadable_server(initial, readiness?), revision)
}

///|
/// Start an asynchronous service at the supplied policy revision. Replacements
/// retain the server's readiness, concurrency limit and timeout.
/// With reject_stale_results, only installed revisions and readiness
/// withdrawals invalidate pending decisions. Equal and older writes do not.
/// cancel_stale_checks also requests cooperative cancellation of obsolete work.
/// Use manual_stale_cancellation instead for explicit cancellation via
/// stale_checks(). Both cancellation modes imply reject_stale_results.
pub fn new_versioned_async_server(
  initial : @authz.AsyncService,
  revision~ : UInt64,
  readiness? : Readiness,
  policy_timeout_ms~ : Int32 = default_policy_timeout_ms,
  max_in_flight~ : Int32 = default_max_in_flight,
  shared_capacity? : PolicyCapacity,
  reject_stale_results~ : Bool = false,
  cancel_stale_checks~ : Bool = false,
  manual_stale_cancellation~ : Bool = false,
) -> VersionedServer[@authz.AsyncService] raise AsyncServerConfigError {
  let handle = new_reloadable_async_server(
    initial,
    readiness?,
    policy_timeout_ms~,
    max_in_flight~,
    shared_capacity?,
    reject_stale_results~,
    cancel_stale_checks~,
    manual_stale_cancellation~,
  )
  versioned(handle, revision)
}

///|
/// A versioned authorization server backed by an exclusively held checkpoint.
pub struct CheckpointServer[T] {
  server : @grpc.GrpcServer
  priv live : VersionedServer[T]
  priv store : CheckpointStore
  priv gate : RevisionGate?
  priv build : (Bytes) -> T raise
}

///|
pub fn[T] CheckpointServer::current_revision(
  self : CheckpointServer[T],
) -> UInt64 {
  self.live.current_revision()
}

///|
/// Discarded async responses since startup, or None if the guard is disabled.
pub fn[T] CheckpointServer::discarded_results(
  self : CheckpointServer[T],
) -> UInt64? {
  self.live.discarded_results()
}

///|
/// Count stale checks cancelled since startup, or None if disabled.
pub fn[T] CheckpointServer::cancelled_stale_checks(
  self : CheckpointServer[T],
) -> UInt64? {
  self.live.cancelled_stale_checks()
}

///|
/// Return revision and payload digest from a single committed snapshot.
pub fn[T] CheckpointServer::current_identity(
  self : CheckpointServer[T],
) -> PolicyIdentity {
  self.store.current().identity()
}

///|
/// Stop new publications for this server and wait for admitted updates.
/// Authorization checks continue. True means the final identity can be read,
/// even if some writers failed. A timed-out wait can be repeated.
pub async fn[T] CheckpointServer::drain_updates(
  self : CheckpointServer[T],
  timeout_ms? : Int32,
) -> Bool {
  self.store.drain_updates(timeout_ms?)
}

///|
/// Compile the snapshot, commit it to disk, then install it for new checks.
/// A failed build or write leaves the previously installed service in place.
/// For valid candidates, reject_conflicts detects reuse of the installed revision
/// with different payload bytes, including after checkpoint recovery.
/// Supply expected_revision to publish only against that installed base.
/// expected_identity also verifies the SHA-256 digest of the installed payload.
/// Read-only handles, missing required bases and exhausted update capacity
/// are rejected before compilation.
pub async fn[T] CheckpointServer::apply(
  self : CheckpointServer[T],
  snapshot : PolicySnapshot,
  reject_conflicts~ : Bool = false,
  expected_revision? : UInt64,
  expected_identity? : PolicyIdentity,
) -> PolicyUpdate {
  self.store.commit_if_newer(
    snapshot,
    reject_conflicts~,
    expected_revision?,
    expected_identity?,
    () => {
      guard snapshot.payload.length() <= checkpoint_max_payload_bytes else {
        raise CheckpointStoreError::InvalidSnapshotSize
      }
      let next = (self.build)(snapshot.payload)
      // Install only after the file commit, under the same writer lock.
      () => {
        ignore(self.live.replace_if_newer(next, revision=snapshot.revision))
        if self.gate is Some(gate) {
          gate.refresh(snapshot)
        }
      }
    },
  )
}

///|
async fn[T, R] with_checkpoint(
  directory : String,
  build : (Bytes) -> T raise,
  start : (T, UInt64, Readiness?) -> VersionedServer[T] raise,
  run : async (CheckpointServer[T]) -> R,
  requirement? : CheckpointRequirement,
  write_policy~ : CheckpointWritePolicy,
  max_concurrent_updates? : Int32,
  update_queue_timeout_ms? : Int32,
  readiness? : Readiness,
  ready_at_revision? : UInt64,
  ready_at_identity? : PolicyIdentity,
) -> R {
  let target : CheckpointRequirement? = match
    (ready_at_revision, ready_at_identity) {
    (None, None) => None
    (Some(minimum), None) => Some(MinimumRevision(minimum))
    (None, Some(identity)) => Some(ExactIdentity(identity))
    (Some(_), Some(_)) => raise ConflictingReadinessModes
  }
  if readiness is Some(_) && target is Some(_) {
    raise ConflictingReadinessModes
  }
  let store = CheckpointStore::open(
    directory,
    requirement?,
    write_policy~,
    max_concurrent_updates?,
    update_queue_timeout_ms?,
  )
  defer store.close()
  let initial = store.current()
  let gate = target.map(RevisionGate::new)
  let health = match gate {
    Some(g) => Some(g.health)
    None => readiness
  }
  let live = start(build(initial.payload), initial.revision, health)
  if gate is Some(g) {
    g.refresh(initial)
  }
  run({ server: live.server, live, store, build, gate, })
}

///|
/// Restore and compile the saved service before handing the server to run.
/// The optional startup requirement is checked before build and run.
/// The write policy applies to all calls to apply within this callback.
/// Run the listener and update tasks within the callback's lifetime.
/// max_concurrent_updates includes compiling, queued and committing updates.
/// update_queue_timeout_ms bounds only the wait after compilation.
/// Use ready_at_revision instead of manual readiness to gate health and
/// new checks on the installed revision while allowing policy updates.
/// ready_at_identity requires an exact revision and payload digest, even
/// after a newer checkpoint is committed. Select only one readiness mode.
pub async fn[R] with_checkpoint_server(
  directory : String,
  build : (Bytes) -> @authz.Service raise,
  run : async (CheckpointServer[@authz.Service]) -> R,
  requirement? : CheckpointRequirement,
  write_policy~ : CheckpointWritePolicy = AllowUnconditional,
  max_concurrent_updates? : Int32,
  update_queue_timeout_ms? : Int32,
  readiness? : Readiness,
  ready_at_revision? : UInt64,
  ready_at_identity? : PolicyIdentity,
) -> R {
  with_checkpoint(
    directory,
    build,
    (service, revision, readiness) => {
      new_versioned_server(service, revision~, readiness?)
    },
    run,
    requirement?,
    write_policy~,
    max_concurrent_updates?,
    update_queue_timeout_ms?,
    readiness?,
    ready_at_revision?,
    ready_at_identity?,
  )
}

///|
/// Restore an asynchronous authorization service and keep admission limits
/// shared across all subsequent checkpoint updates.
/// max_concurrent_updates limits publications independently of check admission.
/// update_queue_timeout_ms limits writer lock waits, independently of policy_timeout_ms.
/// Select at most one of readiness, ready_at_revision and ready_at_identity.
/// The optional startup requirement is checked before build and run.
/// The write policy applies to all calls to apply within this callback.
/// Enable reject_stale_results to discard decisions spanning an installed
/// revision change or a withdrawal from readiness, even after recovery.
/// cancel_stale_checks additionally cancels pending policies at these events.
/// Use manual_stale_cancellation instead for explicit cancellation via
/// stale_checks(). Both cancellation modes imply reject_stale_results.
pub async fn[R] with_checkpoint_async_server(
  directory : String,
  build : (Bytes) -> @authz.AsyncService raise,
  run : async (CheckpointServer[@authz.AsyncService]) -> R,
  requirement? : CheckpointRequirement,
  write_policy~ : CheckpointWritePolicy = AllowUnconditional,
  max_concurrent_updates? : Int32,
  update_queue_timeout_ms? : Int32,
  readiness? : Readiness,
  ready_at_revision? : UInt64,
  ready_at_identity? : PolicyIdentity,
  policy_timeout_ms~ : Int32 = default_policy_timeout_ms,
  max_in_flight~ : Int32 = default_max_in_flight,
  shared_capacity? : PolicyCapacity,
  reject_stale_results~ : Bool = false,
  cancel_stale_checks~ : Bool = false,
  manual_stale_cancellation~ : Bool = false,
) -> R {
  with_checkpoint(
    directory,
    build,
    (service, revision, readiness) => {
      new_versioned_async_server(
        service,
        revision~,
        readiness?,
        policy_timeout_ms~,
        max_in_flight~,
        shared_capacity?,
        reject_stale_results~,
        cancel_stale_checks~,
        manual_stale_cancellation~,
      )
    },
    run,
    requirement?,
    write_policy~,
    max_concurrent_updates?,
    update_queue_timeout_ms?,
    readiness?,
    ready_at_revision?,
    ready_at_identity?,
  )
}

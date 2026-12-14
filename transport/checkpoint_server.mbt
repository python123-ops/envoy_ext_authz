///|
/// A versioned authorization server backed by an exclusively held checkpoint.
pub struct CheckpointServer[T] {
  server : @grpc.GrpcServer
  priv live : VersionedServer[T]
  priv store : CheckpointStore
  priv build : (Bytes) -> T raise
}

///|
pub fn[T] CheckpointServer::current_revision(
  self : CheckpointServer[T],
) -> UInt64 {
  self.live.current_revision()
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
      () => ignore(self.live.replace_if_newer(next, revision=snapshot.revision))
    },
  )
}

///|
async fn[T, R] with_checkpoint(
  directory : String,
  build : (Bytes) -> T raise,
  start : (T, UInt64) -> VersionedServer[T] raise,
  run : async (CheckpointServer[T]) -> R,
  requirement? : CheckpointRequirement,
  write_policy~ : CheckpointWritePolicy,
  max_concurrent_updates? : Int32,
  update_queue_timeout_ms? : Int32,
) -> R {
  let store = CheckpointStore::open(
    directory,
    requirement?,
    write_policy~,
    max_concurrent_updates?,
    update_queue_timeout_ms?,
  )
  defer store.close()
  let initial = store.current()
  let live = start(build(initial.payload), initial.revision)
  run({ server: live.server, live, store, build, })
}

///|
/// Restore and compile the saved service before handing the server to run.
/// The optional startup requirement is checked before build and run.
/// The write policy applies to all calls to apply within this callback.
/// Run the listener and update tasks within the callback's lifetime.
/// max_concurrent_updates includes compiling, queued and committing updates.
/// update_queue_timeout_ms bounds only the wait after compilation.
pub async fn[R] with_checkpoint_server(
  directory : String,
  build : (Bytes) -> @authz.Service raise,
  run : async (CheckpointServer[@authz.Service]) -> R,
  requirement? : CheckpointRequirement,
  write_policy~ : CheckpointWritePolicy = AllowUnconditional,
  max_concurrent_updates? : Int32,
  update_queue_timeout_ms? : Int32,
  readiness? : Readiness,
) -> R {
  with_checkpoint(
    directory,
    build,
    (service, revision) => new_versioned_server(service, revision~, readiness?),
    run,
    requirement?,
    write_policy~,
    max_concurrent_updates?,
    update_queue_timeout_ms?,
  )
}

///|
/// Restore an asynchronous authorization service and keep admission limits
/// shared across all subsequent checkpoint updates.
/// max_concurrent_updates limits publications independently of check admission.
/// update_queue_timeout_ms limits writer lock waits, independently of policy_timeout_ms.
/// The optional startup requirement is checked before build and run.
/// The write policy applies to all calls to apply within this callback.
pub async fn[R] with_checkpoint_async_server(
  directory : String,
  build : (Bytes) -> @authz.AsyncService raise,
  run : async (CheckpointServer[@authz.AsyncService]) -> R,
  requirement? : CheckpointRequirement,
  write_policy~ : CheckpointWritePolicy = AllowUnconditional,
  max_concurrent_updates? : Int32,
  update_queue_timeout_ms? : Int32,
  readiness? : Readiness,
  policy_timeout_ms~ : Int32 = default_policy_timeout_ms,
  max_in_flight~ : Int32 = default_max_in_flight,
  shared_capacity? : PolicyCapacity,
) -> R {
  with_checkpoint(
    directory,
    build,
    (service, revision) => {
      new_versioned_async_server(
        service,
        revision~,
        readiness?,
        policy_timeout_ms~,
        max_in_flight~,
        shared_capacity?,
      )
    },
    run,
    requirement?,
    write_policy~,
    max_concurrent_updates?,
    update_queue_timeout_ms?,
  )
}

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
/// Compile the snapshot, commit it to disk, then install it for new checks.
/// A failed build or write leaves the previously installed service in place.
/// For valid candidates, reject_conflicts detects reuse of the installed revision
/// with different payload bytes, including after checkpoint recovery.
/// Supply expected_revision to publish only against that installed base.
/// expected_identity also verifies the SHA-256 digest of the installed payload.
/// Read-only handles and missing required bases are rejected before compilation.
pub async fn[T] CheckpointServer::apply(
  self : CheckpointServer[T],
  snapshot : PolicySnapshot,
  reject_conflicts~ : Bool = false,
  expected_revision? : UInt64,
  expected_identity? : PolicyIdentity,
) -> PolicyUpdate {
  let allowed = Ok(
    self.store.check_write_policy(expected_revision, expected_identity),
  ) catch {
    err => Err(err)
  }
  if allowed is Err(err) {
    self.store.record_update_error(err)
    raise err
  }
  let next = {
    errdefer {
      let s = self.store.metrics
      self.store.metrics = {
        ..s,
        invalid_candidate: s.invalid_candidate + 1UL,
      }
    }
    guard snapshot.payload.length() <= checkpoint_max_payload_bytes else {
      raise CheckpointStoreError::InvalidSnapshotSize
    }
    (self.build)(snapshot.payload)
  }
  // Switch the compiled service under the same writer lock as the file commit.
  self.store.commit_if_newer(
    snapshot,
    reject_conflicts~,
    expected_revision?,
    expected_identity?,
    () => ignore(self.live.replace_if_newer(next, revision=snapshot.revision)),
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
) -> R {
  let store = CheckpointStore::open(directory, requirement?, write_policy~)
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
pub async fn[R] with_checkpoint_server(
  directory : String,
  build : (Bytes) -> @authz.Service raise,
  run : async (CheckpointServer[@authz.Service]) -> R,
  requirement? : CheckpointRequirement,
  write_policy~ : CheckpointWritePolicy = AllowUnconditional,
  readiness? : Readiness,
) -> R {
  with_checkpoint(
    directory,
    build,
    (service, revision) => new_versioned_server(service, revision~, readiness?),
    run,
    requirement?,
    write_policy~,
  )
}

///|
/// Restore an asynchronous authorization service and keep admission limits
/// shared across all subsequent checkpoint updates.
/// The optional startup requirement is checked before build and run.
/// The write policy applies to all calls to apply within this callback.
pub async fn[R] with_checkpoint_async_server(
  directory : String,
  build : (Bytes) -> @authz.AsyncService raise,
  run : async (CheckpointServer[@authz.AsyncService]) -> R,
  requirement? : CheckpointRequirement,
  write_policy~ : CheckpointWritePolicy = AllowUnconditional,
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
  )
}

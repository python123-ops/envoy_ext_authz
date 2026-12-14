///|
#derive(Debug)
pub(all) suberror CheckpointStoreError {
  DirectoryRequired
  NotRegularFile
  StoreBusy
  StoreClosed
  SnapshotAlreadyExists
  InvalidSnapshotSize
  InvalidSnapshotHeader
  InvalidSnapshotDigest
}

///|
/// The installed revision was reused with different payload bytes.
#derive(Debug)
pub(all) suberror CheckpointRevisionConflict {
  ConflictingRevision(UInt64)
}

///|
/// The caller's expected revision and the installed revision, respectively.
#derive(Debug)
pub(all) suberror CheckpointPreconditionError {
  BaseRevisionMismatch(UInt64, UInt64)
}

///|
/// The expected identity differs from the installed checkpoint at this revision.
#derive(Debug)
pub(all) suberror CheckpointIdentityError {
  BaseIdentityMismatch(UInt64)
}

///|
/// A deployment-supplied condition checked once when opening a checkpoint.
#derive(Eq, Debug)
pub(all) enum CheckpointRequirement {
  MinimumRevision(UInt64)
  ExactIdentity(PolicyIdentity)
}

///|
/// The minimum and actual revision, or the revision of an unexpected policy.
#derive(Debug)
pub(all) suberror CheckpointRequirementError {
  RevisionBelowMinimum(UInt64, UInt64)
  UnexpectedCheckpoint(UInt64)
}

///|
/// A per-handle rule for updates after initialization or recovery.
/// Both required-base modes also reject conflicting equal revisions.
#derive(Eq, Debug)
pub(all) enum CheckpointWritePolicy {
  AllowUnconditional
  RequireBaseRevision
  RequireBaseIdentity
  ReadOnly
}

///|
#derive(Debug)
pub(all) suberror CheckpointWriteError {
  MissingBaseRevision
  MissingBaseIdentity
  ReadOnlyCheckpoint
}

///|
/// A configured limit must be positive. Saturation rejects an update before
/// building its service or waiting for disk access.
#derive(Debug)
pub(all) suberror CheckpointUpdateLimitError {
  InvalidUpdateLimit(Int32)
  UpdateLimitReached(Int32)
}

///|
/// The queue timeout is measured in milliseconds, only while waiting for the
/// writer lock. A timed-out update never starts a file commit.
#derive(Debug)
pub(all) suberror CheckpointQueueError {
  InvalidUpdateQueueTimeout(Int32)
  UpdateQueueTimeout(Int32)
}

///|
/// This handle has stopped admitting policy publications.
#derive(Debug)
pub(all) suberror CheckpointDrainError {
  UpdatesDraining
}

///|
/// An exclusive, process-restart checkpoint in a trusted local directory.
pub struct CheckpointStore {
  priv write_policy : CheckpointWritePolicy
  priv max_concurrent_updates : Int32?
  priv update_queue_timeout_ms : Int32?
  priv mut metrics : CheckpointMetricsSnapshot
  priv snapshot_path : String
  priv pending_path : String
  priv lock_file : @fs.File
  priv mutex : @async.Mutex
  priv updates_idle : @cond_var.Cond
  priv mut closed : Bool
  priv mut snapshot : PolicySnapshot
}

///|
async fn checkpoint_entry_kind(path : String) -> @fs.FileKind? {
  Some(@fs.kind(path, follow_symlink=false)) catch {
    @os_error.OSError(_) as err if err.is_ENOENT() => None
    err => raise err
  }
}

///|
async fn read_committed_checkpoint(path : String) -> PolicySnapshot {
  guard @fs.kind(path, follow_symlink=false) is Regular else {
    raise NotRegularFile
  }
  let file = @fs.open(path, mode=ReadOnly)
  defer file.close()
  guard file.kind() is Regular else { raise NotRegularFile }
  let size = file.size()
  guard size > 0L && size <= checkpoint_max_file_bytes.to_int64() else {
    raise InvalidSnapshotSize
  }
  let data = file.read_exactly_at(size.to_int(), position=0L)
  let probe = FixedArray::make(1, b'\x00')
  guard file.read_at(probe, position=size) == 0 else {
    raise InvalidSnapshotSize
  }
  decode_checkpoint(data)
}

///|
async fn publish_checkpoint(
  snapshot_path : String,
  pending_path : String,
  snapshot : PolicySnapshot,
  replace~ : Bool,
) -> Unit {
  let data = encode_checkpoint(snapshot)
  match checkpoint_entry_kind(snapshot_path) {
    Some(_) if !replace => raise SnapshotAlreadyExists
    Some(Regular) => ()
    None if !replace => ()
    _ => raise NotRegularFile
  }
  // A regular pending file can survive a killed writer. Unlink its local
  // directory entry and create a fresh inode rather than truncating it.
  match checkpoint_entry_kind(pending_path) {
    Some(Regular) => @fs.remove(pending_path)
    None => ()
    _ => raise NotRegularFile
  }
  let pending = @fs.create(pending_path, allow_existing=false, permission=0o600)
  let mut published = false
  defer (if !published { @fs.remove(pending_path) catch { _ => () } })
  {
    defer pending.close()
    pending.write(data)
    pending.sync()
  }
  @fs.rename(pending_path, snapshot_path, replace~)
  published = true
}

///|
async fn acquire_checkpoint_store(
  directory : String,
  initial : PolicySnapshot?,
  write_policy~ : CheckpointWritePolicy,
  requirement? : CheckpointRequirement,
  max_concurrent_updates? : Int32,
  update_queue_timeout_ms? : Int32,
) -> CheckpointStore {
  if max_concurrent_updates is Some(limit) && limit <= 0 {
    raise InvalidUpdateLimit(limit)
  }
  if update_queue_timeout_ms is Some(ms) && ms <= 0 {
    raise InvalidUpdateQueueTimeout(ms)
  }
  guard !directory.is_empty() &&
    !directory.contains("\u0000") &&
    @fs.kind(directory, follow_symlink=false) is Directory else {
    raise DirectoryRequired
  }
  let base = @fs.realpath(directory)
  let sep = if @async.platform is Windows { "\\" } else { "/" }
  let prefix = if base.has_suffix(sep) { base } else { base + sep }
  let lock_path = prefix + "policy.lock"
  let snapshot_path = prefix + "policy.snapshot"
  let pending_path = prefix + "policy.pending"
  match checkpoint_entry_kind(lock_path) {
    None | Some(Regular) => ()
    _ => raise NotRegularFile
  }
  // Cooperating processes only ever create this name. Keeping its inode
  // across close/reopen makes all opens contend on the same OS lock.
  let lock_file = @fs.open(
    lock_path,
    mode=ReadWrite,
    create_mode=OpenOrCreate,
    permission=0o600,
  )
  let mut retained = false
  defer (if !retained { lock_file.close() })
  guard lock_file.kind() is Regular else { raise NotRegularFile }
  guard lock_file.try_lock(Exclusive) else { raise StoreBusy }
  let snapshot = match initial {
    Some(snapshot) => {
      publish_checkpoint(snapshot_path, pending_path, snapshot, replace=false)
      snapshot
    }
    None => {
      let saved = read_committed_checkpoint(snapshot_path)
      match requirement {
        Some(MinimumRevision(minimum)) if saved.revision < minimum =>
          raise RevisionBelowMinimum(minimum, saved.revision)
        Some(ExactIdentity(expected)) if saved.identity() != expected =>
          raise UnexpectedCheckpoint(saved.revision)
        _ => ()
      }
      saved
    }
  }
  let store = {
    write_policy,
    max_concurrent_updates,
    update_queue_timeout_ms,
    metrics: CheckpointMetricsSnapshot::new(
      write_policy, max_concurrent_updates, update_queue_timeout_ms,
    ),
    snapshot_path,
    pending_path,
    lock_file,
    mutex: @async.Mutex(),
    updates_idle: @cond_var.Cond(),
    closed: false,
    snapshot,
  }
  retained = true
  store
}

///|
/// Initialize a new checkpoint in an existing directory, holding the writer
/// lock until close. An existing snapshot always causes initialization to fail.
/// The write policy applies to subsequent saves on the returned handle.
/// Set max_concurrent_updates to bound active and queued saves together.
/// Set update_queue_timeout_ms to limit only the wait for the writer lock.
pub async fn CheckpointStore::initialize(
  directory : String,
  initial : PolicySnapshot,
  write_policy~ : CheckpointWritePolicy = AllowUnconditional,
  max_concurrent_updates? : Int32,
  update_queue_timeout_ms? : Int32,
) -> CheckpointStore {
  @async.protect_from_cancel(() => {
    acquire_checkpoint_store(
      directory,
      Some(initial),
      write_policy~,
      max_concurrent_updates?,
      update_queue_timeout_ms?,
    )
  })
}

///|
/// Open and verify the committed checkpoint. A pending file is never loaded.
/// Supply a trusted requirement from outside the checkpoint directory to
/// reject an outdated or unexpected snapshot before releasing it to callers.
/// Set write_policy on every open. It is independent of the saved policy bytes.
/// The optional positive update limit applies only to this handle.
/// A positive update_queue_timeout_ms bounds lock waits on subsequent saves.
pub async fn CheckpointStore::open(
  directory : String,
  requirement? : CheckpointRequirement,
  write_policy~ : CheckpointWritePolicy = AllowUnconditional,
  max_concurrent_updates? : Int32,
  update_queue_timeout_ms? : Int32,
) -> CheckpointStore {
  @async.protect_from_cancel(() => {
    acquire_checkpoint_store(
      directory,
      None,
      write_policy~,
      requirement?,
      max_concurrent_updates?,
      update_queue_timeout_ms?,
    )
  })
}

///|
/// Read the last snapshot published by this handle, including after close.
pub fn CheckpointStore::current(self : CheckpointStore) -> PolicySnapshot {
  self.snapshot
}

///|
/// Check the shape of the request without reading mutable snapshot state.
fn CheckpointStore::check_write_policy(
  self : CheckpointStore,
  expected_revision : UInt64?,
  expected_identity : PolicyIdentity?,
) -> Unit raise {
  match self.write_policy {
    AllowUnconditional => ()
    ReadOnly => raise ReadOnlyCheckpoint
    RequireBaseRevision =>
      if expected_revision is None && expected_identity is None {
        raise MissingBaseRevision
      }
    RequireBaseIdentity =>
      if expected_identity is None {
        raise MissingBaseIdentity
      }
  }
}

///|
/// Publish a newer snapshot with a synced, same-directory atomic rename.
/// With reject_conflicts enabled, equal revisions require byte-identical payloads.
/// Both optional preconditions must match under the writer lock before resolving retries.
pub async fn CheckpointStore::save_if_newer(
  self : CheckpointStore,
  next : PolicySnapshot,
  reject_conflicts~ : Bool = false,
  expected_revision? : UInt64,
  expected_identity? : PolicyIdentity,
) -> PolicyUpdate {
  self.commit_if_newer(
    next,
    reject_conflicts~,
    expected_revision?,
    expected_identity?,
    () => () => (),
  )
}

///|
async fn CheckpointStore::commit_if_newer(
  self : CheckpointStore,
  next : PolicySnapshot,
  reject_conflicts~ : Bool = false,
  expected_revision? : UInt64,
  expected_identity? : PolicyIdentity,
  prepare : () -> (() -> Unit) raise,
) -> PolicyUpdate {
  // Reserve synchronously, before retaining a compiled candidate or queuing.
  let admitted = Ok(self.reserve_update(expected_revision, expected_identity)) catch {
    err => Err(err)
  }
  if admitted is Err(err) {
    self.record_update_error(err)
    raise err
  }
  // Cancellation skips catch, including while queued on the mutex.
  let mut cancelled = false
  defer {
    let s = self.metrics
    self.metrics = {
      ..s,
      in_flight: s.in_flight - 1UL,
      cancelled: if cancelled {
        s.cancelled + 1UL
      } else {
        s.cancelled
      },
    }
    if s.draining && s.in_flight == 1UL {
      self.updates_idle.broadcast()
    }
  }
  let on_commit = {
    errdefer {
      let s = self.metrics
      self.metrics = { ..s, invalid_candidate: s.invalid_candidate + 1UL, }
    }
    prepare()
  }
  cancelled = true
  let attempt = Ok(
    self.try_commit(
      next, reject_conflicts, expected_revision, expected_identity, on_commit,
    ),
  ) catch {
    err => Err(err)
  }
  cancelled = false
  let result = match attempt {
    Err(err) => {
      self.record_update_error(err)
      raise err
    }
    Ok(update) => update
  }
  let s = self.metrics
  self.metrics = match result {
    Applied => { ..s, applied: s.applied + 1UL, }
    AlreadyCurrent => { ..s, current: s.current + 1UL, }
    Stale => { ..s, stale: s.stale + 1UL, }
  }
  result
}

///|
fn CheckpointStore::reserve_update(
  self : CheckpointStore,
  expected_revision : UInt64?,
  expected_identity : PolicyIdentity?,
) -> Unit raise {
  guard !self.closed else { raise StoreClosed }
  guard !self.metrics.draining else { raise UpdatesDraining }
  self.check_write_policy(expected_revision, expected_identity)
  let s = self.metrics
  if self.max_concurrent_updates is Some(limit) &&
    s.in_flight >= limit.to_uint64() {
    raise UpdateLimitReached(limit)
  }
  let active = s.in_flight + 1UL
  self.metrics = {
    ..s,
    in_flight: active,
    peak_in_flight: if active > s.peak_in_flight {
      active
    } else {
      s.peak_in_flight
    },
  }
}

///|
async fn CheckpointStore::try_commit(
  self : CheckpointStore,
  next : PolicySnapshot,
  reject_conflicts : Bool,
  expected_revision : UInt64?,
  expected_identity : PolicyIdentity?,
  on_commit : () -> Unit,
) -> PolicyUpdate {
  let mut acquired = self.mutex.try_acquire()
  // A lock handoff can race the timer or caller cancellation. Keep ownership
  // visible to this outer scope even when the timed wait returns None.
  defer (if acquired { self.mutex.release() })
  if !acquired {
    self.metrics = { ..self.metrics, queued: self.metrics.queued + 1UL, }
    defer {
      self.metrics = { ..self.metrics, queued: self.metrics.queued - 1UL, }
    }
    match self.update_queue_timeout_ms {
      None => {
        self.mutex.acquire()
        acquired = true
      }
      Some(ms) => {
        let started = @bench.monotonic_clock_start()
        let result = @async.with_timeout_opt(ms, () => {
          self.mutex.acquire()
          acquired = true
        })
        // A busy event loop can deliver the lock before an overdue timer.
        if @async.is_being_cancelled() {
          @async.pause()
        }
        guard result is Some(_) &&
          @bench.monotonic_clock_end(started) < ms.to_double() * 1000.0 else {
          raise UpdateQueueTimeout(ms)
        }
      }
    }
  }
  // The mutex can hand off ownership to an already cancelled waiter.
  // Deliver that cancellation before entering the protected file commit.
  if @async.is_being_cancelled() {
    @async.pause()
  }
  guard !self.closed else { raise StoreClosed }
  if expected_revision is Some(expected) && expected != self.snapshot.revision {
    raise BaseRevisionMismatch(expected, self.snapshot.revision)
  }
  if expected_identity is Some(base) && base != self.snapshot.identity() {
    raise BaseIdentityMismatch(self.snapshot.revision)
  }
  if next.revision == self.snapshot.revision {
    if (reject_conflicts || self.write_policy != AllowUnconditional) &&
      next.payload != self.snapshot.payload {
      raise ConflictingRevision(next.revision)
    }
    return AlreadyCurrent
  }
  if next.revision < self.snapshot.revision {
    return Stale
  }
  @async.protect_from_cancel(() => {
    publish_checkpoint(
      self.snapshot_path,
      self.pending_path,
      next,
      replace=true,
    )
    self.snapshot = next
    on_commit()
  })
  Applied
}

///|
fn CheckpointStore::stop_updates(self : CheckpointStore) -> Unit {
  if !self.metrics.draining {
    self.metrics = { ..self.metrics, draining: true, }
  }
}

///|
async fn CheckpointStore::wait_updates_idle(
  self : CheckpointStore,
) -> Unit noraise {
  while self.metrics.in_flight > 0UL {
    self.updates_idle.wait()
  }
}

///|
/// Permanently stop admitting updates on this handle and wait for every
/// admitted attempt to finish. Keep the directory lock until close.
/// A nonpositive timeout polls immediately. Omit it to wait indefinitely.
/// False means updates are still outstanding. A timeout or cancelled wait
/// leaves admission stopped and does not cancel any writer.
pub async fn CheckpointStore::drain_updates(
  self : CheckpointStore,
  timeout_ms? : Int32,
) -> Bool {
  self.stop_updates()
  if self.metrics.in_flight == 0UL {
    return true
  }
  match timeout_ms {
    None => self.wait_updates_idle()
    Some(ms) if ms <= 0 => return false
    Some(ms) =>
      ignore(@async.with_timeout_opt(ms, () => self.wait_updates_idle()))
  }
  self.metrics.in_flight == 0UL
}

///|
/// Stop admission, finish all admitted updates, then release the process lock.
pub async fn CheckpointStore::close(self : CheckpointStore) -> Unit nocancel {
  self.stop_updates()
  @async.protect_from_cancel(() => {
    self.wait_updates_idle()
    self.mutex.acquire()
    defer self.mutex.release()
    if !self.closed {
      self.closed = true
      self.lock_file.close()
    }
  })
}

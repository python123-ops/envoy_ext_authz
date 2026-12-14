///|
/// Immutable update counters for one checkpoint handle. Reopening starts at zero.
pub struct CheckpointMetricsSnapshot {
  write_policy : CheckpointWritePolicy
  max_concurrent_updates : Int32?
  update_queue_timeout_ms : Int32?
  draining : Bool
  drain_rejected : UInt64
  in_flight : UInt64
  queued : UInt64
  queue_timeout : UInt64
  peak_in_flight : UInt64
  overloaded : UInt64
  applied : UInt64
  current : UInt64
  stale : UInt64
  conflict : UInt64
  revision_required : UInt64
  identity_required : UInt64
  revision_mismatch : UInt64
  identity_mismatch : UInt64
  read_only : UInt64
  invalid_candidate : UInt64
  store_error : UInt64
  cancelled : UInt64
}

///|
fn CheckpointMetricsSnapshot::new(
  write_policy : CheckpointWritePolicy,
  max_concurrent_updates : Int32?,
  update_queue_timeout_ms : Int32?,
) -> CheckpointMetricsSnapshot {
  {
    write_policy,
    max_concurrent_updates,
    update_queue_timeout_ms,
    draining: false,
    drain_rejected: 0UL,
    in_flight: 0UL,
    queued: 0UL,
    queue_timeout: 0UL,
    peak_in_flight: 0UL,
    overloaded: 0UL,
    applied: 0UL,
    current: 0UL,
    stale: 0UL,
    conflict: 0UL,
    revision_required: 0UL,
    identity_required: 0UL,
    revision_mismatch: 0UL,
    identity_mismatch: 0UL,
    read_only: 0UL,
    invalid_candidate: 0UL,
    store_error: 0UL,
    cancelled: 0UL,
  }
}

///|
/// Return a point-in-time copy, including updates waiting for the writer lock.
pub fn CheckpointStore::update_metrics(
  self : CheckpointStore,
) -> CheckpointMetricsSnapshot {
  self.metrics
}

///|
/// Report updates on this server only. Restoring the initial policy is not an update.
pub fn[T] CheckpointServer::update_metrics(
  self : CheckpointServer[T],
) -> CheckpointMetricsSnapshot {
  self.store.update_metrics()
}

///|
fn CheckpointStore::record_update_error(
  self : CheckpointStore,
  err : Error,
) -> Unit {
  let s = self.metrics
  self.metrics = match err {
    UpdatesDraining => { ..s, drain_rejected: s.drain_rejected + 1UL, }
    UpdateQueueTimeout(_) => { ..s, queue_timeout: s.queue_timeout + 1UL, }
    UpdateLimitReached(_) => { ..s, overloaded: s.overloaded + 1UL, }
    MissingBaseRevision =>
      { ..s, revision_required: s.revision_required + 1UL, }
    MissingBaseIdentity =>
      { ..s, identity_required: s.identity_required + 1UL, }
    BaseRevisionMismatch(_, _) =>
      { ..s, revision_mismatch: s.revision_mismatch + 1UL, }
    BaseIdentityMismatch(_) =>
      { ..s, identity_mismatch: s.identity_mismatch + 1UL, }
    ReadOnlyCheckpoint => { ..s, read_only: s.read_only + 1UL, }
    ConflictingRevision(_) => { ..s, conflict: s.conflict + 1UL, }
    InvalidSnapshotSize =>
      { ..s, invalid_candidate: s.invalid_candidate + 1UL, }
    _ => { ..s, store_error: s.store_error + 1UL, }
  }
}

///|
/// Only fixed outcomes and the configured write policy are used as labels.
pub fn CheckpointMetricsSnapshot::prometheus_text(
  self : CheckpointMetricsSnapshot,
) -> String {
  let mode = match self.write_policy {
    AllowUnconditional => "unconditional"
    RequireBaseRevision => "revision"
    RequireBaseIdentity => "identity"
    ReadOnly => "read_only"
  }
  let limit = self.max_concurrent_updates.unwrap_or(0)
  let timeout = self.update_queue_timeout_ms.unwrap_or(0)
  let draining = if self.draining { 1 } else { 0 }
  (
    $|# HELP envoy_ext_authz_checkpoint_updates_total Completed checkpoint update attempts by outcome.
    $|# TYPE envoy_ext_authz_checkpoint_updates_total counter
    $|envoy_ext_authz_checkpoint_updates_total{outcome="applied"} \{self.applied}
    $|envoy_ext_authz_checkpoint_updates_total{outcome="current"} \{self.current}
    $|envoy_ext_authz_checkpoint_updates_total{outcome="stale"} \{self.stale}
    $|envoy_ext_authz_checkpoint_updates_total{outcome="conflict"} \{self.conflict}
    $|envoy_ext_authz_checkpoint_updates_total{outcome="revision_required"} \{self.revision_required}
    $|envoy_ext_authz_checkpoint_updates_total{outcome="identity_required"} \{self.identity_required}
    $|envoy_ext_authz_checkpoint_updates_total{outcome="revision_mismatch"} \{self.revision_mismatch}
    $|envoy_ext_authz_checkpoint_updates_total{outcome="identity_mismatch"} \{self.identity_mismatch}
    $|envoy_ext_authz_checkpoint_updates_total{outcome="read_only"} \{self.read_only}
    $|envoy_ext_authz_checkpoint_updates_total{outcome="invalid_candidate"} \{self.invalid_candidate}
    $|envoy_ext_authz_checkpoint_updates_total{outcome="store_error"} \{self.store_error}
    $|envoy_ext_authz_checkpoint_updates_total{outcome="cancelled"} \{self.cancelled}
    $|envoy_ext_authz_checkpoint_updates_total{outcome="overloaded"} \{self.overloaded}
    $|envoy_ext_authz_checkpoint_updates_total{outcome="queue_timeout"} \{self.queue_timeout}
    $|envoy_ext_authz_checkpoint_updates_total{outcome="drain_rejected"} \{self.drain_rejected}
    $|# HELP envoy_ext_authz_checkpoint_updates_draining One after update admission stops, including after the last writer finishes.
    $|# TYPE envoy_ext_authz_checkpoint_updates_draining gauge
    $|envoy_ext_authz_checkpoint_updates_draining \{draining}
    $|# HELP envoy_ext_authz_checkpoint_updates_queued Updates waiting for the checkpoint writer lock.
    $|# TYPE envoy_ext_authz_checkpoint_updates_queued gauge
    $|envoy_ext_authz_checkpoint_updates_queued \{self.queued}
    $|# HELP envoy_ext_authz_checkpoint_queue_timeout_ms Writer lock wait limit in milliseconds, or zero when unlimited.
    $|# TYPE envoy_ext_authz_checkpoint_queue_timeout_ms gauge
    $|envoy_ext_authz_checkpoint_queue_timeout_ms \{timeout}
    $|# HELP envoy_ext_authz_checkpoint_updates_in_flight Updates compiling, queued or committing.
    $|# TYPE envoy_ext_authz_checkpoint_updates_in_flight gauge
    $|envoy_ext_authz_checkpoint_updates_in_flight \{self.in_flight}
    $|# HELP envoy_ext_authz_checkpoint_updates_in_flight_peak Maximum concurrent updates on this checkpoint handle.
    $|# TYPE envoy_ext_authz_checkpoint_updates_in_flight_peak gauge
    $|envoy_ext_authz_checkpoint_updates_in_flight_peak \{self.peak_in_flight}
    $|# HELP envoy_ext_authz_checkpoint_update_limit Maximum admitted updates, or zero when unlimited.
    $|# TYPE envoy_ext_authz_checkpoint_update_limit gauge
    $|envoy_ext_authz_checkpoint_update_limit \{limit}
    $|# HELP envoy_ext_authz_checkpoint_write_policy Active checkpoint write policy.
    $|# TYPE envoy_ext_authz_checkpoint_write_policy gauge
    $|envoy_ext_authz_checkpoint_write_policy{mode="\{mode}"} 1
    $|
  )
}

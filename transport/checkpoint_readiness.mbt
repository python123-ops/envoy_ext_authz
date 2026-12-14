///|
/// Revision readiness owns its health state for a single checkpoint server.
#derive(Debug)
pub(all) suberror CheckpointReadinessError {
  ConflictingReadinessModes
  RevisionReadinessDisabled
  ReadyRevisionRegression(UInt64)
  ReadyIdentityConflict(UInt64)
}

///|
priv struct RevisionGate {
  health : Readiness
  mut target : CheckpointRequirement
}

///|
/// A single observation of the committed service and its admission threshold.
/// When exact_identity is present, its revision and digest must both match.
pub struct CheckpointReadinessSnapshot {
  installed : UInt64
  minimum : UInt64
  exact_identity : PolicyIdentity?
  ready : Bool
}

///|
/// A higher revision meets a minimum target but exceeds an exact target.
#derive(Debug, Eq)
pub(all) enum CheckpointReadinessState {
  TargetSatisfied
  BehindTarget
  AheadOfTarget
  DigestMismatch
}

///|
/// Explain the gate's decision without hashing or disclosing the payload.
pub fn CheckpointReadinessSnapshot::state(
  self : CheckpointReadinessSnapshot,
) -> CheckpointReadinessState {
  if self.ready {
    TargetSatisfied
  } else if self.installed < self.minimum {
    BehindTarget
  } else if self.installed > self.minimum {
    AheadOfTarget
  } else {
    DigestMismatch
  }
}

///|
/// Emit one active state and explicit zeros for all other states.
/// The label set is independent of the revision and policy contents.
pub fn CheckpointReadinessSnapshot::prometheus_text(
  self : CheckpointReadinessSnapshot,
) -> String {
  let mode = if self.exact_identity is Some(_) { "exact" } else { "minimum" }
  let state = self.state()
  let active = value => if state == value { 1 } else { 0 }
  (
    $|# HELP envoy_ext_authz_checkpoint_readiness Current checkpoint readiness state for the configured target mode.
    $|# TYPE envoy_ext_authz_checkpoint_readiness gauge
    $|envoy_ext_authz_checkpoint_readiness{mode="\{mode}",state="ready"} \{active(TargetSatisfied)}
    $|envoy_ext_authz_checkpoint_readiness{mode="\{mode}",state="behind"} \{active(BehindTarget)}
    $|envoy_ext_authz_checkpoint_readiness{mode="\{mode}",state="ahead"} \{active(AheadOfTarget)}
    $|envoy_ext_authz_checkpoint_readiness{mode="\{mode}",state="digest_mismatch"} \{active(DigestMismatch)}
    $|
  )
}

///|
fn RevisionGate::refresh(
  self : RevisionGate,
  installed : PolicySnapshot,
) -> Unit {
  let ready = match self.target {
    MinimumRevision(minimum) => installed.revision >= minimum
    ExactIdentity(expected) =>
      installed.revision == expected.revision &&
      installed.identity() == expected
  }
  if ready != (self.health.state() is Ready) {
    self.health.set_ready(ready)
  }
}

///|
/// Return None when the server has no automatic checkpoint readiness target.
pub fn[T] CheckpointServer::revision_readiness(
  self : CheckpointServer[T],
) -> CheckpointReadinessSnapshot? {
  guard self.gate is Some(gate) else { return None }
  let (minimum, exact_identity) = match gate.target {
    MinimumRevision(value) => (value, None)
    ExactIdentity(expected) => (expected.revision, Some(expected))
  }
  Some({
    installed: self.current_revision(),
    minimum,
    exact_identity,
    ready: gate.health.state() is Ready,
  })
}

///|
/// Raise the minimum revision for new checks. An equal target is idempotent.
/// A lower target fails with the current minimum. The target is local to
/// this instance and independent of the requirement used at startup.
pub fn[T] CheckpointServer::raise_ready_revision(
  self : CheckpointServer[T],
  minimum : UInt64,
) -> Unit raise CheckpointReadinessError {
  guard self.gate is Some(gate) else { raise RevisionReadinessDisabled }
  guard gate.target is MinimumRevision(current) else {
    raise ConflictingReadinessModes
  }
  guard minimum >= current else { raise ReadyRevisionRegression(current) }
  gate.target = MinimumRevision(minimum)
  gate.refresh(self.store.current())
}

///|
/// Move an exact readiness target to a newer trusted policy. Only an
/// identical target can be repeated at the same revision. This operation
/// changes admission for new checks without writing the checkpoint.
pub fn[T] CheckpointServer::advance_ready_identity(
  self : CheckpointServer[T],
  expected : PolicyIdentity,
) -> Unit raise CheckpointReadinessError {
  guard self.gate is Some(gate) else { raise RevisionReadinessDisabled }
  guard gate.target is ExactIdentity(current) else {
    raise ConflictingReadinessModes
  }
  guard expected.revision >= current.revision else {
    raise ReadyRevisionRegression(current.revision)
  }
  if expected.revision == current.revision && expected != current {
    raise ReadyIdentityConflict(current.revision)
  }
  gate.target = ExactIdentity(expected)
  gate.refresh(self.store.current())
}

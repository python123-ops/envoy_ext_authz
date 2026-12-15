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
  refusals : GateRefusals
}

///|
priv struct GateRefusals {
  mut state : CheckpointReadinessState
  mut behind : UInt64
  mut ahead : UInt64
  mut digest_mismatch : UInt64
}

///|
fn RevisionGate::new(target : CheckpointRequirement) -> RevisionGate {
  let refusals : GateRefusals = {
    state: BehindTarget,
    behind: 0UL,
    ahead: 0UL,
    digest_mismatch: 0UL,
  }
  // Both server variants reject checks at the same admission point.
  let health = new_readiness(on_not_ready=() => {
    match refusals.state {
      BehindTarget => refusals.behind += 1UL
      AheadOfTarget => refusals.ahead += 1UL
      DigestMismatch => refusals.digest_mismatch += 1UL
      TargetSatisfied => ()
    }
  })
  { health, target, refusals, }
}

///|
/// A single observation of the committed service and its admission threshold.
/// When exact_identity is present, its revision and digest must both match.
pub struct CheckpointReadinessSnapshot {
  installed : UInt64
  minimum : UInt64
  exact_identity : PolicyIdentity?
  ready : Bool
  rejected_behind : UInt64
  rejected_ahead : UInt64
  rejected_digest_mismatch : UInt64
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
/// Emit one active state and cumulative admission refusals by reason.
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
    $|# HELP envoy_ext_authz_checkpoint_rejected_total Authorization checks refused at admission by checkpoint readiness.
    $|# TYPE envoy_ext_authz_checkpoint_rejected_total counter
    $|envoy_ext_authz_checkpoint_rejected_total{mode="\{mode}",reason="behind"} \{self.rejected_behind}
    $|envoy_ext_authz_checkpoint_rejected_total{mode="\{mode}",reason="ahead"} \{self.rejected_ahead}
    $|envoy_ext_authz_checkpoint_rejected_total{mode="\{mode}",reason="digest_mismatch"} \{self.rejected_digest_mismatch}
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
  // Two different reasons can both leave gRPC health at NOT_SERVING.
  self.refusals.state = self.snapshot(installed.revision).state()
}

///|
fn RevisionGate::snapshot(
  self : RevisionGate,
  installed : UInt64,
) -> CheckpointReadinessSnapshot {
  let (minimum, exact_identity) = match self.target {
    MinimumRevision(value) => (value, None)
    ExactIdentity(expected) => (expected.revision, Some(expected))
  }
  {
    installed,
    minimum,
    exact_identity,
    ready: self.health.state() is Ready,
    rejected_behind: self.refusals.behind,
    rejected_ahead: self.refusals.ahead,
    rejected_digest_mismatch: self.refusals.digest_mismatch,
  }
}

///|
/// Return None when the server has no automatic checkpoint readiness target.
/// Refusal counters retain the reason at admission for this server's lifetime.
pub fn[T] CheckpointServer::revision_readiness(
  self : CheckpointServer[T],
) -> CheckpointReadinessSnapshot? {
  self.gate.map(gate => gate.snapshot(self.current_revision()))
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

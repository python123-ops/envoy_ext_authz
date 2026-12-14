///|
/// Revision readiness owns its health state for a single checkpoint server.
#derive(Debug)
pub(all) suberror CheckpointReadinessError {
  ConflictingReadinessModes
  RevisionReadinessDisabled
  ReadyRevisionRegression(UInt64)
}

///|
priv struct RevisionGate {
  health : Readiness
  mut minimum : UInt64
}

///|
/// A single observation of the committed service and its admission threshold.
pub struct CheckpointReadinessSnapshot {
  installed : UInt64
  minimum : UInt64
  ready : Bool
}

///|
fn RevisionGate::refresh(self : RevisionGate, installed : UInt64) -> Unit {
  let ready = installed >= self.minimum
  if ready != (self.health.state() is Ready) {
    self.health.set_ready(ready)
  }
}

///|
/// Return None when the server was started without ready_at_revision.
pub fn[T] CheckpointServer::revision_readiness(
  self : CheckpointServer[T],
) -> CheckpointReadinessSnapshot? {
  guard self.gate is Some(gate) else { return None }
  Some({
    installed: self.current_revision(),
    minimum: gate.minimum,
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
  guard minimum >= gate.minimum else {
    raise ReadyRevisionRegression(gate.minimum)
  }
  gate.minimum = minimum
  gate.refresh(self.current_revision())
}

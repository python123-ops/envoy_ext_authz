///|
// Track counts, never service instances, request data or policy payloads.
priv struct CheckBatch {
  key : (UInt64, UInt64)
  mut pending : Int32
  idle : @cond_var.Cond
}

///|
fn CheckBatch::new(key : (UInt64, UInt64)) -> CheckBatch {
  { key, pending: 0, idle: @cond_var.Cond(), }
}

///|
// Readiness can be shared across listeners. Rotate lazily at admission or
// observation so a withdrawal followed by recovery still splits the batches.
fn AsyncResultGuard::current_batch(self : AsyncResultGuard) -> CheckBatch {
  let withdrawals = match self.readiness {
    Some(gate) => gate.withdrawals
    None => 0UL
  }
  let key = (self.replacements, withdrawals)
  let batch = self.current
  if batch.key != key {
    if batch.pending > 0 {
      self.previous[batch.key] = batch
    }
    self.current = CheckBatch::new(key)
  }
  self.current
}

///|
fn AsyncResultGuard::release_batch(
  self : AsyncResultGuard,
  batch : CheckBatch,
) -> Unit {
  batch.pending -= 1
  if batch.pending == 0 && batch.key != self.current.key {
    self.previous.remove(batch.key)
    batch.idle.broadcast()
  }
}

///|
/// A fixed set of obsolete policy evaluations on one listener. Later
/// admissions, replacements and withdrawals cannot add work to this handle.
pub struct StaleChecks {
  priv batches : Array[CheckBatch]
}

///|
/// Count captured evaluations that have not finished cleanup yet.
pub fn StaleChecks::pending(self : StaleChecks) -> Int32 {
  let mut count = 0
  for batch in self.batches {
    count += batch.pending
  }
  count
}

///|
/// Wait for the captured evaluations using one timeout across all batches.
/// A nonpositive timeout polls. A timeout or cancelled waiter does not
/// cancel evaluations. The same handle can be awaited again.
pub async fn StaleChecks::wait(self : StaleChecks, timeout_ms~ : Int32) -> Bool {
  if self.pending() == 0 {
    return true
  }
  if timeout_ms <= 0 {
    return false
  }
  @async.with_timeout_opt(timeout_ms, () => {
    for batch in self.batches {
      while batch.pending > 0 {
        batch.idle.wait()
      }
    }
  })
  is Some(_)
}

///|
/// Capture checks invalidated by service replacement or readiness withdrawal.
/// Returns None unless reject_stale_results or cancel_stale_checks is enabled.
/// Waiting covers local policy cleanup, not response delivery or remote work.
pub fn[T] ReloadableServer::stale_checks(
  self : ReloadableServer[T],
) -> StaleChecks? {
  guard self.result_guard is Some(g) else { return None }
  ignore(g.current_batch())
  let batches = []
  for _, batch in g.previous {
    batches.push(batch)
  }
  Some({ batches, })
}

///|
/// Capture only checks already invalidated on this listener.
pub fn[T] VersionedServer::stale_checks(
  self : VersionedServer[T],
) -> StaleChecks? {
  self.policy.handle.stale_checks()
}

///|
/// Capture only checks already invalidated on this checkpoint server.
/// This does not stop publications or block newly admitted policy checks.
pub fn[T] CheckpointServer::stale_checks(
  self : CheckpointServer[T],
) -> StaleChecks? {
  self.live.stale_checks()
}

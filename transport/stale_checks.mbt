///|
// Track counts, never service instances, request data or policy payloads.
priv struct CheckBatch {
  key : (UInt64, UInt64)
  mut pending : Int32
  idle : @cond_var.Cond
  cancel_signal : @cond_var.Cond?
  mut cancel_requested : Bool
}

///|
fn CheckBatch::new(key : (UInt64, UInt64), manual~ : Bool) -> CheckBatch {
  {
    key,
    pending: 0,
    idle: @cond_var.Cond(),
    cancel_signal: if manual {
      Some(@cond_var.Cond())
    } else {
      None
    },
    cancel_requested: false,
  }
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
    self.current = CheckBatch::new(key, manual=self.manual)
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
  priv manual : Bool
  priv captured : Int32
}

///|
/// Live counts for one fixed snapshot. cancel_requested counts pending
/// evaluations that have received a manual signal, regardless of sender.
/// It is None when the listener does not support manual cancellation.
#derive(Eq, Debug)
pub struct StaleProgress {
  captured : Int32
  pending : Int32
  cancel_requested : Int32?
}

///|
/// Observe local cleanup without waiting or requesting cancellation.
/// Later withdrawals and replacements cannot increase these counts.
pub fn StaleChecks::progress(self : StaleChecks) -> StaleProgress {
  let mut pending = 0
  let mut requested = 0
  for batch in self.batches {
    pending += batch.pending
    if batch.cancel_requested {
      requested += batch.pending
    }
  }
  {
    captured: self.captured,
    pending,
    cancel_requested: if self.manual {
      Some(requested)
    } else {
      None
    },
  }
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
/// Request cooperative cancellation of this snapshot only. Returns None
/// unless manual_stale_cancellation was enabled. The count covers pending
/// checks newly signalled, even if cleanup is still running. Overlapping
/// snapshots never signal a batch twice. Use wait to confirm completion.
pub fn StaleChecks::request_cancel(self : StaleChecks) -> Int32? {
  guard self.manual else { return None }
  Some(self.signal_pending())
}

///|
fn StaleChecks::signal_pending(self : StaleChecks) -> Int32 {
  let mut count = 0
  for batch in self.batches {
    if batch.pending > 0 &&
      !batch.cancel_requested &&
      batch.cancel_signal is Some(signal) {
      batch.cancel_requested = true
      count += batch.pending
      signal.broadcast()
    }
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
/// Counts for one call to drain. Only remaining == 0 confirms local cleanup.
/// signalled excludes batches already signalled by other callers.
#derive(Eq, Debug)
pub struct StaleDrain {
  initial : Int32
  signalled : Int32
  remaining : Int32
}

///|
/// Give this fixed snapshot a grace period, signal any survivors once, then
/// wait up to cleanup_ms for local cleanup. Nonpositive durations poll.
/// Returns None immediately unless manual_stale_cancellation is enabled.
/// Cancelling a waiter during grace issues no signal. Once sent, cancellation
/// requests survive the waiter. Retain the snapshot to wait again.
pub async fn StaleChecks::drain(
  self : StaleChecks,
  grace_ms~ : Int32,
  cleanup_ms~ : Int32,
) -> StaleDrain? {
  guard self.manual else { return None }
  Some(self.run_drain(self.pending(), grace_ms, cleanup_ms))
}

///|
/// Start a drain without blocking the caller. The snapshot and initial count
/// are fixed at submission. The grace timer starts when the child runs.
/// Returns None unless manual cancellation is enabled. Poll with try_wait or
/// await the task with wait. Leaving the group cancels unfinished work.
/// Cancelling the task cannot retract signals already sent to policies.
pub fn[G] StaleChecks::start_drain(
  self : StaleChecks,
  group : @async.TaskGroup[G],
  grace_ms~ : Int32,
  cleanup_ms~ : Int32,
) -> @async.Task[StaleDrain]? {
  guard self.manual else { return None }
  let initial = self.pending()
  Some(
    group.spawn(no_wait=true, () => {
      self.run_drain(initial, grace_ms, cleanup_ms)
    }),
  )
}

///|
async fn StaleChecks::run_drain(
  self : StaleChecks,
  initial : Int32,
  grace_ms : Int32,
  cleanup_ms : Int32,
) -> StaleDrain {
  if initial == 0 || self.wait(timeout_ms=grace_ms) {
    return { initial, signalled: 0, remaining: 0, }
  }
  if @async.is_being_cancelled() {
    @async.pause()
  }
  let signalled = self.signal_pending()
  ignore(self.wait(timeout_ms=cleanup_ms))
  { initial, signalled, remaining: self.pending(), }
}

///|
/// Capture checks invalidated by service replacement or readiness withdrawal.
/// Returns None unless result guarding or either cancellation mode is enabled.
/// Waiting covers local policy cleanup, not response delivery or remote work.
pub fn[T] ReloadableServer::stale_checks(
  self : ReloadableServer[T],
) -> StaleChecks? {
  guard self.result_guard is Some(g) else { return None }
  ignore(g.current_batch())
  let batches = []
  let mut captured = 0
  for _, batch in g.previous {
    captured += batch.pending
    batches.push(batch)
  }
  Some({ batches, manual: g.manual, captured, })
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

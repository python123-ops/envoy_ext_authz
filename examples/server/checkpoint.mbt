///|
priv struct CheckpointOptions {
  port : Int32?
  grpc_port : Int32
  reject_conflicts : Bool
  write_policy : @transport.CheckpointWritePolicy
  max_concurrent_updates : Int32?
  update_queue_timeout_ms : Int32?
  ready_at_revision : UInt64?
  ready_at_identity : @transport.PolicyIdentity?
  requirement : @transport.CheckpointRequirement?
}

///|
fn positive_checkpoint_option(value : String) -> Int32 raise {
  guard value.length() > 0 && value.length() <= 10 else {
    fail("Expected a positive decimal checkpoint option")
  }
  let number = @string.parse_int(value, radix=10)
  guard number > 0 && number.to_string() == value else {
    fail("Expected a positive decimal checkpoint option")
  }
  number
}

///|
fn checkpoint_identity(
  revision : UInt64,
  digest : String,
) -> @transport.PolicyIdentity raise {
  guard @transport.PolicyIdentity::from_sha256(revision, digest)
    is Some(identity) else {
    fail("Invalid SHA-256 digest")
  }
  identity
}

///|
fn checkpoint_options(args : ArrayView[String]) -> CheckpointOptions raise {
  let (remaining, requirement) : (
    ArrayView[String],
    @transport.CheckpointRequirement?,
  ) = match args {
    [.. rest, "--min-revision", value] =>
      (rest, Some(MinimumRevision(parse_revision(value))))
    [.. rest, "--require-identity", value, digest] =>
      (
        rest,
        Some(ExactIdentity(checkpoint_identity(parse_revision(value), digest))),
      )
    _ => (args, None)
  }
  let (queue_args, ready_at_revision, ready_at_identity) = match remaining {
    [.. rest, "--ready-at-revision", value] =>
      (rest, Some(parse_revision(value)), None)
    [.. rest, "--ready-at-identity", value, digest] =>
      (rest, None, Some(checkpoint_identity(parse_revision(value), digest)))
    _ => (remaining, None, None)
  }
  let (limit_args, update_queue_timeout_ms) = match queue_args {
    [.. rest, "--queue-timeout-ms", value] =>
      (rest, Some(positive_checkpoint_option(value)))
    _ => (queue_args, None)
  }
  let (policy_args, max_concurrent_updates) = match limit_args {
    [.. rest, "--max-updates", value] =>
      (rest, Some(positive_checkpoint_option(value)))
    _ => (limit_args, None)
  }
  let (prefix, write_policy) : (
    ArrayView[String],
    @transport.CheckpointWritePolicy,
  ) = match policy_args {
    [.. rest, "--write-policy", "revision"] => (rest, RequireBaseRevision)
    [.. rest, "--write-policy", "identity"] => (rest, RequireBaseIdentity)
    [.. rest, "--write-policy", "read-only"] => (rest, ReadOnly)
    [.., "--write-policy", _] =>
      fail("Expected revision, identity or read-only")
    _ => (policy_args, AllowUnconditional)
  }
  let (ports, reject_conflicts) = match prefix {
    [.. ports, "--strict-revisions"] => (ports, true)
    _ => (prefix, false)
  }
  let (query_args, grpc_port) = match ports {
    [.. rest, "--grpc-port", value] => {
      let number = parse_readiness_port(value)
      guard number.to_string() == value else { fail("Invalid gRPC port") }
      (rest, number)
    }
    _ => (ports, 19001)
  }
  let port = revision_port_arg(query_args, grpc_port~)
  {
    port,
    grpc_port,
    reject_conflicts,
    write_policy,
    max_concurrent_updates,
    update_queue_timeout_ms,
    ready_at_revision,
    ready_at_identity,
    requirement,
  }
}

///|
async fn[T] apply_checkpoint_line(
  live : @transport.CheckpointServer[T],
  line : BytesView,
  reject_conflicts~ : Bool,
) -> @transport.PolicyUpdate {
  guard line.length() <= max_snapshot_bytes else { fail("Snapshot too long") }
  match line {
    [.. b"if-identity ", .. rest] => {
      let (revision, fields) = parse_revision_prefix(rest)
      guard fields.length() > 65 && fields[64] == b' ' else {
        fail("Expected SHA-256 and snapshot")
      }
      let base = checkpoint_identity(revision, @utf8.decode(fields[:64]))
      live.apply(
        parse_snapshot_line(fields[65:]),
        reject_conflicts~,
        expected_identity=base,
      )
    }
    [.. b"if-current ", .. rest] => {
      let (base, remaining) = parse_revision_prefix(rest)
      live.apply(
        parse_snapshot_line(remaining),
        reject_conflicts~,
        expected_revision=base,
      )
    }
    _ => live.apply(parse_snapshot_line(line), reject_conflicts~)
  }
}

///|
fn parse_stale_drain(fields : BytesView) -> (UInt64, Int32, Int32) raise {
  let (revision, budgets) = parse_revision_prefix(fields)
  guard budgets.find(b" ") is Some(split) &&
    control_number(budgets[:split]) is Some(grace) &&
    control_number(budgets[split + 1:]) is Some(cleanup) else {
    fail("Expected grace and cleanup durations in milliseconds")
  }
  (revision, grace, cleanup)
}

///|
priv struct TrackedDrain {
  revision : UInt64
  checks : @transport.StaleChecks
  task : @async.Task[@transport.StaleDrain]
}

///|
priv struct DrainControl {
  group : @async.TaskGroup[Unit]
  mut id : UInt64
  mut tracked : TrackedDrain?
  history : @transport.StaleDrainHistory
}

///|
fn DrainControl::start(
  self : DrainControl,
  checks : @transport.StaleChecks,
  revision~ : UInt64,
  grace_ms : Int32,
  cleanup_ms : Int32,
) -> String raise {
  let previous = if self.tracked is Some(old) {
    guard old.task.try_wait() is Some(report) else {
      return "drain-busy \{self.id}"
    }
    Some((old.revision, report))
  } else {
    None
  }
  guard self.id < 18446744073709551615UL else { return "rejected" }
  guard checks.start_drain(self.group, grace_ms~, cleanup_ms~) is Some(task) else {
    return "stale-disabled"
  }
  if previous is Some((version, report)) {
    ignore(self.history.record(self.id, revision=version, Finished(report)))
  }
  self.id += 1UL
  self.tracked = Some({ revision, checks, task, })
  "drain-started \{self.id}"
}

///|
fn DrainControl::report(self : DrainControl, id : UInt64) -> String raise {
  let (revision, outcome) : (UInt64, @transport.StaleDrainOutcome) = if id ==
    self.id &&
    self.tracked is Some(active) {
    guard active.task.try_wait() is Some(done) else {
      return "drain-running \{id}"
    }
    (active.revision, Finished(done))
  } else {
    guard self.history.get(id) is Some(entry) else { return "drain-unknown" }
    (entry.revision, entry.outcome)
  }
  match outcome {
    Finished({ initial, signalled, remaining, }) =>
      "drain-report \{id} \{revision} \{initial} \{signalled} \{remaining}"
    Stopped({ captured, pending, cancel_requested, }) => {
      guard cancel_requested is Some(requested) else { return "stale-disabled" }
      "drain-interrupted \{id} \{revision} \{captured} \{pending} \{requested}"
    }
  }
}

///|
fn DrainControl::progress(self : DrainControl, id : UInt64) -> String {
  guard id == self.id && self.tracked is Some({ revision, checks, .. }) else {
    return "drain-unknown"
  }
  let { captured, pending, cancel_requested, } = checks.progress()
  guard cancel_requested is Some(requested) else { return "stale-disabled" }
  "drain-progress \{id} \{revision} \{captured} \{pending} \{requested}"
}

///|
fn DrainControl::signal(self : DrainControl, id : UInt64) -> String {
  guard id == self.id && self.tracked is Some({ checks, .. }) else {
    return "drain-unknown"
  }
  guard checks.request_cancel() is Some(count) else { return "stale-disabled" }
  "drain-signalled \{id} \{count}"
}

///|
fn DrainControl::query(
  self : DrainControl,
  id : UInt64,
  stop~ : Bool,
) -> String raise {
  guard id == self.id && self.tracked is Some({ task, checks, revision, }) else {
    return "drain-unknown"
  }
  if task.try_wait() is Some({ initial, signalled, remaining, }) {
    return "drain-finished \{id} \{initial} \{signalled} \{remaining}"
  }
  if stop {
    let progress = checks.progress()
    task.cancel()
    ignore(self.history.record(id, revision~, Stopped(progress)))
    self.tracked = None
    "drain-stopped \{id}"
  } else {
    "drain-running \{id}"
  }
}

///|
async fn[T] checkpoint_reply(
  live : @transport.CheckpointServer[T],
  control : DrainControl,
  line : BytesView,
  reject_conflicts~ : Bool,
) -> String {
  match line {
    [.. b"ready-identity ", .. rest] => {
      let (revision, digest) = parse_revision_prefix(rest)
      guard digest.length() == 64 else { return "rejected" }
      live.advance_ready_identity(
        checkpoint_identity(revision, @utf8.decode(digest)),
      )
      if live.revision_readiness() is Some({ ready: true, .. }) {
        "ready"
      } else {
        "waiting"
      }
    }
    [.. b"ready-at ", .. field] => {
      let minimum = parse_revision(@utf8.decode(field))
      live.raise_ready_revision(minimum)
      if live.current_revision() >= minimum {
        "ready"
      } else {
        "waiting"
      }
    }
    [.. b"wait-stale ", .. field] => {
      guard control_number(field) is Some(timeout_ms) else { return "rejected" }
      guard live.stale_checks() is Some(checks) else { return "stale-disabled" }
      if checks.wait(timeout_ms~) {
        "stale-drained"
      } else {
        "stale-pending"
      }
    }
    [.. b"start-drain ", .. fields] => {
      let (expected, grace, cleanup) = parse_stale_drain(fields)
      guard expected == live.current_revision() else { return "base-mismatch" }
      guard live.stale_checks() is Some(checks) else { return "stale-disabled" }
      control.start(checks, revision=expected, grace, cleanup)
    }
    [.. b"progress-drain ", .. field] =>
      control.progress(parse_revision(@utf8.decode(field)))
    [.. b"signal-drain ", .. fields] => {
      let (id, rest) = parse_revision_prefix(fields)
      let expected = parse_revision(@utf8.decode(rest))
      guard expected == live.current_revision() else { return "base-mismatch" }
      control.signal(id)
    }
    [.. b"report-drain ", .. field] =>
      control.report(parse_revision(@utf8.decode(field)))
    [.. b"poll-drain ", .. field] =>
      control.query(parse_revision(@utf8.decode(field)), stop=false)
    [.. b"stop-drain ", .. field] =>
      control.query(parse_revision(@utf8.decode(field)), stop=true)
    [.. b"drain-stale ", .. fields] => {
      let (expected, grace_ms, cleanup_ms) = parse_stale_drain(fields)
      guard expected == live.current_revision() else { return "base-mismatch" }
      guard live.stale_checks() is Some(checks) &&
        checks.drain(grace_ms~, cleanup_ms~)
        is Some({ initial, signalled, remaining, }) else {
        return "stale-disabled"
      }
      let state = if remaining == 0 {
        "drain-complete"
      } else {
        "drain-pending"
      }
      "\{state} \{initial} \{signalled} \{remaining}"
    }
    [.. b"cancel-stale ", .. field] => {
      let expected = parse_revision(@utf8.decode(field))
      guard expected == live.current_revision() else { return "base-mismatch" }
      guard live.stale_checks() is Some(checks) &&
        checks.request_cancel() is Some(count) else {
        return "stale-disabled"
      }
      if count > 0 {
        "cancel-requested"
      } else {
        "no-cancel"
      }
    }
    b"drain-updates" => {
      ignore(live.drain_updates())
      "updates-drained"
    }
    [.. b"drain-updates ", .. field] => {
      guard control_number(field) is Some(timeout_ms) else { return "rejected" }
      if live.drain_updates(timeout_ms~) {
        "updates-drained"
      } else {
        "updates-pending"
      }
    }
    _ => update_reply(apply_checkpoint_line(live, line, reject_conflicts~))
  }
}

///|
priv enum StaleMode {
  DiscardOnly
  Automatic
  Manual
}

///|
fn async_checkpoint_options(
  args : ArrayView[String],
) -> (CheckpointOptions, StaleMode, Int32) raise {
  let (rest, mode) : (ArrayView[String], StaleMode) = match args {
    ["--cancel-stale-checks", .. rest] => (rest, Automatic)
    ["--manual-stale-cancellation", .. rest] => (rest, Manual)
    _ => (args, DiscardOnly)
  }
  let (options, limit) = match rest {
    ["--max-in-flight", value, .. tail] =>
      (tail, positive_checkpoint_option(value))
    _ => (rest, 64)
  }
  (checkpoint_options(options), mode, limit)
}

///|
async fn serve_checkpoint_orders(
  directory : String,
  options : CheckpointOptions,
  directory_limit? : Int32,
  stale_mode~ : StaleMode = DiscardOnly,
) -> Unit {
  let {
    port,
    grpc_port,
    reject_conflicts,
    write_policy,
    max_concurrent_updates,
    update_queue_timeout_ms,
    ready_at_revision,
    ready_at_identity,
    requirement,
  } = options
  if directory_limit is Some(limit) {
    @transport.with_checkpoint_async_server(
      directory,
      compile_directory_reader,
      live => run_checkpoint_orders(live, port, grpc_port, reject_conflicts),
      reject_stale_results=true,
      cancel_stale_checks=stale_mode is Automatic,
      manual_stale_cancellation=stale_mode is Manual,
      max_in_flight=limit,
      policy_timeout_ms=2000,
      requirement?,
      write_policy~,
      max_concurrent_updates?,
      update_queue_timeout_ms?,
      ready_at_revision?,
      ready_at_identity?,
    )
  } else {
    @transport.with_checkpoint_server(
      directory,
      bytes => compile_reader_service(bytes[:]),
      live => run_checkpoint_orders(live, port, grpc_port, reject_conflicts),
      requirement?,
      write_policy~,
      max_concurrent_updates?,
      update_queue_timeout_ms?,
      ready_at_revision?,
      ready_at_identity?,
    )
  }
}

///|
async fn[T] run_checkpoint_orders(
  live : @transport.CheckpointServer[T],
  port : Int32?,
  grpc_port : Int32,
  reject_conflicts : Bool,
) -> Unit {
  run_versioned_listener(
    port,
    () => live.current_revision(),
    [
      () => live.server.serve(host="127.0.0.1", port=grpc_port),
      () => {
        @async.with_task_group(group => {
          let control : DrainControl = {
            group,
            id: 0UL,
            tracked: None,
            history: @transport.StaleDrainHistory::new().unwrap(),
          }
          read_snapshot_lines(@stdio.stdin, line => {
            let result = checkpoint_reply(
              live,
              control,
              line,
              reject_conflicts~,
            ) catch {
              @transport.ReadyRevisionRegression(_) => "threshold-regression"
              @transport.ReadyIdentityConflict(_) => "target-conflict"
              @transport.ConflictingReadinessModes => "readiness-mode"
              @transport.RevisionReadinessDisabled => "readiness-disabled"
              @transport.UpdatesDraining => "draining"
              @transport.UpdateLimitReached(_) => "overloaded"
              @transport.UpdateQueueTimeout(_) => "queue-timeout"
              @transport.MissingBaseRevision => "revision-required"
              @transport.MissingBaseIdentity => "identity-required"
              @transport.ReadOnlyCheckpoint => "read-only"
              @transport.BaseIdentityMismatch(_) => "identity-mismatch"
              @transport.BaseRevisionMismatch(_, _) => "base-mismatch"
              @transport.ConflictingRevision(_) => "conflict"
              _ => "rejected"
            }
            @stdio.stdout.write(
              result + " " + live.current_revision().to_string() + "\n",
            )
          })
        })
      },
    ],
    identity=() => live.current_identity(),
    metrics=() => live.update_metrics(),
    readiness=() => live.revision_readiness(),
    discarded=() => live.discarded_results(),
    cancelled=() => live.cancelled_stale_checks(),
    stale=() => live.stale_checks(),
  )
}

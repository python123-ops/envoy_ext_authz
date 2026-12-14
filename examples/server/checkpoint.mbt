///|
priv struct CheckpointOptions {
  port : Int32?
  reject_conflicts : Bool
  write_policy : @transport.CheckpointWritePolicy
  requirement : @transport.CheckpointRequirement?
}

///|
fn checkpoint_options(args : ArrayView[String]) -> CheckpointOptions raise {
  let (remaining, requirement) : (
    ArrayView[String],
    @transport.CheckpointRequirement?,
  ) = match args {
    [.. rest, "--min-revision", value] =>
      (rest, Some(MinimumRevision(parse_revision(value))))
    [.. rest, "--require-identity", value, digest] => {
      let revision = parse_revision(value)
      guard @transport.PolicyIdentity::from_sha256(revision, digest)
        is Some(identity) else {
        fail("Invalid SHA-256 digest")
      }
      (rest, Some(ExactIdentity(identity)))
    }
    _ => (args, None)
  }
  let (prefix, write_policy) : (
    ArrayView[String],
    @transport.CheckpointWritePolicy,
  ) = match remaining {
    [.. rest, "--write-policy", "revision"] => (rest, RequireBaseRevision)
    [.. rest, "--write-policy", "identity"] => (rest, RequireBaseIdentity)
    [.. rest, "--write-policy", "read-only"] => (rest, ReadOnly)
    [.., "--write-policy", _] =>
      fail("Expected revision, identity or read-only")
    _ => (remaining, AllowUnconditional)
  }
  let (port, reject_conflicts) = match prefix {
    [.. ports, "--strict-revisions"] => (revision_port_arg(ports), true)
    _ => (revision_port_arg(prefix), false)
  }
  { port, reject_conflicts, write_policy, requirement, }
}

///|
async fn apply_checkpoint_line(
  live : @transport.CheckpointServer[@authz.Service],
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
      let digest = @utf8.decode(fields[:64])
      guard @transport.PolicyIdentity::from_sha256(revision, digest)
        is Some(base) else {
        fail("Invalid SHA-256 digest")
      }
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
async fn serve_checkpoint_orders(
  directory : String,
  options : CheckpointOptions,
) -> Unit {
  let { port, reject_conflicts, write_policy, requirement, } = options
  @transport.with_checkpoint_server(
    directory,
    bytes => compile_reader_service(bytes[:]),
    live => {
      run_versioned_listener(
        port,
        () => live.current_revision(),
        [
          () => live.server.serve(host="127.0.0.1", port=19001),
          () => {
            read_snapshot_lines(@stdio.stdin, line => {
              let result = update_reply(
                apply_checkpoint_line(live, line, reject_conflicts~),
              ) catch {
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
          },
        ],
        identity=() => live.current_identity(),
        metrics=() => live.update_metrics(),
      )
    },
    requirement?,
    write_policy~,
  )
}

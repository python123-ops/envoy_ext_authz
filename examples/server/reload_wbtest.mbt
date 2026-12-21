///|
test "a reader snapshot accepts only unique tenants and known users" {
  for
    bad in [
      b"", b" ", b"other", b"=alice", b"Acme=alice", b"acme=", b"acme=mallory", b"acme=alice,acme=bob",
      b"acme=alice,", b"acme=alice,,other=bob", b"acme=alice=other", b"acme=alice\x00",
      b"acme=alice,other=\xff",
    ] {
    let rejected = try {
      ignore(compile_reader_service(bad[:]))
      false
    } catch {
      _ => true
    }
    assert_true(rejected)
  }
  ignore(compile_reader_service(b"empty"))
  ignore(compile_reader_service(b"acme=alice,other=bob"))
}

///|
async test "snapshot control handles CRLF, the byte limit and partial input at EOF" {
  let max_line = Bytes::make(max_snapshot_bytes - 6, b'a') + b"=alice"
  let input = @io.MemoryReader() <| writer => {
    writer.write(b"acme=ali")
    writer.write(b"ce,other=bob\r")
    writer.write(b"\nacme=alice,other=missing\n")
    writer.write(max_line + b"\r\n")
    writer.write(b"a" + max_line + b"\n")
    // A long discarded line must never turn its suffix into a new command.
    writer.write(Bytes::make(4096, b'a') + b"empty\nempty\nacme=bob")
  }
  defer input.close()
  let acks : Array[Bool] = []
  let installs_seen : Array[Int32] = []
  let mut installs = 0
  read_snapshots(input, _ => installs += 1, ok => {
    acks.push(ok)
    installs_seen.push(installs)
  })
  assert_eq(acks, [true, false, true, false, false, true])
  assert_eq(installs_seen, [1, 1, 2, 2, 2, 3])
}

///|
test "checkpoint startup accepts canonical revision bounds and an exact identity" {
  let defaults = checkpoint_options(["--min-revision", "0"])
  assert_false(defaults.reject_conflicts)
  assert_true(defaults.write_policy is AllowUnconditional)
  assert_true(defaults.requirement is Some(MinimumRevision(0UL)))
  let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  let options = checkpoint_options([
    "19006", "--strict-revisions", "--require-identity", "18446744073709551615",
    digest,
  ])
  assert_true(options.port is Some(19006) && options.reject_conflicts)
  guard options.requirement is Some(ExactIdentity(identity)) else {
    fail("Missing identity")
  }
  assert_eq(identity.revision, 18446744073709551615UL)
  assert_eq(identity.payload_sha256, digest)
}

///|
test "write policy composes with the startup requirement and strict revisions" {
  let options = checkpoint_options([
    "19006", "--strict-revisions", "--write-policy", "identity", "--min-revision",
    "9",
  ])
  assert_true(options.port is Some(19006) && options.reject_conflicts)
  assert_true(options.requirement is Some(MinimumRevision(9UL)))
  assert_true(options.write_policy is RequireBaseIdentity)
  assert_true(
    checkpoint_options(["--write-policy", "revision"]).write_policy
    is RequireBaseRevision,
  )
  assert_true(
    checkpoint_options(["--write-policy", "read-only"]).write_policy is ReadOnly,
  )
}

///|
test "checkpoint update limits compose with publication and recovery options" {
  let options = checkpoint_options([
    "19006", "--strict-revisions", "--write-policy", "identity", "--max-updates",
    "2", "--min-revision", "4",
  ])
  assert_true(options.max_concurrent_updates is Some(2))
  assert_true(options.write_policy is RequireBaseIdentity)
  assert_true(options.requirement is Some(MinimumRevision(4UL)))
  assert_true(checkpoint_options([]).max_concurrent_updates is None)
  assert_true(
    checkpoint_options(["--max-updates", "2147483647"]).max_concurrent_updates
    is Some(2147483647),
  )
}

///|
test "checkpoint queue timeout composes with the limit and startup guard" {
  let options = checkpoint_options([
    "19006", "--strict-revisions", "--write-policy", "revision", "--max-updates",
    "4", "--queue-timeout-ms", "250", "--min-revision", "2",
  ])
  assert_true(options.update_queue_timeout_ms is Some(250))
  assert_true(options.max_concurrent_updates is Some(4))
  assert_true(options.requirement is Some(MinimumRevision(2UL)))
  assert_true(options.write_policy is RequireBaseRevision)
  assert_true(checkpoint_options([]).update_queue_timeout_ms is None)
  assert_true(
    checkpoint_options(["--queue-timeout-ms", "2147483647"]).update_queue_timeout_ms
    is Some(2147483647),
  )
}

///|
test "revision readiness composes with startup validation and update limits" {
  let options = checkpoint_options([
    "19006", "--write-policy", "revision", "--max-updates", "2", "--queue-timeout-ms",
    "20", "--ready-at-revision", "18446744073709551615", "--min-revision", "7",
  ])
  assert_true(options.ready_at_revision is Some(18446744073709551615UL))
  assert_true(options.requirement is Some(MinimumRevision(7UL)))
  assert_true(options.write_policy is RequireBaseRevision)
  assert_true(checkpoint_options([]).ready_at_revision is None)
}

///|
test "exact readiness and startup identities can target different policy revisions" {
  let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  let options = checkpoint_options([
    "19006", "--strict-revisions", "--write-policy", "identity", "--ready-at-identity",
    "18446744073709551615", digest, "--require-identity", "1", digest,
  ])
  assert_true(options.ready_at_revision is None)
  assert_true(
    options.ready_at_identity ==
    @transport.PolicyIdentity::from_sha256(18446744073709551615UL, digest),
  )
  assert_true(options.requirement is Some(ExactIdentity({ revision: 1UL, .. })))
}

///|
async test "background IDs cannot wrap or replace the last completed report" {
  let policy = @authz.AsyncService::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  let live = @transport.new_reloadable_async_server(
    policy,
    manual_stale_cancellation=true,
  )
  let checks = live.stale_checks().unwrap()
  @async.with_task_group(group => {
    let control : DrainControl = {
      group,
      id: 18446744073709551614UL,
      tracked: None,
      history: @transport.StaleDrainHistory::new().unwrap(),
    }
    assert_eq(
      control.start(checks, revision=42UL, 0, 0),
      "drain-started 18446744073709551615",
    )
    let report = control.tracked.unwrap().task.wait()
    assert_eq(report.initial, 0)
    assert_eq(control.start(checks, revision=42UL, 0, 0), "rejected")
    assert_eq(
      control.report(control.id),
      "drain-report 18446744073709551615 42 0 0 0",
    )
    assert_true(control.history.recent().is_empty())
    assert_eq(control.query(0UL, stop=true), "drain-unknown")
    assert_eq(control.progress(0UL), "drain-unknown")
    assert_eq(control.signal(0UL), "drain-unknown")
    assert_eq(
      control.progress(control.id),
      "drain-progress 18446744073709551615 42 0 0 0",
    )
    assert_eq(
      control.signal(control.id),
      "drain-signalled 18446744073709551615 0",
    )
    assert_eq(
      control.query(control.id, stop=false),
      "drain-finished 18446744073709551615 0 0 0",
    )
  })
}

///|
async test "retired reports remain read-only and failed starts preserve the last live handle" {
  let policy = @authz.AsyncService::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  let live = @transport.new_reloadable_async_server(
    policy,
    manual_stale_cancellation=true,
  )
  let disabled = @transport.new_reloadable_async_server(
    policy,
    reject_stale_results=true,
  )
  @async.with_task_group(group => {
    let control : DrainControl = {
      group,
      id: 0UL,
      tracked: None,
      history: @transport.StaleDrainHistory::new(limit=2).unwrap(),
    }
    assert_eq(control.report(0UL), "drain-unknown")
    for i in 1..<5 {
      let id = i.to_uint64()
      let checks = live.stale_checks().unwrap()
      assert_eq(
        control.start(checks, revision=id, 0, 0),
        "drain-started " + i.to_string(),
      )
      ignore(control.tracked.unwrap().task.wait())
    }
    assert_eq(
      control.start(disabled.stale_checks().unwrap(), revision=5UL, 0, 0),
      "stale-disabled",
    )
    assert_eq(control.report(1UL), "drain-unknown")
    assert_eq(control.report(2UL), "drain-report 2 2 0 0 0")
    assert_eq(control.report(3UL), "drain-report 3 3 0 0 0")
    assert_eq(control.report(4UL), "drain-report 4 4 0 0 0")
    assert_eq(control.query(2UL, stop=true), "drain-unknown")
    assert_eq(control.signal(3UL), "drain-unknown")
    assert_eq(control.progress(3UL), "drain-unknown")
    assert_eq(control.progress(4UL), "drain-progress 4 4 0 0 0")
    assert_eq(control.history.recent().length(), 2)
  })
}

///|
test "stale drain accepts only a canonical revision and two bounded millisecond fields" {
  let (revision, grace, cleanup) = parse_stale_drain(
    b"18446744073709551615 0 2147483647",
  )
  assert_eq(revision, 18446744073709551615UL)
  assert_eq(grace, 0)
  assert_eq(cleanup, 2147483647)
  for
    bad in [
      b"", b"0", b"1 0", b"1  0", b"1 1 ", b"01 0 0", b"1 0 00", b"1 -1 0", b"1 1 -1",
      b"1 1 1 0", b"1 2147483648 0", b"1 0 2147483648", b"18446744073709551616 1 1",
      b"1 1 \xff", b"1 0 0\x00", b"1 +1 0",
    ] {
    let invalid = try {
      ignore(parse_stale_drain(bad[:]))
      false
    } catch {
      _ => true
    }
    assert_true(invalid)
  }
}

///|
test "async checkpoint options preserve defaults and reject ambiguous capacity" {
  let (_, cancel, limit) = async_checkpoint_options([])
  assert_true(cancel is DiscardOnly)
  assert_eq(limit, 64)
  let (options, enabled, configured) = async_checkpoint_options([
    "--cancel-stale-checks", "--max-in-flight", "1", "19006", "--ready-at-revision",
    "7",
  ])
  assert_true(enabled is Automatic)
  let (_, mode, slots) = async_checkpoint_options([
    "--manual-stale-cancellation", "--max-in-flight", "3",
  ])
  assert_true(mode is Manual)
  assert_eq(slots, 3)
  assert_eq(configured, 1)
  assert_eq(options.ready_at_revision, Some(7UL))
  for
    args in [
      ["--max-in-flight"],
      ["--max-in-flight", "0"],
      ["--max-in-flight", "01"],
      ["--max-in-flight", "2147483648"],
      ["--cancel-stale-checks", "--cancel-stale-checks"],
      ["--manual-stale-cancellation", "--manual-stale-cancellation"],
      ["--cancel-stale-checks", "--manual-stale-cancellation"],
      ["--manual-stale-cancellation", "--cancel-stale-checks"],
      ["--max-in-flight", "2", "--max-in-flight", "3"],
    ] {
    let rejected = try {
      ignore(async_checkpoint_options(args))
      false
    } catch {
      _ => true
    }
    assert_true(rejected)
  }
}

///|
test "checkpoint replicas can use distinct query and gRPC ports" {
  assert_eq(checkpoint_options([]).grpc_port, 19001)
  let options = checkpoint_options([
    "19001", "--grpc-port", "65535", "--strict-revisions", "--ready-at-revision",
    "2",
  ])
  assert_eq(options.port, Some(19001))
  assert_eq(options.grpc_port, 65535)
  assert_true(options.reject_conflicts)
  assert_eq(options.ready_at_revision, Some(2UL))
  let alone = checkpoint_options(["--grpc-port", "1"])
  assert_eq(alone.grpc_port, 1)
  assert_true(alone.port is None)
}

///|
test "invalid or ambiguous checkpoint requirements never fall back to unguarded startup" {
  let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  for
    args in [
      ["--ready-at-identity", "2"],
      ["--ready-at-identity", "02", digest],
      ["--ready-at-identity", "2", digest + "a"],
      ["--ready-at-identity", "2", "missing"],
      ["--ready-at-identity", "2", digest, "--ready-at-revision", "1"],
      ["--ready-at-revision", "1", "--ready-at-identity", "2", digest],
      ["--ready-at-identity", "2", digest, "--ready-at-identity", "1", digest],
      ["--ready-at-revision"],
      ["--ready-at-revision", "00"],
      ["--ready-at-revision", "-1"],
      ["--ready-at-revision", "18446744073709551616"],
      ["--ready-at-revision", "9", "--ready-at-revision", "1"],
      ["--queue-timeout-ms"],
      ["--queue-timeout-ms", "0"],
      ["--queue-timeout-ms", "-1"],
      ["--queue-timeout-ms", "01"],
      ["--queue-timeout-ms", "2147483648"],
      ["--queue-timeout-ms", "1", "--queue-timeout-ms", "2"],
      ["--max-updates"],
      ["--max-updates", "0"],
      ["--max-updates", "-1"],
      ["--max-updates", "01"],
      ["--max-updates", "+1"],
      ["--max-updates", "2147483648"],
      ["--max-updates", "1", "--max-updates", "3"],
      ["--write-policy"],
      ["--write-policy", ""],
      ["--write-policy", "unknown"],
      ["--write-policy", "identity", "--write-policy", "revision"],
      ["--write-policy", "read-only", "--strict-revisions"],
      ["--min-revision"],
      ["--min-revision", ""],
      ["--min-revision", "01"],
      ["--min-revision", "-1"],
      ["--min-revision", "+1"],
      ["--min-revision", "18446744073709551616"],
      ["--require-identity", "3"],
      ["--require-identity", "3", "abc"],
      ["--require-identity", "03", digest],
      ["--require-identity", "3", digest + "0"],
      ["--min-revision", "2", "--require-identity", "3", digest],
      ["--min-revision", "3", "--min-revision", "1"],
      ["19001", "--min-revision", "3"],
      ["--grpc-port"],
      ["--grpc-port", "0"],
      ["--grpc-port", "019001"],
      ["--grpc-port", "65536"],
      ["--grpc-port", "-1"],
      ["--grpc-port", "19003", "--grpc-port", "19004"],
      ["19003", "--grpc-port", "19003"],
      ["--strict-revisions", "--grpc-port", "19003"],
    ] {
    let rejected = try {
      ignore(checkpoint_options(args[:]))
      false
    } catch {
      _ => true
    }
    assert_true(rejected)
  }
}

///|
test "the control channel requires a canonical UInt64 revision and a complete snapshot" {
  let live = @transport.new_versioned_server(
    compile_reader_service(b"empty"),
    revision=5UL,
  )
  for
    line in [
      b"", b" empty", b"6", b"06 empty", b"+6 empty", b"-1 empty", b"0x6 empty",
      b"1_0 empty", b"6\tempty", b"6  empty", b"6 empty ", b"18446744073709551616 empty",
      b"184467440737095516160 empty", b"\xff empty", b"6 acme=alice,other=unknown",
    ] {
    assert_eq(apply_versioned_snapshot(live, line[:]), "rejected 5")
  }
  assert_eq(apply_versioned_snapshot(live, b"0 empty"), "stale 5")
  assert_eq(apply_versioned_snapshot(live, b"5 acme=alice"), "current 5")
  assert_eq(apply_versioned_snapshot(live, b"6 acme=alice"), "applied 6")
}

///|
async test "the version prefix counts toward the line limit and partial EOF never installs" {
  let live = @transport.new_versioned_server(
    compile_reader_service(b"empty"),
    revision=0UL,
  )
  let tenant = Bytes::make(max_snapshot_bytes - 8, b'a')
  let input = @io.MemoryReader() <| writer => {
    writer.write(b"1 " + tenant + b"=alice\r\n")
    writer.write(b"2 " + tenant + b"a=alice\n")
    writer.write(b"2 emp")
    writer.write(b"ty\n3 acme=alice")
  }
  defer input.close()
  let replies : Array[String] = []
  read_snapshot_lines(input, line => {
    replies.push(apply_versioned_snapshot(live, line))
  })
  assert_eq(replies, ["applied 1", "rejected 1", "applied 2"])
  assert_eq(live.current_revision(), 2UL)
}

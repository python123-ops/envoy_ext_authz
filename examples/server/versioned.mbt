///|
fn parse_revision(field : String) -> UInt64 raise {
  guard field.length() > 0 && field.length() <= 20 else {
    fail("Invalid decimal revision")
  }
  let revision = @string.parse_uint64(field, radix=10)
  guard revision.to_string() == field else { fail("Invalid decimal revision") }
  revision
}

///|
fn parse_revision_prefix(line : BytesView) -> (UInt64, BytesView) raise {
  guard line.find(b" ") is Some(separator) && separator > 0 && separator <= 20 else {
    fail("Expected a decimal revision followed by a reader snapshot")
  }
  let field = @utf8.decode(line[:separator])
  (parse_revision(field), line[separator + 1:])
}

///|
fn parse_snapshot_line(line : BytesView) -> @transport.PolicySnapshot raise {
  guard line.length() <= max_snapshot_bytes else { fail("Snapshot too long") }
  let (revision, payload) = parse_revision_prefix(line)
  { revision, payload: payload.to_owned(), }
}

///|
fn update_reply(update : @transport.PolicyUpdate) -> String {
  match update {
    Applied => "applied"
    AlreadyCurrent => "current"
    Stale => "stale"
  }
}

///|
fn apply_versioned_snapshot(
  live : @transport.VersionedServer[@authz.Service],
  line : BytesView,
) -> String {
  let result = try {
    let snapshot = parse_snapshot_line(line)
    let next = compile_reader_service(snapshot.payload[:])
    update_reply(live.replace_if_newer(next, revision=snapshot.revision))
  } catch {
    _ => "rejected"
  }
  result + " " + live.current_revision().to_string()
}

///|
fn revision_port_arg(
  args : ArrayView[String],
  grpc_port~ : Int32 = 19001,
) -> Int32? raise {
  match args {
    [] => None
    [value] => {
      let port = parse_readiness_port(value)
      guard port != grpc_port else {
        fail("Revision port must differ from the authorization port")
      }
      Some(port)
    }
    _ => fail("Expected at most one revision port")
  }
}

///|
async fn run_versioned_listener(
  port : Int32?,
  revision : () -> UInt64,
  tasks : Array[async () -> Unit],
  identity? : () -> @transport.PolicyIdentity,
  metrics? : () -> @transport.CheckpointMetricsSnapshot,
  readiness? : () -> @transport.CheckpointReadinessSnapshot?,
  discarded? : () -> UInt64?,
  cancelled? : () -> UInt64?,
  stale? : () -> @transport.StaleChecks?,
) -> Unit {
  if port is Some(p) {
    tasks.push(() => {
      let routes : Map[String, () -> String] = {
        "/revision": () => revision().to_string() + "\n",
      }
      if identity is Some(read) {
        routes["/checkpoint-identity"] = () => {
          let installed = read()
          installed.revision.to_string() + " " + installed.payload_sha256 + "\n"
        }
      }
      if metrics is Some(snapshot) {
        routes["/metrics"] = () => {
          let mut updates = snapshot().prometheus_text()
          if discarded is Some(count) && count() is Some(n) {
            updates += (
              $|# HELP envoy_ext_authz_discarded_results_total Async policy results discarded after replacement or withdrawal.
              $|# TYPE envoy_ext_authz_discarded_results_total counter
              $|envoy_ext_authz_discarded_results_total \{n}
              $|
            )
          }
          if cancelled is Some(count) && count() is Some(n) {
            updates += (
              $|# HELP envoy_ext_authz_cancelled_stale_checks_total Async checks cancelled after replacement or withdrawal.
              $|# TYPE envoy_ext_authz_cancelled_stale_checks_total counter
              $|envoy_ext_authz_cancelled_stale_checks_total \{n}
              $|
            )
          }
          if stale is Some(capture) && capture() is Some(checks) {
            let progress = checks.progress()
            updates += (
              $|# HELP envoy_ext_authz_stale_checks_pending Obsolete local policy evaluations still awaiting cleanup.
              $|# TYPE envoy_ext_authz_stale_checks_pending gauge
              $|envoy_ext_authz_stale_checks_pending \{progress.pending}
              $|
            )
            if progress.cancel_requested is Some(n) {
              updates += (
                $|# HELP envoy_ext_authz_stale_checks_cancel_requested Pending local checks with a manual cancellation request.
                $|# TYPE envoy_ext_authz_stale_checks_cancel_requested gauge
                $|envoy_ext_authz_stale_checks_cancel_requested \{n}
                $|
              )
            }
          }
          if readiness is Some(read) && read() is Some(gate) {
            updates + gate.prometheus_text()
          } else {
            updates
          }
        }
      }
      if readiness is Some(read) {
        routes["/checkpoint-readiness"] = () => {
          guard read() is Some(s) else { return "disabled\n" }
          let state = if s.ready { "ready" } else { "waiting" }
          let suffix = if s.exact_identity is Some(_) { " exact" } else { "" }
          "\{state} \{s.installed} \{s.minimum}\{suffix}\n"
        }
      }
      serve_text_endpoint(p, routes)
    })
  }
  @async.any(tasks)
}

///|
async fn serve_versioned_orders(revision_port : Int32?) -> Unit {
  let live = @transport.new_versioned_server(
    compile_reader_service(b"empty"),
    revision=0UL,
  )
  run_versioned_listener(revision_port, () => live.current_revision(), [
    () => live.server.serve(host="127.0.0.1", port=19001),
    () => {
      read_snapshot_lines(@stdio.stdin, line => {
        @stdio.stdout.write(apply_versioned_snapshot(live, line) + "\n")
      })
    },
  ])
}

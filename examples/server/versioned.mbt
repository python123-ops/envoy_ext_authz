///|
fn compile_versioned_snapshot(
  line : BytesView,
) -> (UInt64, @authz.Service) raise {
  guard line.length() <= max_snapshot_bytes &&
    line.find(b" ") is Some(separator) &&
    separator > 0 &&
    separator <= 20 else {
    fail("Expected a decimal revision followed by a reader snapshot")
  }
  let field = @utf8.decode(line[:separator])
  let revision = @string.parse_uint64(field, radix=10)
  guard revision.to_string() == field else { fail("Invalid decimal revision") }
  (revision, compile_reader_service(line[separator + 1:]))
}

///|
fn apply_versioned_snapshot(
  live : @transport.VersionedServer[@authz.Service],
  line : BytesView,
) -> String {
  let result = try {
    let (revision, next) = compile_versioned_snapshot(line)
    match live.replace_if_newer(next, revision~) {
      Applied => "applied"
      AlreadyCurrent => "current"
      Stale => "stale"
    }
  } catch {
    _ => "rejected"
  }
  result + " " + live.current_revision().to_string()
}

///|
async fn serve_versioned_orders() -> Unit {
  let live = @transport.new_versioned_server(
    compile_reader_service(b"empty"),
    revision=0UL,
  )
  @async.any([
    () => live.server.serve(host="127.0.0.1", port=19001),
    () => {
      read_snapshot_lines(@stdio.stdin, line => {
        @stdio.stdout.write(apply_versioned_snapshot(live, line) + "\n")
      })
    },
  ])
}

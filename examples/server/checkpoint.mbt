///|
async fn serve_checkpoint_orders(
  directory : String,
  revision_port : Int32?,
  reject_conflicts~ : Bool,
) -> Unit {
  @transport.with_checkpoint_server(
    directory,
    bytes => compile_reader_service(bytes[:]),
    live => {
      run_versioned_listener(
        revision_port,
        () => live.current_revision(),
        [
          () => live.server.serve(host="127.0.0.1", port=19001),
          () => {
            read_snapshot_lines(@stdio.stdin, line => {
              let result = try {
                guard line.length() <= max_snapshot_bytes else {
                  fail("Snapshot too long")
                }
                let (expected_revision, snapshot) = if line
                  is [.. b"if-current ", .. rest] {
                  let (base, remaining) = parse_revision_prefix(rest)
                  (Some(base), parse_snapshot_line(remaining))
                } else {
                  (None, parse_snapshot_line(line))
                }
                update_reply(
                  live.apply(snapshot, reject_conflicts~, expected_revision?),
                )
              } catch {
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
      )
    },
  )
}

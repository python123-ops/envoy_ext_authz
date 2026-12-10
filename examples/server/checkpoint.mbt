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
      run_versioned_listener(revision_port, () => live.current_revision(), [
        () => live.server.serve(host="127.0.0.1", port=19001),
        () => {
          read_snapshot_lines(@stdio.stdin, line => {
            let result = update_reply(
              live.apply(parse_snapshot_line(line), reject_conflicts~),
            ) catch {
              @transport.ConflictingRevision(_) => "conflict"
              _ => "rejected"
            }
            @stdio.stdout.write(
              result + " " + live.current_revision().to_string() + "\n",
            )
          })
        },
      ])
    },
  )
}

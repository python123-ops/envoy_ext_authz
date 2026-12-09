///|
fn parse_readiness_port(value : String) -> Int32 raise {
  let port = @string.parse_int(value, radix=10) catch { _ => 0 }
  guard port >= 1 && port <= 65535 else {
    fail("Port must be an integer from 1 to 65535")
  }
  port
}

///|
async fn serve_with_readiness(service : @authz.Service, port : Int32) -> Unit {
  let readiness = @transport.Readiness::new()
  let server = readiness.new_server(service)
  @async.any([
    () => server.serve(host="127.0.0.1", port~),
    () => {
      read_commands(@stdio.stdin, ready => readiness.set_ready(ready), () => {
        readiness.retire()
      })
    },
  ])
}

///|
// The local supervisor owns stdin. EOF, cancellation, and read errors all
// withdraw readiness before the control task exits and the listener closes.
async fn read_commands(
  input : &@io.Reader,
  set_ready : (Bool) -> Unit,
  retire : async () -> Unit,
) -> Unit {
  defer set_ready(false)
  let line : Array[Byte] = []
  while input.read_some(max_len=256) is Some(chunk) {
    for byte in chunk {
      if byte == b'\n' {
        match Bytes::from_array(line) {
          b"ready" | b"ready\r" => set_ready(true)
          b"retire" | b"retire\r" => retire()
          _ => set_ready(false)
        }
        line.clear()
      } else if line.length() < 8 {
        // Retain one byte beyond the longest valid command (retire plus CR).
        line.push(byte)
      }
    }
  }
}

///|
let max_snapshot_bytes = 1024

///|
// Each line is a complete tenant-to-reader table. The map is private to the
// policy so a later reload cannot change a previously admitted request.
fn compile_reader_policy(
  line : BytesView,
) -> ((@authz.Request) -> @authz.Decision) raise {
  guard line.length() <= max_snapshot_bytes else { fail("Snapshot too long") }
  let text = @utf8.decode(line)
  let readers : Map[String, String] = Map([])
  if text != "empty" {
    guard !text.is_empty() else { fail("Empty snapshot line") }
    for entry in text.split(",") {
      guard entry.split_once("=") is Some((tenant, user)) &&
        !tenant.is_empty() &&
        tenant.iter().all(c => c >= 'a' && c <= 'z') &&
        (user == "alice" || user == "bob") else {
        fail("Invalid tenant or reader")
      }
      let name = tenant.to_owned()
      guard !readers.contains(name) else { fail("Duplicate tenant") }
      readers[name] = user.to_owned()
    }
  }
  return request => {
    guard demo_user(request) is Some(user) else { return Deny(401) }
    guard request.http_method == "GET" &&
      order_tenant(request.path) is Some(tenant) &&
      readers.get(tenant) == Some(user) else {
      return Deny(403)
    }
    Allow([("x-authenticated-user", user)])
  }
}

///|
fn compile_reader_service(line : BytesView) -> @authz.Service raise {
  @authz.Service::new(
    compile_reader_policy(line),
    allowed_headers=["authorization"],
    identity_headers=["x-authenticated-user"],
  ).without_upstream_authorization()
}

///|
fn compile_directory_reader(bytes : Bytes) -> @authz.AsyncService raise {
  let policy = compile_reader_policy(bytes[:])
  @authz.AsyncService::new(
    request => {
      match policy(request) {
        Allow(_) => directory_policy(request)
        other => other
      }
    },
    allowed_headers=["authorization"],
    identity_headers=["x-authenticated-user"],
  ).without_upstream_authorization()
}

///|
async fn read_snapshot_lines(
  input : &@io.Reader,
  process : async (BytesView) -> Unit,
) -> Unit {
  let line : Array[Byte] = []
  while input.read_some(max_len=256) is Some(chunk) {
    for byte in chunk {
      if byte == b'\n' {
        let raw = Bytes::from_array(line)
        let content = raw.strip_suffix(b"\r").unwrap_or(raw[:])
        process(content)
        line.clear()
      } else if line.length() < max_snapshot_bytes + 2 {
        // One extra byte admits CRLF, the second marks an overlong line.
        line.push(byte)
      }
    }
  }
}

///|
async fn read_snapshots(
  input : &@io.Reader,
  install : (@authz.Service) -> Unit,
  acknowledge : async (Bool) -> Unit,
) -> Unit {
  read_snapshot_lines(input, line => {
    let candidate = Some(compile_reader_service(line)) catch { _ => None }
    if candidate is Some(service) {
      install(service)
    }
    acknowledge(candidate is Some(_))
  })
}

///|
async fn serve_reloadable_orders() -> Unit {
  let handle = @transport.new_reloadable_server(
    compile_reader_service(b"empty"),
  )
  @async.any([
    () => handle.server.serve(host="127.0.0.1", port=19001),
    () => {
      read_snapshots(@stdio.stdin, next => handle.replace_service(next), ok => {
        @stdio.stdout.write(if ok { b"applied\n" } else { b"rejected\n" })
      })
    },
  ])
}

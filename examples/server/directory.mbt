///|
// Only a verified demo principal can reach this fixed loopback directory.
async fn directory_policy(request : @authz.Request) -> @authz.Decision {
  guard demo_user(request) is Some(user) else { return Deny(401) }
  guard request.http_method == "GET" else { return Deny(403) }
  guard order_tenant(request.path) is Some(tenant) else { return Deny(403) }
  check_directory(user, tenant) catch {
    _ => Unavailable
  }
}

///|
async fn check_directory(user : String, tenant : String) -> @authz.Decision {
  let (response, client) = @http.get_stream(
    "http://127.0.0.1:19003/allow/" + user,
    headers={ "Accept-Encoding": "identity" },
  )
  defer client.close()
  match response.code {
    404 => return Deny(403)
    200 => ()
    _ => return Unavailable
  }
  // Read one byte past the longest valid tenant, even with a chunked response.
  let bytes = FixedArray::make(6, b'\x00')
  let mut used = 0
  while used < bytes.length() {
    let count = client.read(bytes, offset=used)
    if count == 0 {
      break
    }
    used += count
  }
  let member_of = match Bytes::from_array(bytes[:used]) {
    b"acme" => "acme"
    b"other" => "other"
    _ => return Unavailable
  }
  if member_of == tenant {
    Allow([("x-authenticated-user", user)])
  } else {
    Deny(403)
  }
}

///|
async fn serve_directory(service : @authz.AsyncService) -> Unit {
  @transport.new_async_server(service, policy_timeout_ms=350, max_in_flight=2).serve(
    host="127.0.0.1",
    port=19001,
  )
}

///|
async test "sync and async gRPC Check callbacks receive the selected JWT roles" {
  // xds-protos 1.86.0 CheckRequest with orders.roles = ["reader"] in jwt_authn metadata.
  let accepted = b"\x0aU\x22\x0a\x12\x08\x12\x03GET\x22\x01/ZG\x0aE\x0a\x1cenvoy.filters.http.jwt_authn\x12%\x0a#\x0a\x06orders\x12\x19*\x17\x0a\x15\x0a\x05roles\x12\x0c2\x0a\x0a\x08\x1a\x06reader"
  let policy = (
    _ : @authz.Request,
    _ : @authz.PolicyAttributes,
    fields : @authz.JwtFields,
  ) => {
    if fields.string_list("roles") == Some(["reader"]) {
      @authz.Decision::Allow([])
    } else {
      Deny(403)
    }
  }
  let sync = @authz.Service::with_jwt_fields(
    policy,
    payload_key="orders",
    string_claims=[],
    string_list_claims=["roles"],
    allowed_headers=[],
    identity_headers=[],
  )
  let pending = @authz.AsyncService::with_jwt_fields(
    (req, attrs, fields) => {
      @async.pause()
      policy(req, attrs, fields)
    },
    payload_key="orders",
    string_claims=[],
    string_list_claims=["roles"],
    allowed_headers=[],
    identity_headers=[],
  )
  for server in [new_server(sync), new_async_server(pending)] {
    with_async_channel(server, (channel, _) => {
      assert_eq(channel.unary(check_path, accepted).one(), b"\x0a\x00\x1a\x00")
      let missing = channel.unary(check_path, request_prefix + b"a")
      assert_eq(missing.one(), b"\x0a\x02\x08\x07\x12\x05\x0a\x03\x08\x93\x03")
    })
  }
}

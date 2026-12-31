///|
// Envoy CheckRequest.attributes.request.http with method GET and a two-byte path.
let request_prefix = b"\x0a\x0d\x22\x0b\x12\x09\x12\x03GET\x22\x02/"

///|
async fn verify_check_request_limit(
  server : @grpc.GrpcServer,
  paths : Array[String],
) -> Unit {
  let small = request_prefix + b"a"
  let expected = @authz.Service::new(_ => Allow([]), allowed_headers=[], identity_headers=[]).check(
    small,
  )
  with_async_channel(server, (channel, _) => {
    // Pad a valid CheckRequest with unknown field 15. The three-byte varints
    // encode payload lengths 65,516 through 65,518, excluding the gRPC frame.
    for
      (size, length) in [
        (65_535, b"\xec\xff\x03"),
        (65_536, b"\xed\xff\x03"),
        (65_537, b"\xee\xff\x03"),
      ] {
      let prefix = small + b"\x7a" + length
      let request = prefix + Bytes::make(size - prefix.length(), b'x')
      let reply = channel.unary(check_path, request)
      if size <= 65_536 {
        assert_eq(reply.one(), expected)
      } else {
        assert_eq(reply.grpc_status, 8)
        assert_true(reply.messages.is_empty())
      }
    }
    assert_eq(paths, ["/a", "/a"])
    assert_eq(channel.unary(check_path, request_prefix + b"b").one(), expected)
    assert_eq(paths, ["/a", "/a", "/b"])
  })
}

///|
async test "synchronous Check accepts exactly 64 KiB and recovers after an oversized message" {
  let paths = []
  let service = @authz.Service::new(
    req => {
      paths.push(req.path)
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  verify_check_request_limit(new_server(service), paths)
}

///|
async test "Check returns distinct decisions on concurrent streams of one h2c connection" {
  let service = @authz.Service::new(
    req => if req.path == "/a" { Allow([]) } else { Deny(403) },
    allowed_headers=[],
    identity_headers=[],
  )
  let allowed = request_prefix + b"a"
  let denied = request_prefix + b"b"
  let expected_allow = service.check(allowed)
  let expected_deny = service.check(denied)
  assert_not_eq(expected_allow, expected_deny)
  @async.with_timeout(10000, () => {
    @async.with_task_group(group => {
      let server = new_server(service)
      let port = server.bind(port=0).port()
      let serving = group.spawn(() => server.serve())
      let channel = @grpc.MuxChannel::connect("127.0.0.1", port)
      let pump = group.spawn(() => channel.read_pump())
      let allow_call = group.spawn(() => channel.unary(check_path, allowed))
      let deny_call = group.spawn(() => channel.unary(check_path, denied))
      assert_eq(allow_call.wait().one(), expected_allow)
      assert_eq(deny_call.wait().one(), expected_deny)
      // Leave the request stream open. This client sets the wire deadline
      // only, so DEADLINE_EXCEEDED must come back from the server.
      let pending = channel.open_bidi(check_path, metadata=[
        { name: b"grpc-timeout", value: b"30m", },
      ])
      pending.send(allowed)
      assert_true(pending.recv() is None)
      assert_eq(pending.reply().grpc_status, 4)
      serving.cancel()
      pump.wait()
      channel.close()
    })
  })
}

///|
async test "Check rejects invalid requests and distinguishes policy failure from denial" {
  let service = @authz.Service::new(_ => Unavailable, allowed_headers=[], identity_headers=[])
  @async.with_timeout(10000, () => {
    @async.with_task_group(group => {
      let server = new_server(service)
      let port = server.bind(port=0).port()
      let serving = group.spawn(() => server.serve())
      let channel = @grpc.Channel::connect("127.0.0.1", port)
      let req = request_prefix + b"a"
      let invalid = channel.unary(check_path, b"")
      assert_eq(invalid.grpc_status, 3)
      assert_true(invalid.messages.is_empty())
      let multi = channel.client_streaming(check_path, [req, req])
      assert_eq(multi.grpc_status, 3)
      let oversized = channel.unary(check_path, Bytes::make(65537, 0))
      assert_eq(oversized.grpc_status, 8)
      let unavailable = channel.unary(check_path, req)
      assert_eq(unavailable.grpc_status, 14)
      assert_true(unavailable.messages.is_empty())
      channel.close()
      server.graceful_stop()
      serving.wait()
    })
  })
}

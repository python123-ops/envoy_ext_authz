///|
let trace_ids = "4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7"

///|
async test "trace visibility follows the header selection across a suspended policy" {
  let entry = @proto.PbWriter::new()
  entry.string_(1, "traceparent")
  entry.string_(2, "00-" + trace_ids + "-01")
  let http = @proto.PbWriter::new()
  http.string_(2, "GET")
  http.string_(4, "/orders")
  http.message_(3, entry.to_bytes())
  let request = @proto.PbWriter::new()
  request.message_(2, http.to_bytes())
  let attrs = @proto.PbWriter::new()
  attrs.message_(4, request.to_bytes())
  let check = @proto.PbWriter::new()
  check.message_(1, attrs.to_bytes())
  for enabled in [false, true] {
    let mut observed : String? = None
    let service = @envoy_ext_authz.AsyncService::new(
      req => {
        @async.pause()
        observed = req.trace_parent().map(p => p.trace_id)
        Deny(403)
      },
      allowed_headers=if enabled { ["traceparent"] } else { [] },
      identity_headers=[],
    )
    assert_eq(service.check(check.to_bytes()), plain_403)
    assert_eq(
      observed,
      if enabled {
        Some("4bf92f3577b34da6a3ce929d0e0e4736")
      } else {
        None
      },
    )
  }
}

///|
test "decode version 00 trace and parent IDs and mask the low sampled bit" {
  for
    (flags, bits, sampled) in [
      ("00", 0, false),
      ("01", 1, true),
      ("fe", 254, false),
      ("ff", 255, true),
    ] {
    let value = "00-" + trace_ids + "-" + flags
    guard @envoy_ext_authz.TraceParent::parse(value) is Some(parent) else {
      fail("expected valid traceparent")
    }
    assert_eq(parent.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736")
    assert_eq(parent.parent_id, "00f067aa0ba902b7")
    assert_eq(parent.trace_flags.to_int(), bits)
    assert_eq(parent.sampled(), sampled)
    let req : @envoy_ext_authz.Request = {
      http_method: "GET",
      path: "/",
      headers: { "traceparent": value },
    }
    assert_eq(req.trace_parent().unwrap().trace_id, parent.trace_id)
  }
}

///|
test "unsupported, malformed and missing trace context is unavailable" {
  let valid = "00-" + trace_ids + "-01"
  for
    invalid in [
      "",
      valid.to_upper(),
      "01-" + trace_ids + "-01",
      "ff-" + trace_ids + "-01",
      "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
      "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
      valid + "-00",
      valid + "," + valid,
      valid + " ",
      "00-" + trace_ids + "-+1",
      "00-" + trace_ids + "-0g",
      "00-4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7-01",
    ] {
    assert_true(@envoy_ext_authz.TraceParent::parse(invalid) is None)
  }
  let req : @envoy_ext_authz.Request = {
    http_method: "GET",
    path: "/",
    headers: {},
  }
  assert_true(req.trace_parent() is None)
}

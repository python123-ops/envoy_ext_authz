///|
fn decode_request(
  data : Bytes,
  allowed_headers : Array[String],
) -> Request raise {
  let (request, _) = decode_request_context(data, allowed_headers, [])
  request
}

///|
fn wrapped_http(http : Bytes, extra_attributes~ : Bytes = b"") -> Bytes {
  let request = @proto.PbWriter::new()
  request.message_(2, http)
  let attributes = @proto.PbWriter::new()
  attributes.message_(4, request.to_bytes())
  let check = @proto.PbWriter::new()
  check.message_(1, attributes.to_bytes() + extra_attributes)
  check.to_bytes()
}

///|
fn fixture_http() -> @proto.PbWriter {
  let http = @proto.PbWriter::new()
  http.string_(2, "GET")
  http.string_(4, "/")
  http
}

///|
fn rejected_wire(data : Bytes) -> Bool {
  ignore(decode_request(data, ["authorization"])) catch {
    _ => return true
  }
  false
}

///|
test "Envoy v3 route context is case sensitive and independent of request headers" {
  // xds-protos 1.86.0, CheckRequest.SerializeToString(deterministic=True).
  let fixture = b"\x0aY\x22\x1c\x12\x1a\x12\x03GET\x1a\x0c\x0a\x04role\x12\x04user\x22\x05/docsR\x0c\x0a\x04Role\x12\x04caseR\x09\x0a\x05empty\x12\x00R\x0d\x0a\x04role\x12\x05adminR\x11\x0a\x06secret\x12\x07private"
  let (req, ctx) = decode_request_context(fixture, ["role"], [
    "role", "Role", "empty", "absent",
  ])
  assert_eq(req.path, "/docs")
  assert_eq(req.headers.get("role"), Some("user"))
  assert_eq(ctx.get("role"), Some("admin"))
  assert_eq(ctx.get("Role"), Some("case"))
  assert_eq(ctx.get("empty"), Some(""))
  assert_eq(ctx.get("absent"), None)
  assert_eq(ctx.get("secret"), None)
  let (_, only_upper) = decode_request_context(fixture, [], ["Role"])
  assert_eq(only_upper.length(), 1)
  assert_eq(only_upper.get("role"), None)
}

///|
test "route map entries support omitted proto3 strings and preserve text" {
  let fields = @proto.PbWriter::new()
  fields.message_(10, b"\x0a\x03key")
  fields.message_(10, b"\x12\x03val")
  fields.map_string_string(10, "punctuation", " A, B\n")
  fields.map_string_string(10, "ignored", "one")
  fields.map_string_string(10, "ignored", "two")
  let input = wrapped_http(
    fixture_http().to_bytes(),
    extra_attributes=fields.to_bytes(),
  )
  let (_, ctx) = decode_request_context(input, [], ["key", "", "punctuation"])
  assert_eq(ctx.get("key"), Some(""))
  assert_eq(ctx.get(""), Some("val"))
  assert_eq(ctx.get("punctuation"), Some(" A, B\n"))
  assert_eq(ctx.get("ignored"), None)
}

///|
test "selected route keys reject ambiguous entries and malformed protobuf strings" {
  let bad = [
    b"\x52\x05\x0a\x03key\x52\x05\x0a\x03key", // Two map entries, same selected key.
     b"\x52\x0a\x0a\x03key\x0a\x03key", // Two key fields in one entry.
     b"\x52\x09\x0a\x03key\x12\x00\x12\x00", // Two value fields.
     b"\x52\x03\x0a\x01\xff", // Invalid UTF-8 key.
     b"\x52\x08\x0a\x03key\x12\x01\xff", // Invalid UTF-8 value.
     b"\x52\x07\x0a\x03key\x12\x01", // Truncated value.
     b"\x52\x07\x0a\x03key\x10\x01", // Wrong wire type for value.
     b"\x50\x00", // Wrong wire type for context_extensions.
  ]
  for fields in bad {
    let input = wrapped_http(fixture_http().to_bytes(), extra_attributes=fields)
    let invalid = try {
      ignore(decode_request_context(input, [], ["key"]))
      false
    } catch {
      _ => true
    }
    assert_true(invalid)
    let (req, ignored) = decode_request_context(input, [], [])
    assert_eq(req.http_method, "GET")
    assert_true(ignored.is_empty())
  }
}

///|
test "real Envoy raw headers fixture preserves target and filters binary metadata" {
  // Serialized by envoy.service.auth.v3.CheckRequest in xds-protos 1.86.0.
  let fixture = b"\x0aD\x22B\x12@\x12\x03GET\x22\x0b/orders?q=1j,\x0a\x1c\x0a\x0dauthorization\x1a\x0bBearer demo\x0a\x0c\x0a\x07x-debug\x1a\x01\xff"
  let req = decode_request(fixture, ["authorization"])
  assert_eq(req.http_method, "GET")
  assert_eq(req.path, "/orders?q=1")
  assert_eq(req.headers.length(), 1)
  assert_eq(req.headers.get("authorization"), Some("Bearer demo"))
}

///|
test "string map headers and unknown fields" {
  let http = fixture_http()
  http.uint64(47, 11)
  http.fixed32(48, 77)
  http.fixed64(49, 123)
  http.map_string_string(3, "x-scope", "one")
  http.map_string_string(3, "x-debug", "private")
  let parsed = decode_request(wrapped_http(http.to_bytes()), ["x-scope"])
  assert_eq(parsed.headers.length(), 1)
  assert_eq(parsed.headers.get("x-scope"), Some("one"))
}

///|
test "inconsistent or duplicate request input never reaches the policy" {
  let duplicate = fixture_http()
  duplicate.map_string_string(3, "authorization", "one")
  duplicate.map_string_string(3, "authorization", "two")
  assert_true(rejected_wire(wrapped_http(duplicate.to_bytes())))
  let raw_value = @proto.PbWriter::new()
  raw_value.string_(1, "authorization")
  raw_value.bytes_(3, b"one")
  let raw_headers = @proto.PbWriter::new()
  raw_headers.message_(1, raw_value.to_bytes())
  raw_headers.message_(1, raw_value.to_bytes())
  let raw = fixture_http()
  raw.message_(13, raw_headers.to_bytes())
  assert_true(rejected_wire(wrapped_http(raw.to_bytes())))
  let merged = fixture_http()
  merged.map_string_string(3, "authorization", "Bearer a,Bearer b")
  assert_true(rejected_wire(wrapped_http(merged.to_bytes())))
  let mixed = fixture_http()
  mixed.map_string_string(3, "x-flag", "a")
  mixed.message_(13, b"")
  assert_true(rejected_wire(wrapped_http(mixed.to_bytes())))
  for key in ["Authorization", "x-invalid\r"] {
    let invalid = fixture_http()
    invalid.map_string_string(3, key, "value")
    assert_true(rejected_wire(wrapped_http(invalid.to_bytes())))
  }
  let value = fixture_http()
  value.map_string_string(3, "authorization", "unsafe\nvalue")
  assert_true(rejected_wire(wrapped_http(value.to_bytes())))
  let methods = fixture_http()
  methods.string_(2, "POST")
  assert_true(rejected_wire(wrapped_http(methods.to_bytes())))
}

///|
test "malformed protobuf and narrowing overflows are rejected" {
  for
    input in [
      b"", b"\x00", b"\x09\x01", b"\x0f", b"\x0a\xff", b"\x0a\x03\x00", b"\x8a\x80\x80\x80\x10\x00",
      b"\x0a\x80\x80\x80\x80\x10", b"\x80\x80\x80\x80\x80\x80\x80\x80\x80\x02",
    ] {
    assert_true(rejected_wire(input))
  }
  let verb = @proto.PbWriter::new()
  verb.bytes_(2, b"\xff")
  verb.string_(4, "/")
  assert_true(rejected_wire(wrapped_http(verb.to_bytes())))
  let valid = wrapped_http(fixture_http().to_bytes())
  // Each suffix would look like a harmless unknown field after truncating its
  // tag or length to 32 bits, or its ten-octet scalar to 64 bits.
  for
    suffix in [
      b"\xa0\x80\x80\x80\x10\x00", b"\x2a\x80\x80\x80\x80\x10", b"\x28\x80\x80\x80\x80\x80\x80\x80\x80\x80\x02",
    ] {
    assert_true(rejected_wire(valid + suffix))
  }
}

///|
test "Digest credential with a comma needs Envoy raw headers" {
  let digest = "Digest username=\"alice\", realm=\"internal\""
  let legacy = fixture_http()
  legacy.map_string_string(3, "authorization", digest)
  assert_true(rejected_wire(wrapped_http(legacy.to_bytes())))
  let header = @proto.PbWriter::new()
  header.string_(1, "authorization")
  header.bytes_(3, @utf8.encode(digest))
  let map = @proto.PbWriter::new()
  map.message_(1, header.to_bytes())
  let raw = fixture_http()
  raw.message_(13, map.to_bytes())
  let req = decode_request(wrapped_http(raw.to_bytes()), ["authorization"])
  assert_eq(req.headers.get("authorization"), Some(digest))
}

///|
test "response bytes equal official v3 allow and deny fixtures" {
  // Serialized independently using envoy.service.auth.v3.CheckResponse.
  assert_eq(
    encode_response(Allow([("x-auth-id", "user")]), [
      "x-auth-id", "x-auth-group",
    ]),
    b"\x0a\x00\x1a%\x12\x15\x0a\x11\x0a\x09x-auth-id\x12\x04user\x18\x02*\x0cx-auth-group",
  )
  assert_eq(
    encode_response(Deny(401), []),
    b"\x0a\x02\x08\x10\x12\x05\x0a\x03\x08\x91\x03",
  )
  assert_eq(
    encode_response(Deny(403), []),
    b"\x0a\x02\x08\x07\x12\x05\x0a\x03\x08\x93\x03",
  )
}

///|
test "forbidden mutations and non-policy outcomes cannot produce a CheckResponse" {
  let decisions : Array[Decision] = [
    Allow([("authorization", "value")]),
    Allow([("X-Auth-Id", "alice")]),
    Allow([("x-auth-id", "alice"), ("x-auth-id", "bob")]),
    Allow([("x-auth-id", "alice\r\nspoof: yes")]),
    Allow([("x-auth-id", "")]),
    Allow([("x-auth-id", "  \t")]),
    Allow([("x-auth-id", " alice")]),
    Allow([("x-auth-id", "alice\t")]),
    Allow([("x-auth-id", "alice\u3000")]),
    Deny(200),
    Deny(500),
    Unavailable,
  ]
  for decision in decisions {
    let ok = try {
      ignore(encode_response(decision, ["x-auth-id"]))
      true
    } catch {
      _ => false
    }
    assert_false(ok)
  }
}

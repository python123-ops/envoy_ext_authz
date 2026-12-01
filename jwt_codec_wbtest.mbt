///|
fn jwt_test_field(number : Int32, value : Bytes) -> Bytes {
  let writer = @proto.PbWriter::new()
  writer.message_(number, value)
  writer.to_bytes()
}

///|
fn jwt_test_entry(key : String, value : Bytes, field~ : Int32 = 1) -> Bytes {
  // Protobuf allows a map entry's value to precede its key.
  let writer = @proto.PbWriter::new()
  writer.message_(2, value)
  writer.string_(1, key)
  jwt_test_field(field, writer.to_bytes())
}

///|
fn jwt_test_metadata(provider : Bytes) -> Bytes {
  jwt_test_entry("envoy.filters.http.jwt_authn", provider)
}

///|
fn jwt_test_provider(fields : Bytes) -> Bytes {
  jwt_test_entry("verified", jwt_test_field(5, fields))
}

///|
fn jwt_test_check(metadata : Bytes) -> Bytes {
  wrapped_http(
    fixture_http().to_bytes(),
    extra_attributes=jwt_test_field(11, metadata),
  )
}

///|
fn rejects_jwt(data : Bytes) -> Bool {
  ignore(decode_jwt_claims(data, "verified", { "sub": true })) catch {
    _ => return true
  }
  false
}

///|
test "xds-protos CheckRequest selects top-level strings and preserves empty values" {
  // Built using xds-protos 1.86.0, CheckRequest.SerializeToString(deterministic=True).
  // A request header, route metadata and a second payload carry alternative subjects.
  let fixture = b"\x0a\xba\x02\x22\x19\x12\x17\x12\x03GET\x1a\x0d\x0a\x03sub\x12\x06header\x22\x01/R\x0c\x0a\x03sub\x12\x05routeZ\xca\x01\x0a\xc7\x01\x0a\x1cenvoy.filters.http.jwt_authn\x12\xa6\x01\x0a\x1b\x0a\x05other\x12\x12*\x10\x0a\x0e\x0a\x03sub\x12\x07\x1a\x05wrong\x0a\x86\x01\x0a\x08verified\x12z*x\x0a\x0a\x0a\x04bool\x12\x02 \x01\x0a\x0b\x0a\x05empty\x12\x02\x1a\x00\x0a\x14\x0a\x04list\x12\x0c2\x0a\x0a\x08\x1a\x06secret\x0a\x0e\x0a\x01n\x12\x09\x11\x00\x00\x00\x00\x00\x00\xf8?\x0a\x1c\x0a\x06nested\x12\x12*\x10\x0a\x0e\x0a\x03sub\x12\x07\x1a\x05wrong\x0a\x09\x0a\x03nil\x12\x02\x08\x00\x0a\x0e\x0a\x03sub\x12\x07\x1a\x05alicejB\x0a@\x0a\x1cenvoy.filters.http.jwt_authn\x12 \x0a\x1e\x0a\x08verified\x12\x12*\x10\x0a\x0e\x0a\x03sub\x12\x07\x1a\x05wrong"
  let selected = {
    "sub": true,
    "empty": true,
    "bool": true,
    "list": true,
    "nested": true,
    "nil": true,
    "n": true,
    "missing": true,
  }
  let claims = decode_jwt_claims(fixture, "verified", selected)
  assert_eq(claims.length(), 2)
  assert_eq(claims.get("sub"), Some("alice"))
  assert_eq(claims.get("empty"), Some(""))
  assert_true(decode_jwt_claims(fixture, "Verified", selected).is_empty())
}

///|
test "typed JWT metadata is rejected in either order and even without an untyped entry" {
  // Independent xds-protos 1.86.0 CheckRequest with an Any containing an empty Struct.
  let typed_only = b"\x0aPZN\x12L\x0a\x1cenvoy.filters.http.jwt_authn\x12,\x0a*type.googleapis.com/google.protobuf.Struct"
  assert_true(rejects_jwt(typed_only))
  let typed = jwt_test_entry("envoy.filters.http.jwt_authn", b"", field=2)
  let good_sub = jwt_test_entry("sub", b"\x1a\x01x")
  let untyped = jwt_test_metadata(jwt_test_provider(good_sub))
  assert_true(rejects_jwt(jwt_test_check(typed + untyped)))
  assert_true(rejects_jwt(jwt_test_check(untyped + typed)))
  let unrelated = jwt_test_entry("another.filter", b"\xff", field=2)
  let claims = decode_jwt_claims(
    jwt_test_check(unrelated + untyped),
    "verified",
    { "sub": true },
  )
  assert_eq(claims.get("sub"), Some("x"))
}

///|
test "selected JWT path rejects duplicate fields and map keys at every level" {
  let claim = jwt_test_entry("sub", b"\x1a\x00")
  let payload = jwt_test_provider(claim)
  let metadata = jwt_test_metadata(payload)
  let check = jwt_test_check(metadata)
  let attr_field = jwt_test_field(11, metadata)
  for
    bad in [
      check + check,
      wrapped_http(
        fixture_http().to_bytes(),
        extra_attributes=attr_field + attr_field,
      ),
      jwt_test_check(metadata + metadata),
      jwt_test_check(jwt_test_metadata(payload + payload)),
      jwt_test_check(jwt_test_metadata(jwt_test_provider(claim + claim))),
    ] {
    assert_true(rejects_jwt(bad))
  }
  // A non-string claim still occupies its selected map key.
  let wrong_kind = jwt_test_entry("sub", b"\x20\x00")
  assert_true(
    rejects_jwt(
      jwt_test_check(jwt_test_metadata(jwt_test_provider(wrong_kind + claim))),
    ),
  )
}

///|
test "invalid selected protobuf Value kinds and invalid UTF-8 fail closed" {
  for
    bad in [
      b"", b"\x1a\x01\xff", b"\x1a\x05a", b"\x1a\x00\x1a\x00", b"\x1a\x01s\x20\x01",
      b"\x2a\x00\x1a\x01s", b"\x08\x03", b"\x11\x00\x00\x00\x00\x00\x00\xf0\x7f", // Infinity is not a JSON number.
       b"\x0a\x00", b"\x10\x00", b"\x18\x00", b"\x25\x00\x00\x00\x00", b"\x28\x00",
      b"\x30\x00",
    ] {
    let fields = jwt_test_entry("sub", bad)
    assert_true(
      rejects_jwt(jwt_test_check(jwt_test_metadata(jwt_test_provider(fields)))),
    )
    assert_true(
      rejects_jwt(
        jwt_test_check(jwt_test_metadata(jwt_test_entry("verified", bad))),
      ),
    )
  }
}

///|
test "wrong wire types and ambiguous map entries on the JWT path fail closed" {
  let ns = jwt_test_metadata(b"")
  assert_true(rejects_jwt(b"\x08\x01"))
  assert_true(
    rejects_jwt(
      wrapped_http(fixture_http().to_bytes(), extra_attributes=b"\x58\x01"),
    ),
  )
  assert_true(rejects_jwt(jwt_test_check(b"\x08\x00")))
  assert_true(rejects_jwt(jwt_test_check(b"\x10\x01" + ns)))
  for
    bad_field in [
      b"\x08\x01",
      jwt_test_field(1, b"\x0a\x01\xff"),
      jwt_test_field(1, b"\x08\x00"),
      jwt_test_field(1, b"\x0a\x03sub\x0a\x03sub"),
      jwt_test_field(1, b"\x0a\x03sub\x12\x00\x12\x00"),
      jwt_test_field(1, b"\x0a\x03sub\x10\x01"),
      jwt_test_field(1, b"\x0a\x03sub"),
    ] {
    assert_true(
      rejects_jwt(
        jwt_test_check(jwt_test_metadata(jwt_test_provider(bad_field))),
      ),
    )
  }
}

///|
test "unselected metadata values and non-string claim subtrees remain opaque" {
  let selected = { "sub": true, "object": true, "list": true }
  let fields = jwt_test_entry("sub", b"\x1a\x03one") +
    jwt_test_entry("skip", b"\xff") +
    jwt_test_entry("skip", b"\xff") +
    jwt_test_entry("object", jwt_test_field(5, b"\xff")) +
    jwt_test_entry("list", jwt_test_field(6, b"\xff"))
  let other = jwt_test_entry("ignored", b"\xff")
  let metadata = jwt_test_entry("ignored.filter", b"\xff") +
    jwt_test_metadata(other + jwt_test_provider(fields))
  let claims = decode_jwt_claims(jwt_test_check(metadata), "verified", selected)
  assert_eq(claims.length(), 1)
  assert_eq(claims.get("sub"), Some("one"))
  let scalar = jwt_test_metadata(jwt_test_entry("verified", b"\x1a\x01x"))
  assert_true(
    decode_jwt_claims(jwt_test_check(scalar), "verified", selected).is_empty(),
  )
}

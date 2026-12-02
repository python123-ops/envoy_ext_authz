///|
fn decode_jwt_claims(
  data : Bytes,
  payload_key : String,
  allowed_claims : Map[String, Bool],
) -> Map[String, String] raise {
  let fields : Map[String, JwtClaimKind] = Map([])
  for key, _ in allowed_claims {
    fields[key] = StringClaim
  }
  decode_jwt_fields(data, payload_key, fields).strings
}

///|
test "xds-protos lists preserve order, repetitions, empty elements and empty lists" {
  // xds-protos 1.86.0 CheckRequest.SerializeToString(deterministic=True).
  let fixture = b"\x0a\xad\x01\x22\x0a\x12\x08\x12\x03GET\x22\x01/Z\x9e\x01\x0a\x9b\x01\x0a\x1cenvoy.filters.http.jwt_authn\x12{\x0ay\x0a\x08verified\x12m*k\x0a\x22\x0a\x03aud\x12\x1b2\x19\x0a\x05\x1a\x03two\x0a\x02\x1a\x00\x0a\x05\x1a\x03one\x0a\x05\x1a\x03two\x0a\x0b\x0a\x05empty\x12\x022\x00\x0a(\x0a\x05mixed\x12\x1f2\x1d\x0a\x07\x1a\x05grant\x0a\x09\x11\x00\x00\x00\x00\x00\x00\x1c@\x0a\x07\x1a\x05other\x0a\x0e\x0a\x03sub\x12\x07\x1a\x05alice"
  let claims = decode_jwt_fields(fixture, "verified", {
    "sub": StringClaim,
    "aud": StringListClaim,
    "empty": StringListClaim,
    "mixed": StringListClaim,
    "missing": StringListClaim,
  })
  assert_eq(claims.string("sub"), Some("alice"))
  assert_eq(claims.string_list("aud"), Some(["two", "", "one", "two"]))
  assert_eq(claims.string_list("empty"), Some([]))
  assert_eq(claims.string_list("mixed"), None)
  assert_eq(claims.string_list("missing"), None)
  assert_eq(claims.string_list("sub"), None)
  assert_eq(claims.string("aud"), None)
  guard claims.string_list("aud") is Some(copy) else {
    fail("missing fixture claim")
  }
  copy[0] = "modified"
  assert_eq(claims.string_list("aud"), Some(["two", "", "one", "two"]))
  let wrong_types = decode_jwt_fields(fixture, "verified", {
    "aud": StringClaim,
    "sub": StringListClaim,
  })
  assert_eq(wrong_types.string_list("aud"), None)
  assert_eq(wrong_types.string("sub"), None)
}

///|
fn jwt_test_list_check(value : Bytes) -> Bytes {
  jwt_test_check(
    jwt_test_metadata(jwt_test_provider(jwt_test_entry("groups", value))),
  )
}

///|
test "mixed lists with nested items never expose a subset of strings" {
  let valid = jwt_test_field(1, b"\x1a\x04read")
  for
    item in [
      b"\x08\x00", b"\x11\x00\x00\x00\x00\x00\x00\x00\x00", b"\x20\x01", b"\x2a\x00",
      b"\x32\x00",
    ] {
    let element = jwt_test_field(1, item)
    for contents in [element + valid, valid + element] {
      let claims = decode_jwt_fields(
        jwt_test_list_check(jwt_test_field(6, contents)),
        "verified",
        { "groups": StringListClaim },
      )
      assert_eq(claims.string_list("groups"), None)
    }
  }
}

///|
test "malformed selected ListValue and malformed members fail even after a type mismatch" {
  let non_string = jwt_test_field(1, b"\x20\x01")
  for
    malformed in [
      b"\x08\x01", // ListValue.values used the wrong wire type.
      b"\x0a\x03", // Truncated Value.
      jwt_test_field(1, b""), // Missing Value kind.
      jwt_test_field(1, b"\x18\x01"), // Wrong wire type for a string.
      jwt_test_field(1, b"\x1a\x01\xff"),
      jwt_test_field(1, b"\x1a\x00\x1a\x00"),
      jwt_test_field(1, b"\x1a\x01s\x20\x00"),
    ] {
    for contents in [malformed + non_string, non_string + malformed] {
      let check = jwt_test_list_check(jwt_test_field(6, contents))
      let rejected = try {
        ignore(
          decode_jwt_fields(check, "verified", { "groups": StringListClaim }),
        )
        false
      } catch {
        _ => true
      }
      assert_true(rejected)
      // The legacy string projection treats an irrelevant list body as opaque.
      assert_true(
        decode_jwt_claims(check, "verified", { "groups": true }).is_empty(),
      )
      let unselected = decode_jwt_fields(check, "verified", {
        "other": StringListClaim,
      })
      assert_eq(unselected.string_list("groups"), None)
    }
  }
}

///|
test "duplicated selected list claims and duplicated Value kinds fail closed" {
  let empty = jwt_test_entry("groups", b"\x32\x00")
  let duplicate = jwt_test_check(
    jwt_test_metadata(jwt_test_provider(empty + empty)),
  )
  for check in [duplicate, jwt_test_list_check(b"\x32\x00\x32\x00")] {
    let rejected = try {
      ignore(
        decode_jwt_fields(check, "verified", { "groups": StringListClaim }),
      )
      false
    } catch {
      _ => true
    }
    assert_true(rejected)
  }
}

///|
fn jwt_roles_request(roles : Bytes) -> Bytes {
  let payload = jwt_entries([
    ("sub", jwt_string_value("alice")),
    ("roles", roles),
    ("hidden", jwt_string_value("hidden")),
  ])
  jwt_check(
    metadata=jwt_entries([
      (
        "envoy.filters.http.jwt_authn",
        jwt_entries([("orders", jwt_message(5, payload))]),
      ),
    ]),
  )
}

///|
async test "JWT field callbacks preserve selection, order, and empty lists" {
  let strings = ["sub"]
  let lists = ["roles"]
  let policy = (
    req : @envoy_ext_authz.Request,
    attrs : @envoy_ext_authz.PolicyAttributes,
    fields : @envoy_ext_authz.JwtFields,
  ) => {
    guard req.headers.get("sub") == Some("from-header") &&
      attrs.route_context.get("sub") == Some("from-route") &&
      attrs.source_principal == Some("from-peer") &&
      fields.string("sub") == Some("alice") &&
      fields.string("roles") is None &&
      fields.string("hidden") is None &&
      fields.string_list("sub") is None else {
      return @envoy_ext_authz.Decision::Unavailable
    }
    match fields.string_list("roles") {
      Some(items) if items == ["reader", "audit", "reader"] => {
        items[0] = "changed"
        if fields.string_list("roles") == Some(["reader", "audit", "reader"]) {
          Allow([])
        } else {
          Unavailable
        }
      }
      Some([]) => Deny(403)
      None => Deny(401)
      _ => Unavailable
    }
  }
  let sync = @envoy_ext_authz.Service::with_jwt_fields(
      policy,
      payload_key="orders",
      string_claims=strings,
      string_list_claims=lists,
      allowed_headers=["sub"],
      identity_headers=[],
      allowed_context_keys=["sub"],
    )
    .without_upstream_authorization()
    .with_bearer_challenge("orders")
  let pending = @envoy_ext_authz.AsyncService::with_jwt_fields(
      (req, attrs, fields) => {
        @async.pause()
        policy(req, attrs, fields)
      },
      payload_key="orders",
      string_claims=strings,
      string_list_claims=lists,
      allowed_headers=["sub"],
      identity_headers=[],
      allowed_context_keys=["sub"],
    )
    .with_bearer_challenge("orders")
    .without_upstream_authorization()
  strings[0] = "hidden"
  lists[0] = "hidden"
  let reader = jwt_message(1, jwt_string_value("reader"))
  let audit = jwt_message(1, jwt_string_value("audit"))
  let cases : Array[(Bytes, @envoy_ext_authz.Decision)] = [
    (jwt_message(6, reader + audit + reader), Allow([])),
    (jwt_message(6, b""), Deny(403)),
    (jwt_string_value("reader"), Deny(401)),
    (jwt_message(6, reader + jwt_message(1, b"\x20\x01")), Deny(401)),
  ]
  for (value, expected) in cases {
    let request = jwt_roles_request(value)
    let reference = @envoy_ext_authz.Service::new(
        _ => expected,
        allowed_headers=[],
        identity_headers=[],
      )
      .with_bearer_challenge("orders")
      .without_upstream_authorization()
      .check(request)
    assert_eq(sync.check(request), reference)
    assert_eq(pending.check(request), reference)
  }
}

///|
test "JWT field names must be unique within and between both exact selections" {
  for
    (strings, lists, expected) in [
      ([], [], None),
      ([""], ["roles"], Some("")),
      ([], [""], Some("")),
      (["sub", "sub"], [], Some("sub")),
      ([], ["roles", "roles"], Some("roles")),
      (["sub"], ["roles", "sub"], Some("sub")),
    ] {
    let sync = try {
      ignore(
        @envoy_ext_authz.Service::with_jwt_fields(
          (_, _, _) => Allow([]),
          payload_key="orders",
          string_claims=strings,
          string_list_claims=lists,
          allowed_headers=[],
          identity_headers=[],
        ),
      )
      None
    } catch {
      e => Some(e)
    }
    let pending = try {
      ignore(
        @envoy_ext_authz.AsyncService::with_jwt_fields(
          (_, _, _) => Allow([]),
          payload_key="orders",
          string_claims=strings,
          string_list_claims=lists,
          allowed_headers=[],
          identity_headers=[],
        ),
      )
      None
    } catch {
      e => Some(e)
    }
    for error in [sync, pending] {
      match error {
        Some(EmptyClaimSelection) => assert_true(expected is None)
        Some(InvalidClaimName(name)) => assert_eq(expected, Some(name))
        _ => fail("invalid JWT field configuration accepted or misreported")
      }
    }
  }
  for
    (strings, lists) in [(["sub"], []), ([], ["roles"]), (["Roles"], ["roles"])] {
    ignore(
      @envoy_ext_authz.Service::with_jwt_fields(
        (_, _, _) => Allow([]),
        payload_key="orders",
        string_claims=strings,
        string_list_claims=lists,
        allowed_headers=[],
        identity_headers=[],
      ),
    )
  }
}

///|
async test "malformed list elements affect only policies selecting their list type" {
  // A ListValue whose first embedded Value declares two bytes and supplies one.
  let bad = jwt_roles_request(jwt_message(6, b"\x0a\x02x"))
  let old = @envoy_ext_authz.Service::with_jwt_claims(
    (_, _, claims) => {
      if claims == { "sub": "alice" } {
        Allow([])
      } else {
        Unavailable
      }
    },
    payload_key="orders",
    allowed_claims=["sub", "roles"],
    allowed_headers=[],
    identity_headers=[],
  )
  let mut called = false
  let pending = @envoy_ext_authz.AsyncService::with_jwt_fields(
    (_, _, _) => {
      called = true
      Allow([])
    },
    payload_key="orders",
    string_claims=[],
    string_list_claims=["roles"],
    allowed_headers=[],
    identity_headers=[],
  )
  assert_eq(old.check(bad), b"\x0a\x00\x1a\x00")
  let invalid = Ok(pending.check(bad)) catch { e => Err(e) }
  assert_true(invalid is Err(InvalidRequest))
  let oversized = Ok(pending.check(Bytes::make(65537, b'\x00'))) catch {
    e => Err(e)
  }
  assert_true(oversized is Err(RequestTooLarge))
  assert_false(called)
}

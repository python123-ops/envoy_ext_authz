///|
fn jwt_message(field : Int32, bytes : Bytes) -> Bytes {
  let out = @proto.PbWriter::new()
  out.message_(field, bytes)
  out.to_bytes()
}

///|
// Both Struct.fields and Metadata.filter_metadata are field 1 string-message maps.
fn jwt_entries(fields : Array[(String, Bytes)]) -> Bytes {
  let out = @proto.PbWriter::new()
  for (name, value) in fields {
    let entry = @proto.PbWriter::new()
    entry.string_(1, name)
    entry.message_(2, value)
    out.message_(1, entry.to_bytes())
  }
  out.to_bytes()
}

///|
fn jwt_string_value(value : String) -> Bytes {
  let out = @proto.PbWriter::new()
  out.string_(3, value)
  out.to_bytes()
}

///|
fn jwt_metadata(payload_key : String) -> Bytes {
  let claims = jwt_entries([
    ("sub", jwt_string_value("from-jwt")),
    ("Sub", jwt_string_value("different-case")),
    ("extra", jwt_string_value("not-selected")),
  ])
  let wrong_payload = jwt_message(
    5,
    jwt_entries([("sub", jwt_string_value("from-other-payload"))]),
  )
  jwt_entries([
    ("other.filter", jwt_entries([("orders", wrong_payload)])),
    (
      "envoy.filters.http.jwt_authn",
      jwt_entries([
        (payload_key, jwt_message(5, claims)),
        ("alternate", wrong_payload),
      ]),
    ),
  ])
}

///|
fn jwt_check(metadata? : Bytes) -> Bytes {
  let http = @proto.PbWriter::new()
  http.string_(2, "GET")
  http.string_(4, "/orders")
  http.map_string_string(3, "sub", "from-header")
  let attrs = @proto.PbWriter::new()
  attrs.message_(1, source_peer("from-peer"))
  attrs.message_(4, jwt_message(2, http.to_bytes()))
  attrs.map_string_string(10, "sub", "from-route")
  attrs.message_(13, jwt_metadata("orders"))
  if metadata is Some(data) {
    attrs.message_(11, data)
  }
  jwt_message(1, attrs.to_bytes())
}

///|
fn checked_jwt_policy(
  req : @envoy_ext_authz.Request,
  attrs : @envoy_ext_authz.PolicyAttributes,
  claims : Map[String, String],
) -> @envoy_ext_authz.Decision {
  guard req.headers == { "sub": "from-header" } &&
    attrs.route_context == { "sub": "from-route" } &&
    attrs.source_principal == Some("from-peer") else {
    return Unavailable
  }
  if claims.is_empty() {
    Deny(401)
  } else if claims == { "sub": "from-jwt" } {
    Allow([("x-auth-user", "orders-user")])
  } else {
    Unavailable
  }
}

///|
async test "JWT policies expose selected claims separately from Envoy attributes and headers" {
  let names = ["sub"]
  let headers = ["sub"]
  let routes = ["sub"]
  let outputs = ["x-auth-user"]
  let sync = @envoy_ext_authz.Service::with_jwt_claims(
      checked_jwt_policy,
      payload_key="orders",
      allowed_claims=names,
      allowed_context_keys=routes,
      allowed_headers=headers,
      identity_headers=outputs,
    )
    .with_bearer_challenge("orders")
    .without_upstream_authorization()
  let pending = @envoy_ext_authz.AsyncService::with_jwt_claims(
      (req, attrs, claims) => {
        @async.pause()
        checked_jwt_policy(req, attrs, claims)
      },
      payload_key="orders",
      allowed_claims=names,
      allowed_context_keys=routes,
      allowed_headers=headers,
      identity_headers=outputs,
    )
    .without_upstream_authorization()
    .with_bearer_challenge("orders")
  names[0] = "extra"
  headers[0] = "other"
  routes[0] = "other"
  outputs[0] = "x-auth-other"
  let cases : Array[(Bytes, @envoy_ext_authz.Decision)] = [
    (
      jwt_check(metadata=jwt_metadata("orders")),
      Allow([("x-auth-user", "orders-user")]),
    ),
    (jwt_check(metadata=jwt_metadata("Orders")), Deny(401)),
    (jwt_check(), Deny(401)),
  ]
  for (input, decision) in cases {
    let reference = @envoy_ext_authz.Service::new(
        _ => decision,
        allowed_headers=[],
        identity_headers=["x-auth-user"],
      )
      .with_bearer_challenge("orders")
      .without_upstream_authorization()
    let expected = reference.check(input)
    assert_eq(sync.check(input), expected)
    assert_eq(pending.check(input), expected)
  }
}

///|
test "JWT constructors validate selections and preserve route configuration errors" {
  ignore(
    @envoy_ext_authz.Service::with_jwt_claims(
      (_, _, _) => Allow([]),
      payload_key="orders v2",
      allowed_claims=["sub", "Sub", "https://example.test/custom.claim"],
      allowed_headers=[],
      identity_headers=[],
    ),
  )
  for
    (key, names, headers, routes, reason) in [
      ("", ["sub"], [], [], "payload"),
      ("orders", [], [], [], "empty"),
      ("orders", [""], [], [], "claim"),
      ("orders", ["sub", "sub"], [], [], "claim"),
      ("orders", ["sub"], ["Host"], [], "header"),
      ("orders", ["sub"], [], [""], "route"),
    ] {
    let sync = try {
      ignore(
        @envoy_ext_authz.Service::with_jwt_claims(
          (_, _, _) => Allow([]),
          payload_key=key,
          allowed_claims=names,
          allowed_headers=headers,
          identity_headers=[],
          allowed_context_keys=routes,
        ),
      )
      None
    } catch {
      e => Some(e)
    }
    let pending = try {
      ignore(
        @envoy_ext_authz.AsyncService::with_jwt_claims(
          (_, _, _) => Allow([]),
          payload_key=key,
          allowed_claims=names,
          allowed_headers=headers,
          identity_headers=[],
          allowed_context_keys=routes,
        ),
      )
      None
    } catch {
      e => Some(e)
    }
    for result in [sync, pending] {
      let actual = match result {
        Some(InvalidPayloadKey) => "payload"
        Some(EmptyClaimSelection) => "empty"
        Some(InvalidClaimName(name)) if names.contains(name) => "claim"
        Some(
          InvalidRouteConfiguration(
            InvalidHeaderConfiguration(InvalidHeader("Host")),
          ),
        ) => "header"
        Some(InvalidRouteConfiguration(InvalidContextKey(""))) => "route"
        _ => "unexpected"
      }
      assert_eq(actual, reason)
    }
  }
}

///|
async test "only JWT policies parse malformed metadata and oversized requests bypass policies" {
  let malformed = jwt_check(metadata=b"\x0a\x02x")
  let mut calls = 0
  let sync = @envoy_ext_authz.Service::with_jwt_claims(
    (_, _, _) => {
      calls += 1
      Allow([])
    },
    payload_key="orders",
    allowed_claims=["sub"],
    allowed_headers=[],
    identity_headers=[],
  )
  let pending = @envoy_ext_authz.AsyncService::with_jwt_claims(
    (_, _, _) => {
      calls += 1
      Allow([])
    },
    payload_key="orders",
    allowed_claims=["sub"],
    allowed_headers=[],
    identity_headers=[],
  )
  let oversized = Bytes::make(65537, b'\x00')
  let sync_invalid = Ok(sync.check(malformed)) catch { e => Err(e) }
  let async_invalid = Ok(pending.check(malformed)) catch { e => Err(e) }
  let sync_large = Ok(sync.check(oversized)) catch { e => Err(e) }
  let async_large = Ok(pending.check(oversized)) catch { e => Err(e) }
  assert_true(sync_invalid is Err(InvalidRequest))
  assert_true(async_invalid is Err(InvalidRequest))
  assert_true(sync_large is Err(RequestTooLarge))
  assert_true(async_large is Err(RequestTooLarge))
  assert_eq(calls, 0)
  let old = @envoy_ext_authz.Service::with_attributes(
    (_, _) => Allow([]),
    allowed_headers=[],
    identity_headers=[],
  )
  let old_async = @envoy_ext_authz.AsyncService::with_attributes(
    (_, _) => Allow([]),
    allowed_headers=[],
    identity_headers=[],
  )
  assert_eq(old.check(malformed), b"\x0a\x00\x1a\x00")
  assert_eq(old_async.check(malformed), old.check(malformed))
}

///|
async test "JWT async callback errors and cancellation remain distinguishable from decoding errors" {
  let entered = @async.Semaphore(1, initial_value=0)
  let gate = @async.Semaphore(1, initial_value=0)
  let mut cleaned_up = false
  let service = @envoy_ext_authz.AsyncService::with_jwt_claims(
    (_, attrs, claims) => {
      if claims.is_empty() {
        raise @envoy_ext_authz.CheckError::InvalidRequest
      }
      if !attrs.route_context.is_empty() {
        return Unavailable
      }
      defer {
        cleaned_up = true
      }
      entered.release()
      gate.acquire()
      Allow([])
    },
    payload_key="orders",
    allowed_claims=["sub"],
    allowed_headers=[],
    identity_headers=[],
  )
  let backend_error = Ok(service.check(jwt_check())) catch { e => Err(e) }
  assert_true(backend_error is Err(PolicyUnavailable))
  @async.with_timeout(3000, () => {
    @async.with_task_group(group => {
      let task = group.spawn(() => {
        service.check(jwt_check(metadata=jwt_metadata("orders")))
      })
      entered.acquire()
      task.cancel()
      let cancelled = Ok(task.wait()) catch { e => Err(e) }
      assert_true(cancelled is Err(@async.WaitedTaskAlreadyCancelled))
      assert_true(cleaned_up)
    })
  })
}

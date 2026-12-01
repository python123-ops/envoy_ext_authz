///|
// Serialized independently using Envoy v3 CheckRequest and CheckResponse in
// xds-protos 1.86.0. The request carries the header authorization=t.
let bearer_request = b"\x0a!\x22\x1f\x12\x1d\x12\x03GET\x1a\x12\x0a\x0dauthorization\x12\x01t\x22\x02/a"

///|
let plain_401 = b"\x0a\x02\x08\x10\x12\x05\x0a\x03\x08\x91\x03"

///|
let plain_403 = b"\x0a\x02\x08\x07\x12\x05\x0a\x03\x08\x93\x03"

///|
let api_challenge = b"\x0a\x02\x08\x10\x121\x0a\x03\x08\x91\x03\x12*\x0a&\x0a\x10www-authenticate\x12\x12Bearer realm=\x22api\x22\x18\x02"

///|
let escaped_challenge = b"\x0a\x02\x08\x10\x124\x0a\x03\x08\x91\x03\x12-\x0a)\x0a\x10www-authenticate\x12\x15Bearer realm=\x22A\x5c\x22\x5c\x5cB\x22\x18\x02"

///|
test "Bearer challenges are confined to 401 and preserve earlier service configurations" {
  let mut decision : @envoy_ext_authz.Decision = Deny(401)
  let original = @envoy_ext_authz.Service::new(
    _ => decision,
    allowed_headers=[],
    identity_headers=[],
  )
  let api = original.with_bearer_challenge("api")
  let quoted = api
    .with_bearer_challenge("A\"\\B")
    .without_upstream_authorization()
  assert_eq(original.check(bearer_request), plain_401)
  assert_eq(api.check(bearer_request), api_challenge)
  assert_eq(quoted.check(bearer_request), escaped_challenge)
  decision = Deny(403)
  for service in [original, api, quoted] {
    assert_eq(service.check(bearer_request), plain_403)
  }
  decision = Allow([])
  assert_eq(original.check(bearer_request), b"\x0a\x00\x1a\x00")
  assert_eq(api.check(bearer_request), original.check(bearer_request))
  assert_eq(quoted.check(bearer_request), b"\x0a\x00\x1a\x0f*\x0dauthorization")
  decision = Unavailable
  let result = Ok(quoted.check(bearer_request)) catch { e => Err(e) }
  assert_true(result is Err(@envoy_ext_authz.CheckError::PolicyUnavailable))
}

///|
test "Bearer realm bounds apply to printable ASCII before quoting" {
  let sync = @envoy_ext_authz.Service::new(_ => Deny(401), allowed_headers=[], identity_headers=[])
  let pending = @envoy_ext_authz.AsyncService::new(
    _ => Deny(401),
    allowed_headers=[],
    identity_headers=[],
  )
  for valid in [" ", "!", "~", "spaces are valid ", "\\".repeat(128)] {
    ignore(sync.with_bearer_challenge(valid))
    ignore(pending.with_bearer_challenge(valid))
  }
  for
    invalid in [
      "",
      "x".repeat(129),
      "\u0000",
      "a\t",
      "\r\n",
      "\u001f",
      "\u007f",
      "é",
      "身份",
    ] {
    let sr : Result[@envoy_ext_authz.Service, @envoy_ext_authz.BearerRealmError] = Ok(
      sync.with_bearer_challenge(invalid),
    ) catch {
      e => Err(e)
    }
    let ar : Result[
      @envoy_ext_authz.AsyncService,
      @envoy_ext_authz.BearerRealmError,
    ] = Ok(pending.with_bearer_challenge(invalid)) catch { e => Err(e) }
    assert_true(sr is Err(_))
    assert_true(ar is Err(_))
  }
}

///|
test "credential removal preserves verification, identity overwrite and removal" {
  let mut calls = 0
  let original = @envoy_ext_authz.Service::new(
    req => {
      calls += 1
      guard req.headers.get("authorization") == Some("t") else {
        return Deny(401)
      }
      Allow([("x-auth-id", "alice")])
    },
    allowed_headers=["authorization"],
    identity_headers=["x-auth-id", "x-auth-missing"],
  )
  let once = original.without_upstream_authorization()
  let twice = once.without_upstream_authorization()
  let default_bytes = b"\x0a\x00\x1a(\x12\x16\x0a\x12\x0a\x09x-auth-id\x12\x05alice\x18\x02*\x0ex-auth-missing"
  assert_eq(original.check(bearer_request), default_bytes)
  let stripped = once.check(bearer_request)
  // headers_to_remove is a repeated string. Either order has the same effect.
  let prefix = b"\x0a\x00\x1a7\x12\x16\x0a\x12\x0a\x09x-auth-id\x12\x05alice\x18\x02"
  let identity = b"*\x0ex-auth-missing"
  let token = b"*\x0dauthorization"
  assert_true(
    stripped == prefix + identity + token ||
    stripped == prefix + token + identity,
  )
  assert_eq(twice.check(bearer_request), stripped)
  assert_eq(twice.with_bearer_challenge("api").check(bearer_request), stripped)
  let malformed = Ok(twice.check(b"")) catch { e => Err(e) }
  assert_true(malformed is Err(@envoy_ext_authz.CheckError::InvalidRequest))
  assert_eq(calls, 4)
  let invalid = @envoy_ext_authz.Service::new(
    _ => Allow([("authorization", "unsafe")]),
    allowed_headers=[],
    identity_headers=[],
  ).without_upstream_authorization()
  let mutation = Ok(invalid.check(bearer_request)) catch { e => Err(e) }
  assert_true(mutation is Err(@envoy_ext_authz.CheckError::InvalidDecision))
}

///|
async test "async policies keep both options through an await and repeated configuration" {
  let mut code = 401
  let base = @envoy_ext_authz.AsyncService::new(
    req => {
      @async.pause()
      guard req.headers.get("authorization") == Some("t") else {
        return Unavailable
      }
      if code == 200 {
        Allow([])
      } else {
        Deny(code)
      }
    },
    allowed_headers=["authorization"],
    identity_headers=[],
  )
  let removed = base.without_upstream_authorization()
  let challenged = base.with_bearer_challenge("api")
  let a = removed.with_bearer_challenge("api")
  let b = challenged
    .without_upstream_authorization()
    .without_upstream_authorization()
  for service in [base, removed] {
    assert_eq(service.check(bearer_request), plain_401)
  }
  for service in [a, b, challenged] {
    assert_eq(service.check(bearer_request), api_challenge)
  }
  assert_eq(
    a.with_bearer_challenge("A\"\\B").check(bearer_request),
    escaped_challenge,
  )
  code = 403
  assert_eq(a.check(bearer_request), plain_403)
  code = 200
  for service in [a, b, removed] {
    assert_eq(
      service.check(bearer_request),
      b"\x0a\x00\x1a\x0f*\x0dauthorization",
    )
  }
  for service in [base, challenged] {
    assert_eq(service.check(bearer_request), b"\x0a\x00\x1a\x00")
  }
}

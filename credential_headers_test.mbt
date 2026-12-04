///|
// An independently serialized xds-protos 1.86.0 Envoy v3 raw-header CheckRequest.
let credential_request = b"\x0as\x22q\x12o\x12\x03GET\x22\x07/ordersj_\x0a\x1c\x0a\x0dauthorization\x1a\x0bBearer test\x0a\x12\x0a\x06cookie\x1a\x08sid=test\x0a\x15\x0a\x09x-api-key\x1a\x08test-key\x0a\x14\x0a\x09x-ignored\x1a\x07outside"

///|
// Field 5 is OkHttpResponse.headers_to_remove. Comparing the whole response
// checks both the order of the entries and the absence of additional mutations.
fn allow_with_removals(headers : Array[String]) -> Bytes {
  let ok = @proto.PbWriter::new()
  for name in headers {
    ok.string_(5, name)
  }
  let response = @proto.PbWriter::new()
  response.message_(1, b"")
  response.message_(3, ok.to_bytes())
  response.to_bytes()
}

///|
fn credentials_visible(request : @envoy_ext_authz.Request) -> Bool {
  request.headers ==
  {
    "authorization": "Bearer test",
    "cookie": "sid=test",
    "x-api-key": "test-key",
  }
}

///|
fn credential_option_error(
  configure : () -> Unit raise @envoy_ext_authz.CredentialHeaderError,
) -> @envoy_ext_authz.CredentialHeaderError? {
  configure() catch {
    error => return Some(error)
  }
  None
}

///|
test "custom and legacy credential removals compose in call order without changing their inputs" {
  let mut decision : @envoy_ext_authz.Decision = Allow([])
  let base = @envoy_ext_authz.Service::new(
    req => if credentials_visible(req) { decision } else { Unavailable },
    allowed_headers=["authorization", "cookie", "x-api-key"],
    identity_headers=["x-auth-stale"],
  )
  let requested = ["cookie", "x-api-key", "cookie"]
  let custom = base.without_upstream_credentials(requested)
  let custom_first = custom
    .without_upstream_authorization()
    .without_upstream_credentials(["x-api-key", "authorization"])
  let legacy_first = base
    .without_upstream_authorization()
    .without_upstream_credentials(requested)
    .without_upstream_authorization()
  assert_eq(requested, ["cookie", "x-api-key", "cookie"])
  requested[0] = "x-another-token"
  let identity = ["x-auth-stale"]
  assert_eq(
    base.without_upstream_credentials([]).check(credential_request),
    allow_with_removals(identity),
  )
  assert_eq(
    custom.check(credential_request),
    allow_with_removals(identity + ["cookie", "x-api-key"]),
  )
  assert_eq(
    custom_first.check(credential_request),
    allow_with_removals(identity + ["cookie", "x-api-key", "authorization"]),
  )
  assert_eq(
    legacy_first.check(credential_request),
    allow_with_removals(identity + ["authorization", "cookie", "x-api-key"]),
  )
  let challenged = custom_first.with_bearer_challenge("api")
  decision = Deny(401)
  assert_eq(custom_first.check(credential_request), plain_401)
  assert_eq(challenged.check(credential_request), api_challenge)
  decision = Deny(403)
  assert_eq(challenged.check(credential_request), plain_403)
  decision = Unavailable
  let unavailable = Ok(challenged.check(credential_request)) catch {
    err => Err(err)
  }
  assert_true(
    unavailable is Err(@envoy_ext_authz.CheckError::PolicyUnavailable),
  )
  decision = Allow([("x-api-key", "from-policy")])
  let invalid = Ok(challenged.check(credential_request)) catch {
    err => Err(err)
  }
  assert_true(invalid is Err(@envoy_ext_authz.CheckError::InvalidDecision))
}

///|
test "credential header grammar, reserved prefixes, and identity conflicts match on both services" {
  let base = @envoy_ext_authz.Service::new(_ => Allow([]), allowed_headers=[], identity_headers=[
    "x-auth-signer-token",
  ])
  let pending = @envoy_ext_authz.AsyncService::new(
    _ => Allow([]),
    allowed_headers=[],
    identity_headers=["x-auth-signer-token"],
  )
  // 2 + 120 + 6 = 128 characters.
  let longest = "x-" + "a".repeat(120) + "-token"
  let valid = [
    "authorization", "cookie", "x-token", "x-api-key", "x-0-token", "x-42-foo-api-key",
    "x-envoyish-token", "x-forwarded2-api-key", longest,
  ]
  ignore(base.without_upstream_credentials(valid))
  ignore(pending.without_upstream_credentials(valid))
  for
    invalid in [
      "",
      "Authorization",
      "Cookie",
      "Api-Key",
      "api_key",
      "order-api-key",
      "proxy-authorization",
      "set-cookie",
      "host",
      ":authority",
      "x-",
      "x-name",
      "x-api_key",
      "x-name-",
      "x--token",
      "x-foo--token",
      "x--api-key",
      "x-foo-Token",
      "x-foo.token",
      "x-foo_token",
      "x-foo/token",
      "x-foo-token ",
      "x-foo-token\na",
      "x-é-token",
      "x-envoy-token",
      "x-envoy-route-api-key",
      "x-forwarded-token",
      "x-forwarded-client-api-key",
      "x-" + "a".repeat(121) + "-token",
    ] {
    let sync = credential_option_error(() => {
      ignore(base.without_upstream_credentials([invalid]))
    })
    let asynchronous = credential_option_error(() => {
      ignore(pending.without_upstream_credentials([invalid]))
    })
    assert_true(sync is Some(InvalidHeaderName))
    assert_true(asynchronous is Some(InvalidHeaderName))
  }
  let conflict = ["x-auth-signer-token"]
  assert_true(
    credential_option_error(() => {
      ignore(base.without_upstream_credentials(conflict))
    })
    is Some(IdentityHeaderConflict),
  )
  assert_true(
    credential_option_error(() => {
      ignore(pending.without_upstream_credentials(conflict))
    })
    is Some(IdentityHeaderConflict),
  )
}

///|
test "sixteen distinct custom credentials fit alongside built-ins across configuration calls" {
  let sync = @envoy_ext_authz.Service::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  let pending = @envoy_ext_authz.AsyncService::new(
    _ => Allow([]),
    allowed_headers=[],
    identity_headers=[],
  )
  let names = Array::makei(16, i => "x-app-\{i}-token")
  let selected = sync.without_upstream_credentials(names + names)
  let all_sync = selected.without_upstream_credentials([
    "authorization",
    "cookie",
    "api-key",
    "api-key",
    names[0],
  ])
  let all_async = pending
    .without_upstream_authorization()
    .without_upstream_credentials(
      names + ["cookie", "api-key", "authorization"] + names,
    )
  assert_eq(
    all_sync.check(credential_request),
    allow_with_removals(names + ["authorization", "cookie", "api-key"]),
  )
  let extra = "x-next-api-key"
  assert_true(
    credential_option_error(() => {
      ignore(all_sync.without_upstream_credentials([extra]))
    })
    is Some(TooManyCustomHeaders),
  )
  assert_true(
    credential_option_error(() => {
      ignore(all_async.without_upstream_credentials([extra]))
    })
    is Some(TooManyCustomHeaders),
  )
  assert_true(
    credential_option_error(() => {
      ignore(sync.without_upstream_credentials(names + [extra]))
    })
    is Some(TooManyCustomHeaders),
  )
  assert_eq(selected.check(credential_request), allow_with_removals(names))
  assert_eq(sync.check(credential_request), allow_with_removals([]))
}

///|
async test "async checks see credentials after suspension and only emit removals on allow" {
  let mut grant = true
  let base = @envoy_ext_authz.AsyncService::new(
    req => {
      @async.pause()
      guard credentials_visible(req) else { return Unavailable }
      if grant {
        Allow([])
      } else {
        Deny(403)
      }
    },
    allowed_headers=["authorization", "cookie", "x-api-key"],
    identity_headers=[],
  )
  let supplied = ["x-api-key", "cookie"]
  let first = base
    .without_upstream_credentials(supplied)
    .without_upstream_authorization()
  let second = base
    .without_upstream_authorization()
    .without_upstream_credentials(supplied)
    .without_upstream_credentials(["cookie"])
  supplied[0] = "x-new-token"
  assert_eq(
    first.check(credential_request),
    allow_with_removals(["x-api-key", "cookie", "authorization"]),
  )
  assert_eq(
    second.check(credential_request),
    allow_with_removals(["authorization", "x-api-key", "cookie"]),
  )
  assert_eq(base.check(credential_request), allow_with_removals([]))
  grant = false
  assert_eq(first.check(credential_request), plain_403)
  assert_eq(second.check(credential_request), plain_403)
}

///|
async test "consumed credentials add visibility only for named removals on derived services" {
  let policy = (req : @envoy_ext_authz.Request) => {
    if req.headers == { "x-ignored": "outside", "x-api-key": "test-key" } {
      @envoy_ext_authz.Decision::Allow([])
    } else {
      Deny(401)
    }
  }
  let base = @envoy_ext_authz.Service::new(
    policy,
    allowed_headers=["x-ignored"],
    identity_headers=[],
  ).without_upstream_credentials(["cookie", "x-api-key"])
  let headers = ["x-api-key", "x-api-key"]
  let sync = base.with_consumed_credentials(headers)
  let pending = @envoy_ext_authz.AsyncService::new(
      req => {
        @async.pause()
        policy(req)
      },
      allowed_headers=["x-ignored"],
      identity_headers=[],
    )
    .without_upstream_credentials(["cookie"])
    .with_consumed_credentials(headers)
  headers[0] = "authorization"
  let expected = allow_with_removals(["cookie", "x-api-key"])
  assert_eq(base.check(credential_request), plain_401)
  assert_eq(sync.check(credential_request), expected)
  assert_eq(pending.check(credential_request), expected)
  assert_true(
    credential_option_error(() => {
      ignore(sync.with_consumed_credentials(["authorization", "host"]))
    })
    is Some(InvalidHeaderName),
  )
  assert_eq(sync.check(credential_request), expected)
}

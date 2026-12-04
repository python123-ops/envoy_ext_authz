///|
#derive(Eq, Debug)
priv enum ProblemWireValue {
  Data(Bytes)
  Number(UInt64)
}

///|
fn problem_fields(
  message : Bytes,
  number : Int32,
) -> Array[ProblemWireValue] raise {
  let fields = []
  let reader = @proto.PbReader::new(message)
  while !reader.eof() {
    let (field, wire) = reader.read_tag()
    if field != number {
      reader.skip(wire)
      continue
    }
    match wire {
      LengthDelim => fields.push(Data(reader.read_bytes()))
      Varint => fields.push(Number(reader.read_varint()))
      _ => fail("unexpected protobuf wire type")
    }
  }
  fields
}

///|
fn one_problem_field(message : Bytes, number : Int32) -> Bytes raise {
  guard problem_fields(message, number) is [Data(bytes)] else {
    fail("expected one length-delimited field")
  }
  bytes
}

///|
fn assert_problem_response(
  wire : Bytes,
  status : Int32,
  detail? : String,
  challenge? : String,
) -> Unit raise {
  let rpc_status = one_problem_field(wire, 1)
  assert_eq(problem_fields(rpc_status, 1), [
    Number(if status == 401 { 16UL } else { 7UL }),
  ])
  assert_true(problem_fields(wire, 3).is_empty())
  let denied = one_problem_field(wire, 2)
  assert_eq(problem_fields(one_problem_field(denied, 1), 1), [
    Number(status.to_uint64()),
  ])
  let expected_headers = {
    "content-type": "application/problem+json",
    "cache-control": "no-store",
  }
  if challenge is Some(value) {
    expected_headers["www-authenticate"] = value
  }
  let actual_headers : Map[String, String] = Map([])
  for option in problem_fields(denied, 2) {
    guard option is Data(option) else { fail("expected a HeaderValueOption") }
    // HeaderValueOption.append_action = OVERWRITE_IF_EXISTS_OR_ADD (2).
    assert_eq(problem_fields(option, 3), [Number(2UL)])
    let header = one_problem_field(option, 1)
    let key = @utf8.decode(one_problem_field(header, 1)[:])
    let value = @utf8.decode(one_problem_field(header, 2)[:])
    assert_false(actual_headers.contains(key))
    actual_headers[key] = value
  }
  assert_eq(actual_headers, expected_headers)
  let body = @utf8.decode(one_problem_field(denied, 3)[:])
  let expected : Map[String, Json] = {
    "type": "about:blank",
    "title": Json::string(
      if status == 401 {
        "Unauthorized"
      } else {
        "Forbidden"
      },
    ),
    "status": Json::number(status.to_double()),
  }
  if detail is Some(text) {
    expected["detail"] = Json::string(text)
  }
  assert_eq(
    @json.parse(body, reject_duplicate_keys=true),
    Json::object(expected),
  )
}

///|
test "sync problem details are selected per denial and preserve earlier configurations" {
  let mut decision : @envoy_ext_authz.Decision = Deny(401)
  let base = @envoy_ext_authz.Service::new(_ => decision, allowed_headers=[], identity_headers=[])
  let detail = "订单 \"r\"\\line\n\t\u0000🌙"
  let only401 = base.with_denial_problem(401, detail~)
  let both = only401.with_denial_problem(403, detail="")
  let reset401 = both.with_denial_problem(401)
  let auth_first = base
    .with_bearer_challenge("api")
    .with_denial_problem(401, detail~)
  let auth_last = both.with_bearer_challenge("api")
  assert_eq(base.check(bearer_request), plain_401)
  assert_eq(
    base.with_bearer_challenge("api").check(bearer_request),
    api_challenge,
  )
  assert_problem_response(only401.check(bearer_request), 401, detail~)
  assert_problem_response(both.check(bearer_request), 401, detail~)
  assert_problem_response(reset401.check(bearer_request), 401)
  for configured in [auth_first, auth_last] {
    assert_problem_response(
      configured.check(bearer_request),
      401,
      detail~,
      challenge="Bearer realm=\"api\"",
    )
  }
  decision = Deny(403)
  for configured in [base, only401, auth_first] {
    assert_eq(configured.check(bearer_request), plain_403)
  }
  for configured in [both, reset401, auth_last] {
    assert_problem_response(configured.check(bearer_request), 403, detail="")
  }
  decision = Allow([])
  assert_eq(auth_last.check(bearer_request), base.check(bearer_request))
  decision = Unavailable
  let unavailable = Ok(auth_last.check(bearer_request)) catch {
    err => Err(err)
  }
  assert_true(
    unavailable is Err(@envoy_ext_authz.CheckError::PolicyUnavailable),
  )
  decision = Deny(418)
  let invalid = Ok(auth_last.check(bearer_request)) catch { err => Err(err) }
  assert_true(invalid is Err(@envoy_ext_authz.CheckError::InvalidDecision))
}

///|
fn denial_option_error(
  configure : () -> Unit raise @envoy_ext_authz.DenialProblemError,
) -> @envoy_ext_authz.DenialProblemError? {
  configure() catch {
    err => return Some(err)
  }
  None
}

///|
test "denial problem configuration accepts complete Unicode scalars through 1024 UTF-8 bytes" {
  let sync = @envoy_ext_authz.Service::new(_ => Deny(403), allowed_headers=[], identity_headers=[])
  let pending = @envoy_ext_authz.AsyncService::new(
    _ => Deny(403),
    allowed_headers=[],
    identity_headers=[],
  )
  for valid in ["a".repeat(1024), "界".repeat(341) + "a", "🌙".repeat(256)] {
    assert_problem_response(
      sync.with_denial_problem(403, detail=valid).check(bearer_request),
      403,
      detail=valid,
    )
    ignore(pending.with_denial_problem(403, detail=valid))
  }
  for
    invalid in [
      "a".repeat(1025),
      "界".repeat(341) + "aa",
      "🌙".repeat(256) + "!",
    ] {
    assert_true(
      denial_option_error(() => {
        ignore(sync.with_denial_problem(403, detail=invalid))
      })
      is Some(DetailTooLong),
    )
    assert_true(
      denial_option_error(() => {
        ignore(pending.with_denial_problem(403, detail=invalid))
      })
      is Some(DetailTooLong),
    )
  }
  // Each slice contains exactly one of the surrogate pair's UTF-16 code units.
  let high = "🌙".unsafe_substring(start=0, end=1)
  let low = "🌙".unsafe_substring(start=1, end=2)
  for unit in [high, low] {
    assert_eq(unit.length(), 1)
    assert_true(unit.get_char(0) is None)
  }
  for broken in [high, low, high + "A", "A" + low, low + high] {
    assert_true(
      denial_option_error(() => {
        ignore(sync.with_denial_problem(401, detail=broken))
      })
      is Some(InvalidDetailEncoding),
    )
    assert_true(
      denial_option_error(() => {
        ignore(pending.with_denial_problem(403, detail=broken))
      })
      is Some(InvalidDetailEncoding),
    )
  }
  for invalid in [-1, 0, 200, 400, 402, 404, 503] {
    assert_true(
      denial_option_error(() => ignore(sync.with_denial_problem(invalid)))
      is Some(UnsupportedStatus),
    )
    assert_true(
      denial_option_error(() => ignore(pending.with_denial_problem(invalid)))
      is Some(UnsupportedStatus),
    )
  }
}

///|
async test "suspended async policies preserve denial bodies without changing allow or error responses" {
  let mut decision : @envoy_ext_authz.Decision = Deny(403)
  let base = @envoy_ext_authz.AsyncService::new(
    _ => {
      @async.pause()
      decision
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let denied = base
    .with_denial_problem(403, detail="permissions")
    .with_bearer_challenge("api")
  let both = denied.with_denial_problem(401)
  assert_eq(base.check(bearer_request), plain_403)
  assert_problem_response(both.check(bearer_request), 403, detail="permissions")
  decision = Deny(401)
  assert_eq(denied.check(bearer_request), api_challenge)
  assert_problem_response(
    both.check(bearer_request),
    401,
    challenge="Bearer realm=\"api\"",
  )
  decision = Allow([])
  assert_eq(both.check(bearer_request), b"\x0a\x00\x1a\x00")
  decision = Unavailable
  let unavailable = Ok(both.check(bearer_request)) catch { err => Err(err) }
  assert_true(
    unavailable is Err(@envoy_ext_authz.CheckError::PolicyUnavailable),
  )
}

///|
test "configured 401 and 403 responses account for one completed check each" {
  let metrics = @envoy_ext_authz.CheckMetrics::new()
  let mut status = 401
  let service = @envoy_ext_authz.Service::new(
      _ => Deny(status),
      allowed_headers=[],
      identity_headers=[],
    )
    .with_denial_problem(401, detail="sign in")
    .with_metrics(metrics)
    .with_denial_problem(403, detail="access denied")
  assert_problem_response(service.check(bearer_request), 401, detail="sign in")
  status = 403
  assert_problem_response(
    service.check(bearer_request),
    403,
    detail="access denied",
  )
  let counts = metrics.snapshot()
  assert_eq(counts.unauthenticated, 1UL)
  assert_eq(counts.forbidden, 1UL)
  assert_eq(counts.in_flight, 0UL)
  assert_eq(counts.invalid_decision, 0UL)
}

///|
async test "plain policy denials can opt into no-store on sync and async services" {
  let mut status = 401
  let sync = @envoy_ext_authz.Service::new(
    _ => Deny(status),
    allowed_headers=[],
    identity_headers=[],
  )
  let pending = @envoy_ext_authz.AsyncService::new(
    _ => Deny(status),
    allowed_headers=[],
    identity_headers=[],
  )
  let configured = sync.with_denial_no_store().with_denial_no_store()
  let async_configured = pending.with_denial_no_store()
  for code in [401, 403] {
    status = code
    let expected_plain = if code == 401 { plain_401 } else { plain_403 }
    assert_eq(sync.check(bearer_request), expected_plain)
    assert_eq(pending.check(bearer_request), expected_plain)
    let reply = configured.check(bearer_request)
    assert_eq(async_configured.check(bearer_request), reply)
    let denied = one_problem_field(reply, 2)
    assert_true(problem_fields(denied, 3).is_empty())
    let option = one_problem_field(denied, 2)
    assert_eq(problem_fields(option, 3), [Number(2UL)])
    let header = one_problem_field(option, 1)
    assert_eq(one_problem_field(header, 1), b"cache-control")
    assert_eq(one_problem_field(header, 2), b"no-store")
    let json = sync.with_denial_problem(code)
    assert_eq(
      json.with_denial_no_store().check(bearer_request),
      json.check(bearer_request),
    )
    assert_eq(
      configured.with_denial_problem(code).check(bearer_request),
      json.check(bearer_request),
    )
  }
}

///|
fn route_check(malformed~ : Bool = false) -> Bytes {
  let http = @proto.PbWriter::new()
  http.string_(2, "GET")
  http.string_(4, "/order")
  http.map_string_string(3, "tenant", "client")
  http.map_string_string(3, "unused", "client-only")
  let request = @proto.PbWriter::new()
  request.message_(2, http.to_bytes())
  let attributes = @proto.PbWriter::new()
  attributes.message_(4, request.to_bytes())
  attributes.map_string_string(10, "tenant", "from-route")
  attributes.map_string_string(10, "Tenant", "case-sensitive")
  attributes.map_string_string(10, " Role ", "spaces-preserved")
  attributes.map_string_string(10, "unused", "hidden")
  if malformed {
    // The outer map entry is length-delimited; its embedded string is truncated.
    attributes.message_(10, b"\x0a\x02x")
  }
  let check = @proto.PbWriter::new()
  check.message_(1, attributes.to_bytes())
  check.to_bytes()
}

///|
fn route_policy(
  req : @envoy_ext_authz.Request,
  context : Map[String, String],
) -> @envoy_ext_authz.Decision {
  if req.headers.length() == 1 &&
    req.headers.get("tenant") == Some("client") &&
    context.length() == 2 &&
    context.get("tenant") == Some("from-route") &&
    context.get(" Role ") == Some("spaces-preserved") {
    Allow([("x-auth-user", "alice")])
  } else {
    Unavailable
  }
}

///|
async test "context policies preserve exact route keys, header isolation and their configuration" {
  let routes = ["tenant", " Role ", "missing"]
  let inputs = ["tenant"]
  let outputs = ["x-auth-user"]
  let service = @envoy_ext_authz.Service::with_context(
    route_policy,
    allowed_context_keys=routes,
    allowed_headers=inputs,
    identity_headers=outputs,
  )
  let async_service = @envoy_ext_authz.AsyncService::with_context(
    (req, context) => {
      @async.pause()
      route_policy(req, context)
    },
    allowed_context_keys=routes,
    allowed_headers=inputs,
    identity_headers=outputs,
  )
  routes[0] = "Tenant"
  inputs[0] = "unused"
  outputs[0] = "x-auth-other"
  let expected = @envoy_ext_authz.Service::new(
    _ => Allow([("x-auth-user", "alice")]),
    allowed_headers=[],
    identity_headers=["x-auth-user"],
  ).check(route_check())
  assert_eq(service.check(route_check()), expected)
  assert_eq(async_service.check(route_check()), expected)
  let malformed = route_check(malformed=true)
  let sync_error = Ok(service.check(malformed)) catch { e => Err(e) }
  let async_error = Ok(async_service.check(malformed)) catch { e => Err(e) }
  assert_true(sync_error is Err(InvalidRequest))
  assert_true(async_error is Err(InvalidRequest))
}

///|
async test "legacy policies and empty context selections ignore malformed route entries" {
  // Request remains constructible as the same three-field public record.
  let existing_request : @envoy_ext_authz.Request = {
    http_method: "GET",
    path: "/order",
    headers: { "tenant": "client" },
  }
  let existing_policy = (req : @envoy_ext_authz.Request) => {
    if req.path == existing_request.path &&
      req.headers == existing_request.headers {
      @envoy_ext_authz.Decision::Allow([])
    } else {
      Unavailable
    }
  }
  let sync = @envoy_ext_authz.Service::new(
    existing_policy,
    allowed_headers=["tenant"],
    identity_headers=[],
  )
  let async_service = @envoy_ext_authz.AsyncService::new(
    req => existing_policy(req),
    allowed_headers=["tenant"],
    identity_headers=[],
  )
  let empty = @envoy_ext_authz.Service::with_context(
    (req, context) => {
      if context.is_empty() {
        existing_policy(req)
      } else {
        Unavailable
      }
    },
    allowed_context_keys=[],
    allowed_headers=["tenant"],
    identity_headers=[],
  )
  let expected = sync.check(route_check())
  let malformed = route_check(malformed=true)
  assert_eq(sync.check(malformed), expected)
  assert_eq(async_service.check(malformed), expected)
  assert_eq(empty.check(malformed), expected)
}

///|
test "both context constructors reject empty and duplicate keys" {
  for keys in [[""], ["Tenant", "Tenant"]] {
    let sync = Ok(
      @envoy_ext_authz.Service::with_context(
        (_, _) => Allow([]),
        allowed_context_keys=keys,
        allowed_headers=[],
        identity_headers=[],
      ),
    ) catch {
      e => Err(e)
    }
    let async_service = Ok(
      @envoy_ext_authz.AsyncService::with_context(
        (_, _) => Allow([]),
        allowed_context_keys=keys,
        allowed_headers=[],
        identity_headers=[],
      ),
    ) catch {
      e => Err(e)
    }
    assert_true(sync is Err(InvalidContextKey(_)))
    assert_true(async_service is Err(InvalidContextKey(_)))
  }
  ignore(
    @envoy_ext_authz.Service::with_context(
      (_, _) => Allow([]),
      allowed_context_keys=["Tenant", "tenant"],
      allowed_headers=["tenant"],
      identity_headers=[],
    ),
  )
}

///|
test "existing callers can still match every header configuration error" {
  let invalid_header = try {
    ignore(
      @envoy_ext_authz.Service::new(_ => Deny(403), allowed_headers=["Host"], identity_headers=[]),
    )
    None
  } catch {
    @envoy_ext_authz.ConfigurationError::InvalidHeader(name) => Some(name)
  }
  assert_eq(invalid_header, Some("Host"))
  let route_error = Ok(
    @envoy_ext_authz.Service::with_context(
      (_, _) => Deny(403),
      allowed_headers=["Host"],
      allowed_context_keys=["tenant"],
      identity_headers=[],
    ),
  ) catch {
    error => Err(error)
  }
  assert_true(
    route_error is Err(InvalidHeaderConfiguration(InvalidHeader("Host"))),
  )
}

///|
fn source_peer(principal : String) -> Bytes {
  let peer = @proto.PbWriter::new()
  peer.string_(4, principal)
  peer.to_bytes()
}

///|
fn principal_request(source? : Bytes) -> Bytes {
  let http = @proto.PbWriter::new()
  http.string_(2, "GET")
  http.string_(4, "/orders")
  http.map_string_string(3, "principal", "from-header")
  let request = @proto.PbWriter::new()
  request.message_(2, http.to_bytes())
  let attributes = @proto.PbWriter::new()
  if source is Some(peer) {
    attributes.message_(1, peer)
  }
  attributes.message_(2, source_peer("from-destination"))
  attributes.message_(4, request.to_bytes())
  attributes.map_string_string(10, "principal", "from-route")
  attributes.map_string_string(10, "unselected", "hidden")
  let check = @proto.PbWriter::new()
  check.message_(1, attributes.to_bytes())
  check.to_bytes()
}

///|
fn principal_policy(
  request : @envoy_ext_authz.Request,
  attributes : @envoy_ext_authz.PolicyAttributes,
) -> @envoy_ext_authz.Decision {
  guard request.headers == { "principal": "from-header" } &&
    attributes.route_context == { "principal": "from-route" } else {
    return Unavailable
  }
  match attributes.source_principal {
    Some("workload") => Allow([("x-auth-user", "accepted")])
    Some(_) => Deny(403)
    None => Deny(401)
  }
}

///|
async test "attribute policies keep peer identity, route context and headers separate" {
  let keys = ["principal"]
  let headers = ["principal"]
  let identities = ["x-auth-user"]
  let sync = @envoy_ext_authz.Service::with_attributes(
      principal_policy,
      allowed_context_keys=keys,
      allowed_headers=headers,
      identity_headers=identities,
    )
    .with_bearer_challenge("orders")
    .without_upstream_authorization()
  let pending = @envoy_ext_authz.AsyncService::with_attributes(
      (req, attrs) => {
        @async.pause()
        principal_policy(req, attrs)
      },
      allowed_context_keys=keys,
      allowed_headers=headers,
      identity_headers=identities,
    )
    .without_upstream_authorization()
    .with_bearer_challenge("orders")
  keys[0] = "unselected"
  headers[0] = "other"
  identities[0] = "x-auth-other"
  let cases : Array[(Bytes, @envoy_ext_authz.Decision)] = [
    (
      principal_request(source=source_peer("workload")),
      Allow([("x-auth-user", "accepted")]),
    ),
    (principal_request(source=source_peer("other-workload")), Deny(403)),
    (principal_request(), Deny(401)),
    (principal_request(source=b""), Deny(401)),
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
async test "attribute policies expose the principal with no route keys selected" {
  let policy = (
    _ : @envoy_ext_authz.Request,
    attrs : @envoy_ext_authz.PolicyAttributes,
  ) => {
    if attrs.source_principal == Some("workload") &&
      attrs.route_context.is_empty() {
      @envoy_ext_authz.Decision::Allow([])
    } else {
      Unavailable
    }
  }
  let sync = @envoy_ext_authz.Service::with_attributes(
    policy,
    allowed_headers=[],
    identity_headers=[],
  )
  let pending = @envoy_ext_authz.AsyncService::with_attributes(
    (req, attrs) => policy(req, attrs),
    allowed_headers=[],
    identity_headers=[],
  )
  let input = principal_request(source=source_peer("workload"))
  assert_eq(sync.check(input), b"\x0a\x00\x1a\x00")
  assert_eq(pending.check(input), sync.check(input))
}

///|
async test "only attribute constructors decode a malformed source peer" {
  // The principal field declares a two-byte value but contains one byte.
  let malformed = principal_request(source=b"\x22\x02x")
  let mut calls = 0
  let policy = (
    _ : @envoy_ext_authz.Request,
    _ : @envoy_ext_authz.PolicyAttributes,
  ) => {
    calls += 1
    @envoy_ext_authz.Decision::Allow([])
  }
  let sync = @envoy_ext_authz.Service::with_attributes(
    policy,
    allowed_headers=[],
    identity_headers=[],
  )
  let pending = @envoy_ext_authz.AsyncService::with_attributes(
    (req, attrs) => policy(req, attrs),
    allowed_headers=[],
    identity_headers=[],
  )
  let sync_error = Ok(sync.check(malformed)) catch { e => Err(e) }
  let async_error = Ok(pending.check(malformed)) catch { e => Err(e) }
  assert_true(sync_error is Err(InvalidRequest))
  assert_true(async_error is Err(InvalidRequest))
  assert_eq(calls, 0)

  let legacy = @envoy_ext_authz.Service::new(
    _ => Allow([]),
    allowed_headers=[],
    identity_headers=[],
  )
  let legacy_async = @envoy_ext_authz.AsyncService::new(
    _ => Allow([]),
    allowed_headers=[],
    identity_headers=[],
  )
  let route = (_ : @envoy_ext_authz.Request, context : Map[String, String]) => {
    if context == { "principal": "from-route" } {
      @envoy_ext_authz.Decision::Allow([])
    } else {
      Unavailable
    }
  }
  let route_sync = @envoy_ext_authz.Service::with_context(
    route,
    allowed_headers=[],
    identity_headers=[],
    allowed_context_keys=["principal"],
  )
  let route_async = @envoy_ext_authz.AsyncService::with_context(
    (req, ctx) => route(req, ctx),
    allowed_headers=[],
    identity_headers=[],
    allowed_context_keys=["principal"],
  )
  let expected = b"\x0a\x00\x1a\x00"
  assert_eq(legacy.check(malformed), expected)
  assert_eq(legacy_async.check(malformed), expected)
  assert_eq(route_sync.check(malformed), expected)
  assert_eq(route_async.check(malformed), expected)
}

///|
async test "async attribute policy failures and cancellation retain their meanings" {
  let entered = @async.Semaphore(1, initial_value=0)
  let blocker = @async.Semaphore(1, initial_value=0)
  let mut cleaned_up = false
  let mut finished = false
  let service = @envoy_ext_authz.AsyncService::with_attributes(
    (_, attrs) => {
      if attrs.source_principal is None {
        fail("test policy failure")
      }
      defer {
        cleaned_up = true
      }
      entered.release()
      blocker.acquire()
      finished = true
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let result = Ok(service.check(principal_request())) catch { e => Err(e) }
  assert_true(result is Err(PolicyUnavailable))
  @async.with_timeout(3000, () => {
    @async.with_task_group(group => {
      let task = group.spawn(() => {
        service.check(principal_request(source=source_peer("workload")))
      })
      entered.acquire()
      task.cancel()
      let result = Ok(task.wait()) catch { e => Err(e) }
      assert_true(result is Err(@async.WaitedTaskAlreadyCancelled))
      assert_true(cleaned_up)
      assert_false(finished)
    })
  })
}

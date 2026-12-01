///|
// xds-protos 1.86.0 CheckRequest with authorization=t. Append the final path character.
let reload_request_prefix = b"\x0a!\x22\x1f\x12\x1d\x12\x03GET\x1a\x12\x0a\x0dauthorization\x12\x01t\x22\x02/"

///|
async test "sync reload changes the Bearer realm on the same serving connection" {
  let ready = Readiness::new()
  let metrics = @authz.CheckMetrics::new()
  let mut old_calls = 0
  let mut new_calls = 0
  let old = @authz.Service::new(
      req => {
        old_calls += 1
        if req.headers.get("authorization") == Some("t") {
          Deny(401)
        } else {
          Unavailable
        }
      },
      allowed_headers=["authorization"],
      identity_headers=[],
    )
    .with_bearer_challenge("old")
    .with_metrics(metrics)
  let next = @authz.Service::new(
      req => {
        new_calls += 1
        if req.headers.is_empty() {
          Deny(401)
        } else {
          Unavailable
        }
      },
      allowed_headers=[],
      identity_headers=[],
    )
    .with_bearer_challenge("new")
    .with_metrics(metrics)
  let handle = new_reloadable_server(old, readiness=ready)
  with_async_channel(handle.server, (channel, _) => {
    let input = reload_request_prefix + b"a"
    // xds-protos 1.86.0 CheckResponse, HTTP 401 with one overwrite-or-add challenge.
    let prefix = b"\x0a\x02\x08\x10\x121\x0a\x03\x08\x91\x03\x12*\x0a&\x0a\x10www-authenticate\x12\x12Bearer realm=\x22"
    let suffix = b"\x22\x18\x02"
    let initial = metrics.prometheus_text()
    assert_health_state(channel, b"\x08\x02")
    assert_eq(channel.unary(check_path, input).grpc_status, 14)
    assert_eq(metrics.prometheus_text(), initial)
    ready.set_ready(true)
    assert_eq(channel.unary(check_path, input).one(), prefix + b"old" + suffix)
    handle.replace_service(next)
    assert_health_state(channel, b"\x08\x01")
    assert_eq(channel.unary(check_path, input).one(), prefix + b"new" + suffix)
    handle.replace_service(old)
    assert_eq(channel.unary(check_path, input).one(), prefix + b"old" + suffix)
    assert_eq(old_calls, 2)
    assert_eq(new_calls, 1)
    assert_eq(metrics.snapshot().unauthenticated, 3UL)
    assert_eq(metrics.snapshot().in_flight, 0UL)
  })
}

///|
async test "async reload preserves admitted snapshots, shared capacity and readiness" {
  let old_entered = @async.Semaphore(1, initial_value=0)
  let old_release = @async.Semaphore(1, initial_value=0)
  let new_entered = @async.Semaphore(1, initial_value=0)
  let new_release = @async.Semaphore(1, initial_value=0)
  let mut old_calls = 0
  let mut new_calls = 0
  let old = @authz.AsyncService::new(
    req => {
      old_calls += 1
      old_entered.release()
      old_release.acquire()
      if req.headers.get("authorization") == Some("t") {
        Allow([("x-auth-old", "old")])
      } else {
        Unavailable
      }
    },
    allowed_headers=["authorization"],
    identity_headers=["x-auth-old"],
  ).without_upstream_credentials(["x-legacy-token"])
  let next = @authz.AsyncService::new(
      req => {
        new_calls += 1
        if req.path == "/s" {
          new_entered.release()
          new_release.acquire()
        }
        if req.headers.is_empty() {
          Allow([("x-auth-new", "new")])
        } else {
          Unavailable
        }
      },
      allowed_headers=[],
      identity_headers=["x-auth-new"],
    )
    .without_upstream_authorization()
    .without_upstream_credentials(["x-api-key"])
  let ready = Readiness::new()
  ready.set_ready(true)
  let handle = new_reloadable_async_server(
    old,
    readiness=ready,
    policy_timeout_ms=20000,
    max_in_flight=2,
  )
  // An admitted check keeps the identity and credential rules of its policy.
  let old_response = b"\x0a\x00\x1a\x27\x12\x15\x0a\x11\x0a\x0ax-auth-old\x12\x03old\x18\x02*\x0ex-legacy-token"
  let new_response = b"\x0a\x00\x1a\x31\x12\x15\x0a\x11\x0a\x0ax-auth-new\x12\x03new\x18\x02*\x0dauthorization*\x09x-api-key"
  with_async_channel(handle.server, (channel, _) => {
    @async.with_task_group(group => {
      let fast = reload_request_prefix + b"f"
      let in_flight = group.spawn(() => channel.unary(check_path, fast))
      old_entered.acquire()
      ready.set_ready(false)
      handle.replace_service(next)
      assert_health_state(channel, b"\x08\x02")
      let unavailable = channel.unary(check_path, fast)
      assert_eq(unavailable.grpc_status, 14)
      assert_true(unavailable.messages.is_empty())
      assert_eq(new_calls, 0)
      ready.set_ready(true)
      assert_health_state(channel, b"\x08\x01")
      assert_eq(channel.unary(check_path, fast).one(), new_response)
      let second = group.spawn(() => {
        channel.unary(check_path, reload_request_prefix + b"s")
      })
      new_entered.acquire()
      let busy = channel.unary(check_path, fast)
      assert_eq(busy.grpc_status, 8)
      assert_true(busy.messages.is_empty())
      assert_eq(new_calls, 2)
      assert_health_state(channel, b"\x08\x01")
      old_release.release()
      assert_eq(in_flight.wait().one(), old_response)
      assert_eq(channel.unary(check_path, fast).one(), new_response)
      new_release.release()
      assert_eq(second.wait().one(), new_response)
      assert_eq(old_calls, 1)
      assert_eq(new_calls, 3)
    })
  })
}

///|
async test "reload keeps the policy deadline and releases the timed-out slot" {
  let entered = @async.Semaphore(1, initial_value=0)
  let blocked = @async.Semaphore(1, initial_value=0)
  let mut cleaned = false
  let old = @authz.AsyncService::new(
    _ => {
      defer {
        cleaned = true
      }
      entered.release()
      blocked.acquire()
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let next = @authz.AsyncService::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  let handle = new_reloadable_async_server(
    old,
    max_in_flight=1,
    policy_timeout_ms=500,
  )
  with_async_channel(handle.server, (channel, _) => {
    @async.with_task_group(group => {
      let request = request_prefix + b"t"
      let in_flight = group.spawn(() => channel.unary(check_path, request))
      entered.acquire()
      handle.replace_service(next)
      let expired = in_flight.wait()
      assert_eq(expired.grpc_status, 4)
      assert_true(expired.messages.is_empty())
      assert_true(cleaned)
      assert_eq(channel.unary(check_path, request).one(), b"\x0a\x00\x1a\x00")
    })
  })
}

///|
test "reloadable async servers validate capacity and timeout" {
  let service = @authz.AsyncService::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  for invalid in [0, -1] {
    let timeout = Ok(
      new_reloadable_async_server(service, policy_timeout_ms=invalid),
    ) catch {
      e => Err(e)
    }
    let capacity = Ok(
      new_reloadable_async_server(service, max_in_flight=invalid),
    ) catch {
      e => Err(e)
    }
    assert_true(timeout is Err(InvalidPolicyTimeout))
    assert_true(capacity is Err(InvalidMaxInFlight))
  }
}

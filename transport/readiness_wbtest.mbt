///|
let ready_probe_path = "/grpc.health.v1.Health/Check"

///|
test "state distinguishes temporary withdrawal from retirement and stays local to its handle" {
  let a = Readiness::new()
  let b = Readiness::new()
  assert_eq(a.state(), NotReady)
  a.set_ready(true)
  assert_eq(a.state(), Ready)
  a.set_ready(false)
  assert_eq(a.state(), NotReady)
  a.set_ready(true)
  a.retire()
  a.set_ready(false)
  a.set_ready(true)
  a.retire()
  assert_eq(a.state(), Retired)
  assert_eq(b.state(), NotReady)
  b.set_ready(true)
  assert_eq(b.state(), Ready)
}

///|
// grpc.health.v1.HealthCheckRequest.service, encoded as protobuf field 1.
let auth_service_probe = b"\x0a\x23envoy.service.auth.v3.Authorization"

///|
async fn assert_health_state(
  channel : @grpc.MuxChannel,
  expected : Bytes,
) -> Unit {
  for name in [b"", auth_service_probe] {
    let reply = channel.unary(ready_probe_path, name)
    assert_eq(reply.grpc_status, 0)
    assert_eq(reply.one(), expected)
  }
}

///|
async test "readiness gates sync Check while Health answers for known services" {
  let mut called = 0
  let service = @authz.Service::new(
    _ => {
      called += 1
      Deny(403)
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let ready = Readiness::new()
  with_async_channel(ready.new_server(service), (channel, _) => {
    let req = request_prefix + b"a"
    for change in [None, Some(true), Some(false), Some(true)] {
      if change is Some(value) {
        ready.set_ready(value)
      }
      let enabled = change.unwrap_or(false)
      let before = called
      assert_health_state(
        channel,
        if enabled {
          b"\x08\x01"
        } else {
          b"\x08\x02"
        },
      )
      let unknown = channel.unary(ready_probe_path, b"\x0a\x07unknown")
      assert_eq(unknown.grpc_status, 5)
      let result = channel.unary(check_path, req)
      if enabled {
        assert_eq(result.grpc_status, 0)
        // HTTP 403 is a completed decision, even while the service is serving.
        assert_eq(result.one(), b"\x0a\x02\x08\x07\x12\x05\x0a\x03\x08\x93\x03")
        assert_eq(called, before + 1)
      } else {
        assert_eq(result.grpc_status, 14)
        assert_true(result.messages.is_empty())
        assert_eq(called, before)
      }
    }
    assert_eq(ready.snapshot().not_ready_rejected, 2UL)
    assert_eq(ready.snapshot().retired_rejected, 0UL)
    ready.retire()
    assert_eq(channel.unary(check_path, req).grpc_status, 14)
    assert_eq(ready.snapshot().not_ready_rejected, 2UL)
    assert_eq(ready.snapshot().retired_rejected, 1UL)
  })
}

///|
async test "an admitted async policy drains across readiness changes without losing its slot" {
  let entered = @async.Semaphore(1, initial_value=0)
  let release = @async.Semaphore(1, initial_value=0)
  let mut called = 0
  let service = @authz.AsyncService::new(
    req => {
      called += 1
      if req.path == "/s" {
        entered.release()
        release.acquire()
      }
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let ready = Readiness::new()
  let server = ready.new_async_server(
    service,
    policy_timeout_ms=6000,
    max_in_flight=1,
  )
  with_async_channel(server, (channel, _) => {
    @async.with_task_group(group => {
      let fast = request_prefix + b"f"
      assert_eq(channel.unary(check_path, fast).grpc_status, 14)
      assert_eq(called, 0)
      ready.set_ready(true)
      let slow = group.spawn(() => {
        channel.unary(check_path, request_prefix + b"s")
      })
      entered.acquire()
      ready.set_ready(false)
      assert_health_state(channel, b"\x08\x02")
      let unavailable = channel.unary(check_path, fast)
      assert_eq(unavailable.grpc_status, 14)
      assert_true(unavailable.messages.is_empty())
      ready.set_ready(true)
      let busy = channel.unary(check_path, fast)
      assert_eq(busy.grpc_status, 8)
      assert_true(busy.messages.is_empty())
      assert_eq(called, 1)

      ready.set_ready(false)
      release.release()
      let drained = slow.wait()
      assert_eq(drained.grpc_status, 0)
      assert_eq(drained.one(), b"\x0a\x00\x1a\x00")
      assert_eq(channel.unary(check_path, fast).grpc_status, 14)
      ready.set_ready(true)
      assert_health_state(channel, b"\x08\x01")
      assert_eq(channel.unary(check_path, fast).one(), drained.one())
      assert_eq(called, 2)
    })
  })
}

///|
async test "readiness handles isolate independent listeners using the same policy" {
  let first = Readiness::new()
  let second = Readiness::new()
  let service = @authz.Service::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  with_async_channel(first.new_server(service), (a, _) => {
    with_async_channel(second.new_server(service), (b, _) => {
      let req = request_prefix + b"a"
      first.set_ready(true)
      assert_health_state(a, b"\x08\x01")
      assert_health_state(b, b"\x08\x02")
      assert_eq(a.unary(check_path, req).grpc_status, 0)
      assert_eq(b.unary(check_path, req).grpc_status, 14)
      second.set_ready(true)
      first.set_ready(false)
      assert_health_state(a, b"\x08\x02")
      assert_health_state(b, b"\x08\x01")
      assert_eq(a.unary(check_path, req).grpc_status, 14)
      assert_eq(b.unary(check_path, req).grpc_status, 0)
    })
  })
}

///|
async test "retirement rejects late readiness updates while an admitted policy finishes" {
  let entered = @async.Semaphore(1, initial_value=0)
  let release = @async.Semaphore(1, initial_value=0)
  let ready = Readiness::new()
  let mut calls = 0
  let pending = @authz.AsyncService::new(
    _ => {
      calls += 1
      entered.release()
      release.acquire()
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let server = ready.new_async_server(pending, policy_timeout_ms=6000)
  let req = request_prefix + b"s"
  ready.set_ready(true)
  with_async_channel(server, (channel, _) => {
    @async.with_task_group(group => {
      let admitted = group.spawn(() => channel.unary(check_path, req))
      entered.acquire()
      ready.retire()
      ready.set_ready(true)
      ready.retire()
      assert_health_state(channel, b"\x08\x02")
      assert_eq(channel.unary(check_path, req).grpc_status, 14)
      release.release()
      assert_eq(admitted.wait().one(), b"\x0a\x00\x1a\x00")
      assert_eq(calls, 1)
    })
  })
  let sync = @authz.Service::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  with_async_channel(ready.new_server(sync), (channel, _) => {
    ready.set_ready(true)
    assert_health_state(channel, b"\x08\x02")
    assert_eq(channel.unary(check_path, req).grpc_status, 14)
  })
}

///|
async test "Health Watch publishes the initial state and subsequent transitions" {
  let ready = Readiness::new()
  let service = @authz.Service::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  with_async_channel(ready.new_server(service), (channel, _) => {
    let watch = channel.open_bidi("/grpc.health.v1.Health/Watch", metadata=[
      { name: b"grpc-timeout", value: b"4S", },
    ])
    watch.send(auth_service_probe)
    watch.close_send()
    assert_eq(watch.recv(), Some(b"\x08\x02"))
    ready.set_ready(true)
    assert_eq(watch.recv(), Some(b"\x08\x01"))
    ready.set_ready(false)
    assert_eq(watch.recv(), Some(b"\x08\x02"))
  })
}

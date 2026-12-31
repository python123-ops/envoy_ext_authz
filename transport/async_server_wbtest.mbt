///|
async fn with_async_channel(
  server : @grpc.GrpcServer,
  run : async (@grpc.MuxChannel, Int32) -> Unit,
) -> Unit {
  @async.with_timeout(10000, () => {
    @async.with_task_group(group => {
      let port = server.bind(port=0).port()
      let serving = group.spawn(() => server.serve())
      let channel = @grpc.MuxChannel::connect("127.0.0.1", port)
      let pump = group.spawn(() => channel.read_pump())
      run(channel, port)
      serving.cancel()
      pump.wait()
      channel.close()
    })
  })
}

///|
async test "asynchronous Check accepts exactly 64 KiB and recovers after an oversized message" {
  let paths = []
  let service = @authz.AsyncService::new(
    req => {
      paths.push(req.path)
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  verify_check_request_limit(new_async_server(service, max_in_flight=1), paths)
}

///|
test "async server requires positive capacity and timeout" {
  let service = @authz.AsyncService::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  for invalid in [-1, 0] {
    let timeout = Ok(new_async_server(service, policy_timeout_ms=invalid)) catch {
      error => Err(error)
    }
    let capacity = Ok(new_async_server(service, max_in_flight=invalid)) catch {
      error => Err(error)
    }
    assert_true(timeout is Err(InvalidPolicyTimeout))
    assert_true(capacity is Err(InvalidMaxInFlight))
  }
  ignore(new_async_server(service, policy_timeout_ms=1, max_in_flight=1))
}

///|
async test "a late policy result is discarded even when its callback did not yield" {
  let metrics = @authz.CheckMetrics::new()
  let service = @authz.AsyncService::new(
    _ => {
      let start = @bench.monotonic_clock_start()
      // Keep the event loop inside this callback past the configured 5 ms.
      while @bench.monotonic_clock_end(start) < 20000.0 {
        ()
      }
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let server = new_async_server(
    service.with_metrics(metrics),
    policy_timeout_ms=5,
  )
  with_async_channel(server, (channel, _port) => {
    let reply = channel.unary(check_path, request_prefix + b"a")
    assert_eq(reply.grpc_status, 4)
    assert_true(reply.messages.is_empty())
    // The policy finished before the transport discarded its late result.
    assert_eq(metrics.snapshot().allowed, 1UL)
    assert_eq(metrics.snapshot().cancelled, 0UL)
  })
}

///|
async test "an awaiting Check allows independent streams to finish; policy failures stay errors" {
  let entered : @async.Queue[Unit] = @async.Queue::Queue(kind=Unbounded)
  let release : @async.Queue[Unit] = @async.Queue::Queue(kind=Unbounded)
  let service = @authz.AsyncService::new(
    req => {
      match req.path {
        "/s" => {
          entered.put(())
          release.get()
          Deny(403)
        }
        "/e" => fail("policy backend failed")
        "/i" => Deny(200)
        _ => Allow([])
      }
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let reference = @authz.Service::new(
    req => if req.path == "/s" { Deny(403) } else { Allow([]) },
    allowed_headers=[],
    identity_headers=[],
  )
  let slow = request_prefix + b"s"
  let fast = request_prefix + b"f"
  let budget = PolicyCapacity::new(2)
  let server = new_async_server(
    service,
    shared_capacity=budget,
    policy_timeout_ms=5000,
    max_in_flight=2,
  )
  with_async_channel(server, (channel, port) => {
    @async.with_task_group(group => {
      let waiting = group.spawn(() => channel.unary(check_path, slow))
      entered.get()
      assert_eq(channel.unary(check_path, fast).one(), reference.check(fast))
      release.put(())
      assert_eq(waiting.wait().one(), reference.check(slow))
    })
    let failed = channel.unary(check_path, request_prefix + b"e")
    assert_eq(failed.grpc_status, 14)
    assert_eq(failed.grpc_message, "authorization policy unavailable")
    assert_true(failed.messages.is_empty())
    assert_eq(channel.unary(check_path, request_prefix + b"i").grpc_status, 13)
    assert_eq(channel.unary(check_path, b"").grpc_status, 3)
    assert_eq(channel.unary(check_path, Bytes::make(65537, 0)).grpc_status, 8)
    let other = @grpc.Channel::connect("127.0.0.1", port)
    defer other.close()
    assert_eq(other.client_streaming(check_path, [fast, fast]).grpc_status, 3)
    assert_eq(other.client_streaming(check_path, []).grpc_status, 3)
    assert_eq(budget.snapshot().in_flight, 0)
    assert_eq(budget.snapshot().peak_in_flight, 2)
  })
}

///|
async test "overload is shared across connections and the policy deadline frees its slot" {
  let metrics = @authz.CheckMetrics::new()
  let entered : @async.Queue[Unit] = @async.Queue::Queue(kind=Unbounded)
  let blocked : @async.Queue[Unit] = @async.Queue::Queue(kind=Unbounded)
  let mut cleaned = false
  let service = @authz.AsyncService::new(
    req => {
      if req.path == "/s" {
        defer {
          cleaned = true
        }
        entered.put(())
        blocked.get()
      }
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let budget = PolicyCapacity::new(1)
  let server = new_async_server(
    service.with_metrics(metrics),
    shared_capacity=budget,
    policy_timeout_ms=600,
    max_in_flight=1,
  )
  with_async_channel(server, (channel, port) => {
    @async.with_task_group(group => {
      let waiting = group.spawn(() => {
        channel.unary(check_path, request_prefix + b"s")
      })
      entered.get()
      let other = @grpc.Channel::connect("127.0.0.1", port)
      defer other.close()
      let before_overload = metrics.prometheus_text()
      let busy = other.unary(check_path, request_prefix + b"f")
      assert_eq(busy.grpc_status, 8)
      assert_true(busy.messages.is_empty())
      assert_eq(metrics.prometheus_text(), before_overload)
      let expired = waiting.wait()
      assert_eq(expired.grpc_status, 4)
      assert_true(expired.messages.is_empty())
      assert_true(cleaned)
      assert_eq(budget.snapshot().in_flight, 0)
      assert_eq(budget.snapshot().rejected, 0UL)
      assert_eq(budget.snapshot().listener_rejected, 1UL)
      assert_eq(other.unary(check_path, request_prefix + b"f").grpc_status, 0)
      let completed = metrics.snapshot()
      assert_eq(completed.cancelled, 1UL)
      assert_eq(completed.allowed, 1UL)
      assert_eq(completed.in_flight, 0UL)
    })
  })
}

///|
async test "wire deadline and a disconnected client cancel the running policy and release capacity" {
  let entered : @async.Queue[Unit] = @async.Queue::Queue(kind=Unbounded)
  let blocked : @async.Queue[Unit] = @async.Queue::Queue(kind=Unbounded)
  let cancelled : @async.Queue[Unit] = @async.Queue::Queue(kind=Unbounded)
  let service = @authz.AsyncService::new(
    req => {
      if req.path == "/s" {
        defer (if @async.is_being_cancelled() { ignore(cancelled.try_put(())) })
        entered.put(())
        blocked.get()
      }
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let server = new_async_server(
    service,
    shared_capacity=PolicyCapacity::new(1),
    policy_timeout_ms=30000,
    max_in_flight=1,
  )
  with_async_channel(server, (channel, port) => {
    let slow = request_prefix + b"s"
    let fast = request_prefix + b"f"
    let stream = channel.open_bidi(check_path, metadata=[
      { name: b"grpc-timeout", value: b"200m", },
    ])
    stream.send(slow)
    stream.close_send()
    entered.get()
    assert_true(stream.recv() is None)
    assert_eq(stream.reply().grpc_status, 4)
    cancelled.get()
    assert_eq(channel.unary(check_path, fast).grpc_status, 0)
    // Cancel a single RPC on a connection that remains open. The public
    // channel has no per-call reset API; send HTTP/2 RST_STREAM(CANCEL).
    let reset_peer = @grpc.Channel::connect("127.0.0.1", port)
    defer reset_peer.close()
    let (id, frames) = reset_peer.engine.unary(check_path, slow)
    assert_eq(id, 1)
    for frame in frames {
      @io.Writer::write(reset_peer.conn, frame.encode())
    }
    entered.get()
    @io.Writer::write(
      reset_peer.conn,
      b"\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00\x08",
    )
    cancelled.get()
    assert_eq(channel.unary(check_path, fast).grpc_status, 0)
    @async.with_task_group(group => {
      let other = @grpc.MuxChannel::connect("127.0.0.1", port)
      let pump = group.spawn(() => other.read_pump())
      let pending = group.spawn(() => other.unary(check_path, slow))
      entered.get()
      other.close()
      pump.wait()
      ignore(pending.wait())
      cancelled.get()
    })
    assert_eq(channel.unary(check_path, fast).grpc_status, 0)
  })
}

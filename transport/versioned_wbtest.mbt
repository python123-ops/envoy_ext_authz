///|
let versioned_allow_reply = b"\x0a\x00\x1a\x00"

///|
let versioned_deny_reply = b"\x0a\x02\x08\x07\x12\x05\x0a\x03\x08\x93\x03"

///|
async test "sync updates compare full UInt64 revisions and require a newer revision to restore access" {
  let allow = @authz.Service::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  let deny = @authz.Service::new(_ => Deny(403), allowed_headers=[], identity_headers=[])
  let ready = Readiness::new()
  let handle = new_versioned_server(allow, revision=0UL, readiness=ready)
  with_async_channel(handle.server, (channel, _) => {
    let request = request_prefix + b"a"
    assert_eq(handle.current_revision(), 0UL)
    assert_true(handle.replace_if_newer(deny, revision=0UL) is AlreadyCurrent)
    assert_health_state(channel, b"\x08\x02")
    assert_eq(channel.unary(check_path, request).grpc_status, 14)
    ready.set_ready(true)
    assert_eq(channel.unary(check_path, request).one(), versioned_allow_reply)

    let boundary = 9_007_199_254_740_992UL // 2^53
    assert_true(handle.replace_if_newer(allow, revision=boundary) is Applied)
    assert_true(
      handle.replace_if_newer(deny, revision=boundary + 1UL) is Applied,
    )
    assert_eq(handle.current_revision(), boundary + 1UL)
    assert_eq(channel.unary(check_path, request).one(), versioned_deny_reply)
    assert_true(
      handle.replace_if_newer(allow, revision=boundary + 1UL) is AlreadyCurrent,
    )
    assert_eq(channel.unary(check_path, request).one(), versioned_deny_reply)
    assert_true(handle.replace_if_newer(allow, revision=boundary) is Stale)
    assert_eq(handle.current_revision(), boundary + 1UL)
    assert_eq(channel.unary(check_path, request).one(), versioned_deny_reply)

    let highest = 18_446_744_073_709_551_615UL
    assert_true(
      handle.replace_if_newer(allow, revision=highest - 1UL) is Applied,
    )
    assert_eq(handle.current_revision(), highest - 1UL)
    assert_eq(channel.unary(check_path, request).one(), versioned_allow_reply)
    assert_true(handle.replace_if_newer(deny, revision=highest) is Applied)
    assert_true(
      handle.replace_if_newer(allow, revision=highest) is AlreadyCurrent,
    )
    assert_true(handle.replace_if_newer(allow, revision=0UL) is Stale)
    assert_eq(handle.current_revision(), highest)
    assert_eq(channel.unary(check_path, request).one(), versioned_deny_reply)
  })
}

///|
async test "out-of-order publishers preserve the newer async policy and the admitted service snapshot" {
  let old_entered = @async.Semaphore(1, initial_value=0)
  let old_release = @async.Semaphore(1, initial_value=0)
  let new_entered = @async.Semaphore(1, initial_value=0)
  let new_release = @async.Semaphore(1, initial_value=0)
  let mut stale_calls = 0
  let initial = @authz.AsyncService::new(
    _ => {
      old_entered.release()
      old_release.acquire()
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  ).without_upstream_authorization()
  let delayed_grant = @authz.AsyncService::new(
    _ => {
      stale_calls += 1
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let revoke = @authz.AsyncService::new(
    req => {
      if req.path == "/n" {
        new_entered.release()
        new_release.acquire()
      }
      Deny(403)
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let ready = Readiness::new()
  ready.set_ready(true)
  let handle = new_versioned_async_server(
    initial,
    revision=10UL,
    readiness=ready,
    max_in_flight=2,
    policy_timeout_ms=20000,
  )
  with_async_channel(handle.server, (channel, _) => {
    @async.with_task_group(group => {
      let request = request_prefix + b"a"
      let admitted = group.spawn(() => channel.unary(check_path, request))
      old_entered.acquire()
      ready.set_ready(false)
      let prepared = @async.Semaphore(1, initial_value=0)
      let published = @async.Semaphore(1, initial_value=0)
      let older = group.spawn(() => {
        prepared.release()
        published.acquire()
        handle.replace_if_newer(delayed_grant, revision=11UL)
      })
      prepared.acquire()
      let newer = group.spawn(() => {
        let result = handle.replace_if_newer(revoke, revision=12UL)
        published.release()
        result
      })
      assert_true(newer.wait() is Applied)
      assert_true(older.wait() is Stale)
      assert_true(
        handle.replace_if_newer(delayed_grant, revision=12UL) is AlreadyCurrent,
      )
      assert_eq(handle.current_revision(), 12UL)
      assert_health_state(channel, b"\x08\x02")
      assert_eq(channel.unary(check_path, request).grpc_status, 14)
      ready.set_ready(true)
      assert_health_state(channel, b"\x08\x01")
      assert_eq(channel.unary(check_path, request).one(), versioned_deny_reply)
      let second = group.spawn(() => {
        channel.unary(check_path, request_prefix + b"n")
      })
      new_entered.acquire()
      let busy = channel.unary(check_path, request)
      assert_eq(busy.grpc_status, 8)
      assert_true(busy.messages.is_empty())
      old_release.release()
      // Old admission retains both Allow and the removal of Authorization.
      assert_eq(admitted.wait().one(), b"\x0a\x00\x1a\x0f*\x0dauthorization")
      assert_eq(channel.unary(check_path, request).one(), versioned_deny_reply)
      new_release.release()
      assert_eq(second.wait().one(), versioned_deny_reply)
      assert_eq(stale_calls, 0)
    })
  })
}

///|
async test "versioned async servers preserve the configured deadline and reclaim capacity" {
  let gate = @async.Semaphore(1, initial_value=0)
  let mut cleaned = false
  let slow = @authz.AsyncService::new(
    _ => {
      defer {
        cleaned = true
      }
      gate.acquire()
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  let allow = @authz.AsyncService::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  let handle = new_versioned_async_server(
    allow,
    revision=1UL,
    policy_timeout_ms=100,
    max_in_flight=1,
  )
  with_async_channel(handle.server, (channel, _) => {
    let request = request_prefix + b"t"
    assert_true(handle.replace_if_newer(slow, revision=2UL) is Applied)
    let expired = channel.unary(check_path, request)
    assert_eq(expired.grpc_status, 4)
    assert_true(expired.messages.is_empty())
    assert_true(cleaned)
    assert_eq(handle.current_revision(), 2UL)
    assert_true(handle.replace_if_newer(allow, revision=3UL) is Applied)
    assert_eq(channel.unary(check_path, request).one(), versioned_allow_reply)
  })
}

///|
test "versioned async construction rejects invalid capacity and deadline" {
  let policy = @authz.AsyncService::new(_ => Allow([]), allowed_headers=[], identity_headers=[])
  for invalid in [0, -1] {
    let timeout = Ok(
      new_versioned_async_server(
        policy,
        revision=1UL,
        policy_timeout_ms=invalid,
      ),
    ) catch {
      e => Err(e)
    }
    let capacity = Ok(
      new_versioned_async_server(policy, revision=1UL, max_in_flight=invalid),
    ) catch {
      e => Err(e)
    }
    assert_true(timeout is Err(InvalidPolicyTimeout))
    assert_true(capacity is Err(InvalidMaxInFlight))
  }
}

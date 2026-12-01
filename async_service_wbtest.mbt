///|
async test "async policy resumes after backend completion and produces the same bytes" {
  let entered = @async.Semaphore(1, initial_value=0)
  let backend = @async.Semaphore(1, initial_value=0)
  let mut completed = false
  let service = AsyncService::new(
    req => {
      entered.release()
      backend.acquire()
      completed = true
      if req.headers.get("authorization") == Some("token") {
        Allow([("x-auth-user", "alice")])
      } else {
        Deny(401)
      }
    },
    allowed_headers=["authorization"],
    identity_headers=["x-auth-user"],
  )
  let http = fixture_http()
  http.map_string_string(3, "authorization", "token")
  let input = wrapped_http(http.to_bytes())
  @async.with_timeout(3000, () => {
    @async.with_task_group(group => {
      let check = group.spawn(() => service.check(input))
      entered.acquire()
      assert_false(completed)
      backend.release()
      assert_eq(
        check.wait(),
        encode_response(Allow([("x-auth-user", "alice")]), ["x-auth-user"]),
      )
      assert_true(completed)
    })
  })
}

///|
async test "async checks retain request limits, configuration and decision validation" {
  let inputs = ["authorization"]
  let outputs = ["x-auth-user"]
  let mut count = 0
  let service = AsyncService::new(
    req => {
      @async.pause()
      count += 1
      if req.headers.get("authorization") is None {
        return Deny(403)
      }
      Allow([("x-auth-injected", "no")])
    },
    allowed_headers=inputs,
    identity_headers=outputs,
  )
  inputs[0] = "other"
  outputs[0] = "x-auth-injected"
  let bad_config = Ok(
    AsyncService::new(_ => Deny(403), allowed_headers=["authorization"], identity_headers=[
      "x-envoy-retry-on",
    ]),
  ) catch {
    e => Err(e)
  }
  assert_true(bad_config is Err(InvalidHeader(_)))
  let invalid = Ok(service.check(b"")) catch { e => Err(e) }
  assert_true(invalid is Err(InvalidRequest))
  let oversized = Ok(service.check(Bytes::make(65537, 0))) catch { e => Err(e) }
  assert_true(oversized is Err(RequestTooLarge))
  assert_eq(count, 0)
  let http = fixture_http()
  assert_eq(
    service.check(wrapped_http(http.to_bytes())),
    encode_response(Deny(403), []),
  )
  http.map_string_string(3, "authorization", "token")
  let mutation = Ok(service.check(wrapped_http(http.to_bytes()))) catch {
    e => Err(e)
  }
  assert_true(mutation is Err(InvalidDecision))
  assert_eq(count, 2)
}

///|
priv suberror BackendFailure {
  Failed
}

///|
async test "ordinary backend errors and explicit unavailability map to PolicyUnavailable" {
  let input = wrapped_http(fixture_http().to_bytes())
  for fail in [true, false] {
    let service = AsyncService::new(
      _ => {
        @async.pause()
        if fail {
          raise BackendFailure::Failed
        }
        Unavailable
      },
      allowed_headers=[],
      identity_headers=[],
    )
    let result = Ok(service.check(input)) catch { e => Err(e) }
    assert_true(result is Err(PolicyUnavailable))
  }
}

///|
async test "cancelling the caller tears down the suspended policy without a decision" {
  let entered = @async.Semaphore(1, initial_value=0)
  let blocker = @async.Semaphore(1, initial_value=0)
  let mut cleaned_up = false
  let mut resumed = false
  let service = AsyncService::new(
    _ => {
      defer {
        cleaned_up = true
      }
      entered.release()
      blocker.acquire()
      resumed = true
      Allow([])
    },
    allowed_headers=[],
    identity_headers=[],
  )
  @async.with_timeout(3000, () => {
    @async.with_task_group(group => {
      let task = group.spawn(() => {
        service.check(wrapped_http(fixture_http().to_bytes()))
      })
      entered.acquire()
      task.cancel()
      let result = Ok(task.wait()) catch { e => Err(e) }
      assert_true(result is Err(@async.WaitedTaskAlreadyCancelled))
      assert_true(cleaned_up)
      assert_false(resumed)
    })
  })
}

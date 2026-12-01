///|
fn build_checkpoint_decision(data : Bytes) -> @authz.Decision raise {
  match data {
    b"allow" => Allow([])
    b"deny" => Deny(403)
    _ => fail("Invalid test policy")
  }
}

///|
async test "a checkpoint compiles before binding and a failed build releases the lock" {
  let directory = @fs.tmpdir(prefix="authz-checkpoint-build-")
  defer @fs.rmdir(directory, recursive=true)
  CheckpointStore::initialize(directory, { revision: 7UL, payload: b"invalid", }).close()
  let mut entered = false
  let failed = try {
    with_checkpoint_server(
      directory,
      data => {
        let decision = build_checkpoint_decision(data)
        @authz.Service::new(_ => decision, allowed_headers=[], identity_headers=[])
      },
      _ => entered = true,
    )
    false
  } catch {
    _ => true
  }
  assert_true(failed && !entered)
  let reopened = CheckpointStore::open(directory)
  defer reopened.close()
  assert_eq(reopened.current().revision, 7UL)
}

///|
async test "a failed durable update keeps serving the installed policy and can be retried" {
  let directory = @fs.tmpdir(prefix="authz-checkpoint-update-")
  defer @fs.rmdir(directory, recursive=true)
  CheckpointStore::initialize(directory, { revision: 10UL, payload: b"deny", }).close()
  let mut build_calls = 0
  let build = (data : Bytes) => {
    build_calls += 1
    let decision = build_checkpoint_decision(data)
    @authz.AsyncService::new(_ => decision, allowed_headers=[], identity_headers=[])
  }
  let next : PolicySnapshot = { revision: 11UL, payload: b"allow", }
  with_checkpoint_async_server(directory, build, live => {
    with_async_channel(live.server, (channel, _) => {
      let request = request_prefix + b"a"
      let too_big = { ..next, payload: Bytes::make(65537, b'x'), }
      let oversized = try {
        ignore(live.apply(too_big))
        false
      } catch {
        _ => true
      }
      assert_true(oversized)
      assert_eq(build_calls, 1)
      let malformed = try {
        ignore(live.apply({ ..next, payload: b"broken", }))
        false
      } catch {
        _ => true
      }
      assert_true(malformed)
      let pending = directory + "/policy.pending"
      @fs.mkdir(pending)
      let failed_write = try {
        ignore(live.apply(next))
        false
      } catch {
        _ => true
      }
      assert_true(failed_write)
      assert_eq(live.current_revision(), 10UL)
      assert_eq(channel.unary(check_path, request).one(), versioned_deny_reply)
      @fs.rmdir(pending)
      assert_true(live.apply(next) is Applied)
      assert_eq(channel.unary(check_path, request).one(), versioned_allow_reply)
    })
  })
  with_checkpoint_async_server(directory, build, live => {
    assert_eq(live.current_revision(), 11UL)
    assert_true(live.apply({ revision: 10UL, payload: b"deny", }) is Stale)
    with_async_channel(live.server, (channel, _) => {
      assert_eq(
        channel.unary(check_path, request_prefix + b"a").one(),
        versioned_allow_reply,
      )
    })
  })
}

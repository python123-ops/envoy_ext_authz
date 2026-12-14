///|
fn build_checkpoint_decision(data : Bytes) -> @authz.Decision raise {
  match data {
    b"allow" => Allow([])
    b"deny" => Deny(403)
    _ => fail("Invalid test policy")
  }
}

///|
async test "the minimum revision gates compilation and releases the lock on rejection" {
  with_checkpoint_directory(dir => {
    let saved : PolicySnapshot = { revision: 7UL, payload: b"deny", }
    CheckpointStore::initialize(dir, saved).close()
    let mut builds = 0
    let mut runs = 0
    let build = (data : Bytes) => {
      builds += 1
      let decision = build_checkpoint_decision(data)
      @authz.Service::new(_ => decision, allowed_headers=[], identity_headers=[])
    }
    let rejected = try {
      with_checkpoint_server(
        dir,
        build,
        _ => runs += 1,
        requirement=MinimumRevision(8UL),
      )
      false
    } catch {
      RevisionBelowMinimum(8UL, 7UL) => true
      err => raise err
    }
    assert_true(rejected)
    assert_eq(builds, 0)
    assert_eq(runs, 0)
    for minimum in [6UL, 7UL] {
      with_checkpoint_server(
        dir,
        build,
        live => {
          runs += 1
          assert_true(live.current_identity() == saved.identity())
        },
        requirement=MinimumRevision(minimum),
      )
    }
    assert_eq(builds, 2)
    assert_eq(runs, 2)
  })
}

///|
async test "async startup requires both identity fields and allows later updates" {
  with_checkpoint_directory(dir => {
    let saved : PolicySnapshot = { revision: 7UL, payload: b"deny", }
    CheckpointStore::initialize(dir, saved).close()
    let mut builds = 0
    let build = (data : Bytes) => {
      builds += 1
      let decision = build_checkpoint_decision(data)
      @authz.AsyncService::new(_ => decision, allowed_headers=[], identity_headers=[])
    }
    for other in [{ ..saved, revision: 6UL, }, { ..saved, payload: b"allow", }] {
      let rejected = try {
        with_checkpoint_async_server(
          dir,
          build,
          _ => fail("Unexpected startup"),
          requirement=ExactIdentity(other.identity()),
        )
        false
      } catch {
        UnexpectedCheckpoint(7UL) => true
        err => raise err
      }
      assert_true(rejected)
      assert_eq(builds, 0)
    }
    let next : PolicySnapshot = { revision: 8UL, payload: b"allow", }
    with_checkpoint_async_server(
      dir,
      build,
      live => {
        assert_true(live.current_identity() == saved.identity())
        assert_true(live.apply(next) is Applied)
      },
      requirement=ExactIdentity(saved.identity()),
    )
    assert_eq(builds, 2)
    let reopened = CheckpointStore::open(
      dir,
      requirement=ExactIdentity(next.identity()),
    )
    defer reopened.close()
    assert_eq(reopened.current().revision, 8UL)
  })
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
  with_checkpoint_async_server(
    directory,
    build,
    live => {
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
        let failed = live.update_metrics()
        assert_eq(failed.invalid_candidate, 2UL)
        assert_eq(failed.store_error, 1UL)
        assert_eq(failed.applied, 0UL)
        assert_eq(failed.in_flight, 0UL)
        assert_eq(live.current_revision(), 10UL)
        assert_eq(
          channel.unary(check_path, request).one(),
          versioned_deny_reply,
        )
        @fs.rmdir(pending)
        assert_true(live.apply(next) is Applied)
        assert_eq(live.update_metrics().applied, 1UL)
        assert_eq(live.update_metrics().peak_in_flight, 1UL)
        assert_true(live.update_metrics().max_concurrent_updates is Some(1))
        assert_eq(failed.applied, 0UL)
        assert_eq(
          channel.unary(check_path, request).one(),
          versioned_allow_reply,
        )
      })
    },
    max_concurrent_updates=1,
  )
  with_checkpoint_async_server(directory, build, live => {
    assert_eq(live.current_revision(), 11UL)
    assert_true(live.update_metrics().max_concurrent_updates is None)
    assert_eq(live.update_metrics().peak_in_flight, 0UL)
    assert_eq(live.update_metrics().applied, 0UL)
    assert_eq(live.update_metrics().store_error, 0UL)
    assert_true(live.apply({ revision: 10UL, payload: b"deny", }) is Stale)
    with_async_channel(live.server, (channel, _) => {
      assert_eq(
        channel.unary(check_path, request_prefix + b"a").one(),
        versioned_allow_reply,
      )
    })
  })
}

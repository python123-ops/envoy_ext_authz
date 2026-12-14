///|
async test "invalid limits fail before creating a lock or checkpoint" {
  with_checkpoint_directory(dir => {
    let initial : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    for limit in [0, -1, -2147483648] {
      let result = Ok(
        CheckpointStore::initialize(dir, initial, max_concurrent_updates=limit),
      ) catch {
        err => Err(err)
      }
      guard result is Err(InvalidUpdateLimit(actual)) else {
        fail("Expected invalid limit")
      }
      assert_eq(actual, limit)
      assert_false(@fs.exists(dir + "/policy.lock"))
      assert_false(@fs.exists(dir + "/policy.snapshot"))
    }
    let store = CheckpointStore::initialize(
      dir,
      initial,
      max_concurrent_updates=2147483647,
    )
    assert_true(
      store.update_metrics().max_concurrent_updates is Some(2147483647),
    )
    store.close()
    let reopened = Ok(CheckpointStore::open(dir, max_concurrent_updates=0)) catch {
      err => Err(err)
    }
    assert_true(reopened is Err(InvalidUpdateLimit(0)))
    assert_eq(
      read_committed_checkpoint(dir + "/policy.snapshot").identity(),
      initial.identity(),
    )
  })
}

///|
async test "a full publication queue rejects work before compilation while gRPC checks continue" {
  with_checkpoint_directory(dir => {
    let initial : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    CheckpointStore::initialize(dir, initial).close()
    let mut builds = 0
    with_checkpoint_server(
      dir,
      data => {
        builds += 1
        let decision = build_checkpoint_decision(data)
        @authz.Service::new(_ => decision, allowed_headers=[], identity_headers=[])
      },
      live => {
        with_async_channel(live.server, (channel, _) => {
          let request = request_prefix + b"a"
          let queued = @async.Semaphore(1, initial_value=0)
          let first : PolicySnapshot = { revision: 2UL, payload: b"allow", }
          let next : PolicySnapshot = { revision: 3UL, payload: b"deny", }
          live.store.mutex.acquire()
          @async.with_task_group(group => {
            let writer = group.spawn(() => {
              queued.release()
              live.apply(first, expected_identity=initial.identity())
            })
            queued.acquire()
            let missing = Ok(live.apply(next)) catch { err => Err(err) }
            assert_true(missing is Err(MissingBaseIdentity))
            for _ in 0..<32 {
              let rejected = Ok(
                live.apply(next, expected_identity=initial.identity()),
              ) catch {
                err => Err(err)
              }
              assert_true(rejected is Err(UpdateLimitReached(1)))
            }
            assert_eq(builds, 2)
            let s = live.update_metrics()
            assert_eq(s.in_flight, 1UL)
            assert_eq(s.peak_in_flight, 1UL)
            assert_eq(s.overloaded, 32UL)
            assert_eq(s.identity_required, 1UL)
            assert_eq(s.store_error, 0UL)
            assert_true(
              s
              .prometheus_text()
              .contains(
                "envoy_ext_authz_checkpoint_updates_total{outcome=\"overloaded\"} 32\n",
              ),
            )
            assert_eq(
              channel.unary(check_path, request).one(),
              versioned_deny_reply,
            )
            assert_eq(live.current_revision(), 1UL)
            assert_false(@fs.exists(dir + "/policy.pending"))
            live.store.mutex.release()
            assert_true(writer.wait() is Applied)
          })
          assert_eq(
            channel.unary(check_path, request).one(),
            versioned_allow_reply,
          )
          let stale = Ok(live.apply(next, expected_identity=initial.identity())) catch {
            err => Err(err)
          }
          assert_true(stale is Err(BaseIdentityMismatch(2UL)))
          assert_true(
            live.apply(next, expected_identity=first.identity()) is Applied,
          )
          assert_eq(
            channel.unary(check_path, request).one(),
            versioned_deny_reply,
          )
          let done = live.update_metrics()
          assert_eq(done.in_flight, 0UL)
          assert_eq(done.applied, 2UL)
          assert_eq(done.identity_mismatch, 1UL)
          assert_eq(done.overloaded, 32UL)
        })
      },
      max_concurrent_updates=1,
      write_policy=RequireBaseIdentity,
    )
  })
}

///|
async test "a burst of 64 writers stays bounded without blocking another checkpoint" {
  @async.with_timeout(10000, () => {
    with_checkpoint_directory(dir => {
      let initial : PolicySnapshot = { revision: 1UL, payload: b"deny", }
      let next = { ..initial, revision: 2UL, }
      let store = CheckpointStore::initialize(
        dir,
        initial,
        max_concurrent_updates=4,
      )
      defer store.close()
      let other_dir = dir + "/other"
      @fs.mkdir(other_dir)
      let other = CheckpointStore::initialize(
        other_dir,
        initial,
        max_concurrent_updates=1,
      )
      defer other.close()
      let started = @async.Semaphore(64, initial_value=0)
      let finished = @async.Semaphore(64, initial_value=0)
      store.mutex.acquire()
      @async.with_task_group(group => {
        for _ in 0..<64 {
          ignore(
            group.spawn(() => {
              started.release()
              let result = Ok(store.save_if_newer(next)) catch {
                err => Err(err)
              }
              assert_true(
                result is Ok(Applied) ||
                result is Ok(AlreadyCurrent) ||
                result is Err(UpdateLimitReached(4)),
              )
              finished.release()
            }),
          )
        }
        for _ in 0..<64 {
          started.acquire()
        }
        let full = store.update_metrics()
        assert_eq(full.in_flight, 4UL)
        assert_eq(full.overloaded, 60UL)
        assert_true(other.save_if_newer(next) is Applied)
        assert_eq(other.update_metrics().overloaded, 0UL)
        assert_eq(store.current().revision, 1UL)
        store.mutex.release()
        for _ in 0..<64 {
          finished.acquire()
        }
      })
      let done = store.update_metrics()
      assert_eq(done.peak_in_flight, 4UL)
      assert_eq(done.in_flight, 0UL)
      assert_eq(done.applied, 1UL)
      assert_eq(done.current, 3UL)
      assert_eq(done.overloaded, 60UL)
    })
  })
}

///|
async test "direct saves cap the queue per handle and cancellation frees capacity" {
  @async.with_timeout(10000, () => {
    with_checkpoint_directory(dir => {
      let initial : PolicySnapshot = { revision: 1UL, payload: b"deny", }
      let store = CheckpointStore::initialize(
        dir,
        initial,
        max_concurrent_updates=2,
      )
      defer store.close()
      let next = { ..initial, revision: 2UL, }
      let queued = @async.Semaphore(2, initial_value=0)
      let publish : async () -> PolicyUpdate = () => {
        queued.release()
        store.save_if_newer(next)
      }
      store.mutex.acquire()
      @async.with_task_group(group => {
        let first = group.spawn(publish, allow_failure=true)
        let second = group.spawn(publish)
        queued.acquire()
        queued.acquire()
        let rejected = Ok(store.save_if_newer(next)) catch { err => Err(err) }
        assert_true(rejected is Err(UpdateLimitReached(2)))
        assert_eq(store.update_metrics().in_flight, 2UL)
        first.cancel()
        while store.update_metrics().in_flight == 2UL {
          @async.pause()
        }
        assert_eq(store.update_metrics().cancelled, 1UL)
        let retry = group.spawn(publish)
        queued.acquire()
        assert_eq(store.update_metrics().in_flight, 2UL)
        store.mutex.release()
        let a = second.wait()
        let b = retry.wait()
        assert_true(
          (a is Applied && b is AlreadyCurrent) ||
          (b is Applied && a is AlreadyCurrent),
        )
      })
      let done = store.update_metrics()
      assert_eq(done.peak_in_flight, 2UL)
      assert_eq(done.in_flight, 0UL)
      assert_eq(done.overloaded, 1UL)
      assert_eq(done.cancelled, 1UL)
      assert_eq(done.applied, 1UL)
      assert_eq(done.current, 1UL)
    })
  })
}

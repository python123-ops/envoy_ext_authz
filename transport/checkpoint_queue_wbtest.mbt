///|
async test "invalid checkpoint timeouts leave the directory untouched" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    for ms in [0, -1, -2147483648] {
      let result = Ok(
        CheckpointStore::initialize(dir, first, update_queue_timeout_ms=ms),
      ) catch {
        err => Err(err)
      }
      guard result is Err(InvalidUpdateQueueTimeout(actual)) else {
        fail("invalid timeout accepted")
      }
      assert_eq(actual, ms)
      assert_false(@fs.exists(dir + "/policy.lock"))
      assert_false(@fs.exists(dir + "/policy.snapshot"))
    }
    CheckpointStore::initialize(dir, first).close()
    let result = Ok(CheckpointStore::open(dir, update_queue_timeout_ms=0)) catch {
      err => Err(err)
    }
    assert_true(result is Err(InvalidUpdateQueueTimeout(0)))
    let store = CheckpointStore::open(dir)
    defer store.close()
    assert_true(store.update_metrics().update_queue_timeout_ms is None)
  })
}

///|
async test "expired async publication leaves gRPC decisions and disk unchanged until a retry" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    let grant : PolicySnapshot = { revision: 2UL, payload: b"allow", }
    CheckpointStore::initialize(dir, first).close()
    with_checkpoint_async_server(
      dir,
      data => {
        let decision = build_checkpoint_decision(data)
        @authz.AsyncService::new(_ => decision, allowed_headers=[], identity_headers=[])
      },
      live => {
        with_async_channel(live.server, (channel, _) => {
          let request = request_prefix + b"a"
          let result = {
            live.store.mutex.acquire()
            defer live.store.mutex.release()
            Ok(live.apply(grant, expected_identity=first.identity())) catch {
              err => Err(err)
            }
          }
          assert_true(result is Err(UpdateQueueTimeout(10)))
          let s = live.update_metrics()
          assert_eq(s.queue_timeout, 1UL)
          assert_eq(s.queued, 0UL)
          assert_eq(s.in_flight, 0UL)
          assert_eq(s.overloaded, 0UL)
          assert_eq(s.cancelled, 0UL)
          assert_eq(s.store_error, 0UL)
          assert_true(
            s
            .prometheus_text()
            .contains(
              "envoy_ext_authz_checkpoint_updates_total{outcome=\"queue_timeout\"} 1\n",
            ),
          )
          assert_eq(
            channel.unary(check_path, request).one(),
            versioned_deny_reply,
          )
          assert_eq(live.current_identity(), first.identity())
          assert_eq(
            read_committed_checkpoint(dir + "/policy.snapshot").identity(),
            first.identity(),
          )
          assert_false(@fs.exists(dir + "/policy.pending"))
          assert_true(
            live.apply(grant, expected_identity=first.identity()) is Applied,
          )
          assert_eq(
            channel.unary(check_path, request).one(),
            versioned_allow_reply,
          )
          assert_eq(live.update_metrics().applied, 1UL)
        })
      },
      max_concurrent_updates=1,
      update_queue_timeout_ms=10,
      write_policy=RequireBaseIdentity,
    )
  })
}

///|
async test "a late lock handoff cannot commit even when the event loop delays its timer" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    let next = { ..first, revision: 2UL, }
    let store = CheckpointStore::initialize(
      dir,
      first,
      update_queue_timeout_ms=5,
    )
    defer store.close()
    let entered = @async.Semaphore(1, initial_value=0)
    @async.with_task_group(group => {
      store.mutex.acquire()
      let writer = group.spawn(() => {
        entered.release()
        Ok(store.save_if_newer(next)) catch {
          err => Err(err)
        }
      })
      entered.acquire()
      let waiting = store.update_metrics()
      let start = @bench.monotonic_clock_start()
      while @bench.monotonic_clock_end(start) < 20000.0 {
        ()
      }
      store.mutex.release()
      assert_eq(waiting.queued, 1UL)
      assert_true(
        waiting
        .prometheus_text()
        .contains("envoy_ext_authz_checkpoint_updates_queued 1\n"),
      )
      assert_true(writer.wait() is Err(UpdateQueueTimeout(5)))
    })
    assert_eq(store.current().revision, 1UL)
    assert_eq(store.update_metrics().queued, 0UL)
    assert_eq(store.update_metrics().queue_timeout, 1UL)
    assert_true(store.save_if_newer(next) is Applied)
  })
}

///|
async test "a stalled writer can outlive multiple expired batches without losing the lock" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    let next : PolicySnapshot = { revision: 2UL, payload: b"allow", }
    let store = CheckpointStore::initialize(
      dir,
      first,
      max_concurrent_updates=8,
      update_queue_timeout_ms=10,
    )
    defer store.close()
    {
      store.mutex.acquire()
      defer store.mutex.release()
      for _ in 0..<3 {
        let finished = @async.Semaphore(8, initial_value=0)
        @async.with_task_group(group => {
          for _ in 0..<8 {
            ignore(
              group.spawn(() => {
                let result = Ok(store.save_if_newer(next)) catch {
                  err => Err(err)
                }
                assert_true(result is Err(UpdateQueueTimeout(10)))
                finished.release()
              }),
            )
          }
          for _ in 0..<8 {
            finished.acquire()
          }
        })
        assert_eq(store.update_metrics().in_flight, 0UL)
        assert_eq(store.update_metrics().queued, 0UL)
        assert_false(store.mutex.try_acquire())
      }
    }
    assert_eq(store.update_metrics().queue_timeout, 24UL)
    assert_eq(store.update_metrics().overloaded, 0UL)
    assert_eq(store.current().revision, 1UL)
    assert_true(store.save_if_newer(next) is Applied)
  })
}

///|
async test "timed waiters recheck the same base under the lock and only one commits" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    let store = CheckpointStore::initialize(
      dir,
      first,
      write_policy=RequireBaseIdentity,
      max_concurrent_updates=2,
      update_queue_timeout_ms=5000,
    )
    defer store.close()
    let started = @async.Semaphore(2, initial_value=0)
    let publish : async (UInt64) -> Bool = revision => {
      started.release()
      let result = store.save_if_newer(
        { revision, payload: b"allow", },
        expected_identity=first.identity(),
      ) catch {
        BaseIdentityMismatch(_) => return false
        err => raise err
      }
      assert_true(result is Applied)
      true
    }
    @async.with_task_group(group => {
      store.mutex.acquire()
      let a = group.spawn(() => publish(2UL))
      let b = group.spawn(() => publish(3UL))
      started.acquire()
      started.acquire()
      let waiting = store.update_metrics()
      store.mutex.release()
      assert_eq(waiting.queued, 2UL)
      assert_eq(waiting.in_flight, 2UL)
      let won = a.wait()
      assert_true(won != b.wait())
      assert_eq(store.current().revision, if won { 2UL } else { 3UL })
    })
    let done = store.update_metrics()
    assert_eq(done.queued, 0UL)
    assert_eq(done.in_flight, 0UL)
    assert_eq(done.applied, 1UL)
    assert_eq(done.identity_mismatch, 1UL)
    assert_eq(done.queue_timeout, 0UL)
  })
}

///|
async test "caller cancellation during timed lock handoff releases the lock and admission" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    let next = { ..first, revision: 2UL, }
    let store = CheckpointStore::initialize(
      dir,
      first,
      max_concurrent_updates=1,
      update_queue_timeout_ms=5000,
    )
    defer store.close()
    let queued = @async.Semaphore(1, initial_value=0)
    for release_first in [true, false] {
      @async.with_task_group(group => {
        store.mutex.acquire()
        let writer = group.spawn(
          () => {
            queued.release()
            store.save_if_newer(next)
          },
          allow_failure=true,
        )
        queued.acquire()
        if release_first {
          store.mutex.release()
        }
        writer.cancel()
        if !release_first {
          store.mutex.release()
        }
      })
      assert_eq(store.update_metrics().queued, 0UL)
      assert_eq(store.update_metrics().in_flight, 0UL)
      assert_eq(store.current().revision, 1UL)
    }
    assert_eq(store.update_metrics().cancelled, 2UL)
    assert_eq(store.update_metrics().queue_timeout, 0UL)
    assert_true(store.save_if_newer(next) is Applied)
  })
}

///|
async test "compilation can exceed the queue timeout when the writer lock is free" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    CheckpointStore::initialize(dir, first).close()
    with_checkpoint_server(
      dir,
      data => {
        if data == b"allow" {
          let start = @bench.monotonic_clock_start()
          while @bench.monotonic_clock_end(start) < 10000.0 {
            ()
          }
        }
        let decision = build_checkpoint_decision(data)
        @authz.Service::new(_ => decision, allowed_headers=[], identity_headers=[])
      },
      live => {
        assert_true(live.update_metrics().update_queue_timeout_ms is Some(1))
        assert_true(
          live.apply({ revision: 2UL, payload: b"allow", }) is Applied,
        )
        assert_eq(live.update_metrics().queue_timeout, 0UL)
      },
      update_queue_timeout_ms=1,
    )
  })
}

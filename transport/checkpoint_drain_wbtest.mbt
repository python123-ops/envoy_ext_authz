///|
async test "drain is idempotent and retains the directory lock until close" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    let next : PolicySnapshot = { revision: 2UL, payload: b"allow", }
    let store = CheckpointStore::initialize(dir, first)
    defer store.close()
    let before = store.update_metrics()
    assert_true(store.drain_updates(timeout_ms=0))
    assert_true(store.drain_updates())
    assert_false(before.draining)
    assert_true(store.update_metrics().draining)
    let blocked = Ok(
      store.save_if_newer(next, expected_identity=first.identity()),
    ) catch {
      err => Err(err)
    }
    assert_true(blocked is Err(UpdatesDraining))
    let second = Ok(CheckpointStore::open(dir)) catch { err => Err(err) }
    assert_true(second is Err(StoreBusy))
    assert_eq(store.update_metrics().drain_rejected, 1UL)
    assert_eq(store.update_metrics().peak_in_flight, 0UL)
    assert_false(@fs.exists(dir + "/policy.pending"))
    store.close()
    let closed = Ok(store.save_if_newer(next)) catch { err => Err(err) }
    assert_true(closed is Err(StoreClosed))
    let reopened = CheckpointStore::open(
      dir,
      requirement=ExactIdentity(first.identity()),
    )
    defer reopened.close()
    assert_false(reopened.update_metrics().draining)
    assert_true(reopened.save_if_newer(next) is Applied)
  })
}

///|
async test "timed drain preserves a queued revocation and rejects new builds while gRPC stays live" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"allow", }
    let revoke : PolicySnapshot = { revision: 2UL, payload: b"deny", }
    CheckpointStore::initialize(dir, first).close()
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
          let started = @async.Semaphore(1, initial_value=0)
          live.store.mutex.acquire()
          let mut held = true
          defer (if held { live.store.mutex.release() })
          @async.with_task_group(group => {
            let writer = group.spawn(() => {
              started.release()
              live.apply(revoke, expected_identity=first.identity())
            })
            started.acquire()
            assert_false(live.drain_updates(timeout_ms=0))
            assert_false(live.drain_updates(timeout_ms=5))
            assert_eq(live.update_metrics().queued, 1UL)
            assert_true(live.update_metrics().draining)
            let rejected = Ok(
              live.apply(
                { ..first, revision: 3UL, },
                expected_identity=first.identity(),
              ),
            ) catch {
              err => Err(err)
            }
            assert_true(rejected is Err(UpdatesDraining))
            assert_eq(builds, 2)
            assert_eq(
              channel.unary(check_path, request).one(),
              versioned_allow_reply,
            )
            let waiters = @async.Semaphore(2, initial_value=0)
            let a = group.spawn(() => {
              waiters.release()
              live.drain_updates()
            })
            let b = group.spawn(() => {
              waiters.release()
              live.drain_updates(timeout_ms=5000)
            })
            waiters.acquire()
            waiters.acquire()
            held = false
            live.store.mutex.release()
            assert_true(a.wait())
            assert_true(b.wait())
            assert_eq(live.current_identity(), revoke.identity())
            assert_eq(live.update_metrics().in_flight, 0UL)
            assert_true(writer.wait() is Applied)
          })
          assert_eq(
            channel.unary(check_path, request).one(),
            versioned_deny_reply,
          )
          assert_true(live.drain_updates(timeout_ms=0))
          let s = live.update_metrics()
          assert_eq(s.drain_rejected, 1UL)
          assert_eq(s.applied, 1UL)
          assert_eq(s.overloaded, 0UL)
          assert_eq(s.queue_timeout, 0UL)
          assert_eq(s.cancelled, 0UL)
          assert_eq(
            read_committed_checkpoint(dir + "/policy.snapshot").identity(),
            revoke.identity(),
          )
        })
      },
      max_concurrent_updates=1,
      write_policy=RequireBaseIdentity,
    )
  })
}

///|
async test "cancelling a drain waiter cannot reopen admission or cancel a writer" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    let store = CheckpointStore::initialize(dir, first)
    defer store.close()
    let started = @async.Semaphore(1, initial_value=0)
    store.mutex.acquire()
    let mut held = true
    defer (if held { store.mutex.release() })
    @async.with_task_group(group => {
      let writer = group.spawn(() => {
        started.release()
        store.save_if_newer({ ..first, revision: 2UL, })
      })
      started.acquire()
      @async.with_task_group(waiting => {
        let waiter = waiting.spawn(
          () => {
            started.release()
            store.drain_updates()
          },
          allow_failure=true,
        )
        started.acquire()
        waiter.cancel()
      })
      assert_true(store.update_metrics().draining)
      assert_eq(store.update_metrics().in_flight, 1UL)
      let blocked = Ok(store.save_if_newer(first)) catch { err => Err(err) }
      assert_true(blocked is Err(UpdatesDraining))
      held = false
      store.mutex.release()
      assert_true(writer.wait() is Applied)
    })
    assert_true(store.drain_updates(timeout_ms=0))
    assert_eq(store.current().revision, 2UL)
    assert_eq(store.update_metrics().cancelled, 0UL)
  })
}

///|
async test "concurrent close callers wait for every admitted save before reopening" {
  @async.with_timeout(10000, () => {
    with_checkpoint_directory(dir => {
      let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
      let next : PolicySnapshot = { revision: 2UL, payload: b"allow", }
      let store = CheckpointStore::initialize(
        dir,
        first,
        max_concurrent_updates=16,
      )
      defer store.close()
      let started = @async.Semaphore(16, initial_value=0)
      let closing = @async.Semaphore(2, initial_value=0)
      let close : async () -> Unit = () => {
        closing.release()
        store.close()
      }
      @async.with_task_group(group => {
        store.mutex.acquire()
        for _ in 0..<16 {
          ignore(
            group.spawn(() => {
              started.release()
              let update = store.save_if_newer(next)
              assert_true(update is Applied || update is AlreadyCurrent)
            }),
          )
        }
        for _ in 0..<16 {
          started.acquire()
        }
        let a = group.spawn(close)
        let b = group.spawn(close)
        closing.acquire()
        closing.acquire()
        let queued = store.update_metrics()
        let result = Ok(store.save_if_newer({ ..first, revision: 3UL, })) catch {
          err => Err(err)
        }
        store.mutex.release()
        assert_true(queued.draining)
        assert_eq(queued.queued, 16UL)
        assert_true(result is Err(UpdatesDraining))
        a.wait()
        b.wait()
        let done = store.update_metrics()
        assert_eq(done.in_flight, 0UL)
        assert_eq(done.queued, 0UL)
        assert_eq(done.applied, 1UL)
        assert_eq(done.current, 15UL)
        assert_eq(done.drain_rejected, 1UL)
        let reopened = CheckpointStore::open(
          dir,
          requirement=ExactIdentity(next.identity()),
        )
        reopened.close()
      })
    })
  })
}

///|
async test "cancelling the last queued writer wakes a drain waiter" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    let store = CheckpointStore::initialize(dir, first)
    defer store.close()
    store.mutex.acquire()
    defer store.mutex.release()
    let started = @async.Semaphore(1, initial_value=0)
    @async.with_task_group(group => {
      let writer = group.spawn(
        () => {
          started.release()
          store.save_if_newer({ ..first, revision: 2UL, })
        },
        allow_failure=true,
      )
      started.acquire()
      let waiter = group.spawn(() => {
        started.release()
        store.drain_updates(timeout_ms=5000)
      })
      started.acquire()
      writer.cancel()
      assert_true(waiter.wait())
    })
    let s = store.update_metrics()
    assert_eq(s.cancelled, 1UL)
    assert_eq(s.applied, 0UL)
    assert_eq(s.in_flight, 0UL)
    assert_eq(store.current().identity(), first.identity())
  })
}

///|
async test "an expired writer wakes the async server drain without installing its grant" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    CheckpointStore::initialize(dir, first).close()
    with_checkpoint_async_server(
      dir,
      data => {
        let decision = build_checkpoint_decision(data)
        @authz.AsyncService::new(_ => decision, allowed_headers=[], identity_headers=[])
      },
      live => {
        live.store.mutex.acquire()
        defer live.store.mutex.release()
        let started = @async.Semaphore(1, initial_value=0)
        @async.with_task_group(group => {
          let writer = group.spawn(() => {
            started.release()
            Ok(live.apply({ revision: 2UL, payload: b"allow", })) catch {
              err => Err(err)
            }
          })
          started.acquire()
          assert_true(live.drain_updates(timeout_ms=5000))
          assert_true(writer.wait() is Err(UpdateQueueTimeout(15)))
        })
        assert_eq(live.update_metrics().queue_timeout, 1UL)
        assert_eq(live.update_metrics().in_flight, 0UL)
        assert_eq(live.current_identity(), first.identity())
      },
      update_queue_timeout_ms=15,
    )
  })
}

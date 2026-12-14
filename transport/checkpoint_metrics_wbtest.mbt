///|
async test "two queued writers share a gauge and complete with one outcome each" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    let store = CheckpointStore::initialize(
      dir,
      first,
      write_policy=RequireBaseRevision,
    )
    defer store.close()
    let queued = @async.Semaphore(2, initial_value=0)
    let publish : async (UInt64) -> Unit = revision => {
      queued.release()
      let result = store.save_if_newer(
        { ..first, revision, },
        expected_revision=1UL,
      ) catch {
        BaseRevisionMismatch(1UL, _) => return
        err => raise err
      }
      assert_true(result is Applied)
    }
    store.mutex.acquire()
    @async.with_task_group(group => {
      let a = group.spawn(() => publish(2UL))
      let b = group.spawn(() => publish(3UL))
      queued.acquire()
      queued.acquire()
      let waiting = store.update_metrics()
      store.mutex.release()
      a.wait()
      b.wait()
      assert_eq(waiting.in_flight, 2UL)
      assert_eq(waiting.applied, 0UL)
    })
    let done = store.update_metrics()
    assert_eq(done.in_flight, 0UL)
    assert_eq(done.applied, 1UL)
    assert_eq(done.revision_mismatch, 1UL)
    assert_eq(done.cancelled, 0UL)
  })
}

///|
async test "application errors retain their type but never count as store conflicts" {
  with_checkpoint_directory(dir => {
    let initial : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    CheckpointStore::initialize(dir, initial).close()
    with_checkpoint_server(
      dir,
      data => {
        if data != b"deny" {
          raise ConflictingRevision(17UL)
        }
        @authz.Service::new(_ => Deny(403), allowed_headers=[], identity_headers=[])
      },
      live => {
        let result = Ok(
          live.apply({ revision: 2UL, payload: b"sensitive-reader", }),
        ) catch {
          err => Err(err)
        }
        assert_true(result is Err(ConflictingRevision(17UL)))
        let s = live.update_metrics()
        assert_eq(s.invalid_candidate, 1UL)
        assert_eq(s.conflict, 0UL)
        assert_eq(s.store_error, 0UL)
        let text = s.prometheus_text()
        assert_false(text.contains("sensitive-reader"))
        assert_false(text.contains(initial.identity().payload_sha256))
        assert_true(text.has_suffix("\n"))
      },
    )
  })
}

///|
async test "reopening changes the reported mode and starts an independent series" {
  with_checkpoint_directory(dir => {
    let initial : PolicySnapshot = { revision: 0UL, payload: b"deny", }
    let frozen = CheckpointStore::initialize(
      dir,
      initial,
      write_policy=ReadOnly,
    )
    assert_true(
      checkpoint_operation_fails(() => ignore(frozen.save_if_newer(initial))),
    )
    frozen.close()
    let writable = CheckpointStore::open(dir, write_policy=RequireBaseIdentity)
    defer writable.close()
    assert_true(
      checkpoint_operation_fails(() => ignore(writable.save_if_newer(initial))),
    )
    assert_true(frozen.update_metrics().write_policy is ReadOnly)
    assert_eq(frozen.update_metrics().read_only, 1UL)
    assert_eq(frozen.update_metrics().identity_required, 0UL)
    let s = writable.update_metrics()
    assert_true(s.write_policy is RequireBaseIdentity)
    assert_eq(s.read_only, 0UL)
    assert_eq(s.identity_required, 1UL)
  })
}

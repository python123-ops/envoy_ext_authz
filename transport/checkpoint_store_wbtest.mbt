///|
async fn with_checkpoint_directory(f : async (String) -> Unit) -> Unit {
  let dir = @fs.tmpdir(prefix="envoy-checkpoint")
  defer @fs.rmdir(dir, recursive=true)
  f(dir)
}

///|
async fn checkpoint_operation_fails(f : async () -> Unit) -> Bool {
  f() catch {
    _ => return true
  }
  false
}

///|
async test "new checkpoints require explicit initialization and a single writer" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 0UL, payload: b"initial", }
    let next : PolicySnapshot = {
      revision: 18446744073709551615UL,
      payload: b"latest",
    }
    assert_true(
      checkpoint_operation_fails(() => ignore(CheckpointStore::open(dir))),
    )
    let store = CheckpointStore::initialize(dir, first)
    defer store.close()
    assert_true(
      checkpoint_operation_fails(() => ignore(CheckpointStore::open(dir))),
    )
    assert_true(
      checkpoint_operation_fails(() => {
        ignore(CheckpointStore::initialize(dir, next))
      }),
    )
    assert_true(store.save_if_newer(next) is Applied)
    assert_true(
      store.save_if_newer({ ..next, payload: b"alternative", })
      is AlreadyCurrent,
    )
    assert_true(store.save_if_newer(first) is Stale)
    store.close()
    store.close()
    assert_true(
      checkpoint_operation_fails(() => ignore(store.save_if_newer(next))),
    )
    assert_true(
      checkpoint_operation_fails(() => {
        ignore(CheckpointStore::initialize(dir, first))
      }),
    )
    let reopened = CheckpointStore::open(dir)
    defer reopened.close()
    assert_eq(reopened.current().revision, next.revision)
    assert_eq(reopened.current().payload, next.payload)
  })
}

///|
async test "startup requirements only inspect verified committed bytes" {
  with_checkpoint_directory(dir => {
    let saved : PolicySnapshot = { revision: 5UL, payload: b"deny", }
    let pending : PolicySnapshot = { revision: 6UL, payload: b"allow", }
    CheckpointStore::initialize(dir, saved).close()
    @fs.write_file(dir + "/policy.pending", encode_checkpoint(pending))
    let rejected = try {
      CheckpointStore::open(dir, requirement=ExactIdentity(pending.identity())).close()
      false
    } catch {
      UnexpectedCheckpoint(5UL) => true
      err => raise err
    }
    assert_true(rejected)
    let encoded = encode_checkpoint(saved)
    let last = encoded.length() - 1
    let damaged = encoded[:last].to_owned() +
      Bytes::make(1, encoded[last] ^ b'\x01')
    @fs.write_file(dir + "/policy.snapshot", damaged)
    let corrupt = try {
      CheckpointStore::open(dir, requirement=MinimumRevision(6UL)).close()
      false
    } catch {
      InvalidSnapshotDigest => true
      err => raise err
    }
    assert_true(corrupt)
  })
}

///|
async test "interrupted pending files never become committed snapshots" {
  with_checkpoint_directory(dir => {
    let old : PolicySnapshot = { revision: 5UL, payload: b"kept", }
    let next : PolicySnapshot = { revision: 6UL, payload: b"next", }
    let pending = dir + "/policy.pending"
    @fs.write_file(pending, encode_checkpoint(next))
    assert_true(
      checkpoint_operation_fails(() => ignore(CheckpointStore::open(dir))),
    )
    let store = CheckpointStore::initialize(dir, old)
    store.close()
    @fs.write_file(pending, encode_checkpoint(next))
    let reopened = CheckpointStore::open(dir)
    defer reopened.close()
    assert_eq(reopened.current().payload, old.payload)
    assert_true(reopened.save_if_newer(next) is Applied)
    assert_false(@fs.exists(pending))
  })
}

///|
async test "invalid snapshots, failed writes, and nonregular files fail closed" {
  with_checkpoint_directory(dir => {
    let old : PolicySnapshot = { revision: 5UL, payload: b"kept", }
    let next : PolicySnapshot = { revision: 6UL, payload: b"next", }
    let store = CheckpointStore::initialize(dir, old)
    defer store.close()
    let pending = dir + "/policy.pending"
    let committed = dir + "/policy.snapshot"
    @fs.mkdir(pending)
    assert_true(
      checkpoint_operation_fails(() => ignore(store.save_if_newer(next))),
    )
    assert_eq(store.current().revision, old.revision)
    assert_eq(read_committed_checkpoint(committed).payload, old.payload)
    assert_true(@fs.kind(pending, follow_symlink=false) is Directory)
    @fs.rmdir(pending)
    assert_true(
      checkpoint_operation_fails(() => {
        ignore(
          store.save_if_newer({ ..next, payload: Bytes::make(65537, b'x'), }),
        )
      }),
    )
    assert_eq(read_committed_checkpoint(committed).payload, old.payload)
    store.close()
    for bad in [b"", b"bad", Bytes::make(checkpoint_max_file_bytes + 1, b'x')] {
      @fs.write_file(committed, bad)
      assert_true(
        checkpoint_operation_fails(() => ignore(CheckpointStore::open(dir))),
      )
      assert_true(
        checkpoint_operation_fails(() => {
          ignore(CheckpointStore::initialize(dir, next))
        }),
      )
    }
    @fs.remove(committed)
    @fs.mkdir(committed)
    assert_true(
      checkpoint_operation_fails(() => ignore(CheckpointStore::open(dir))),
    )
  })
}

///|
async test "symbolic links in reserved checkpointer paths are untouched" {
  if @async.platform is Windows {
    return
  }
  with_checkpoint_directory(dir => {
    let snapshot : PolicySnapshot = { revision: 1UL, payload: b"own", }
    let outside = dir + "/untouched"
    @fs.write_file(outside, b"preserve")
    for name in ["policy.lock", "policy.snapshot", "policy.pending"] {
      let path = dir + "/" + name
      @fs.symlink(target=outside, path)
      assert_true(
        checkpoint_operation_fails(() => {
          ignore(CheckpointStore::initialize(dir, snapshot))
        }),
      )
      assert_true(@fs.kind(path, follow_symlink=false) is SymLink)
      assert_eq(@fs.read_file(outside).binary(), b"preserve")
      @fs.remove(path)
    }
  })
}

///|
async test "concurrent saves and close agree with the last committed disk revision" {
  with_checkpoint_directory(dir => {
    let store = CheckpointStore::initialize(dir, {
      revision: 1UL,
      payload: b"start",
    })
    defer store.close()
    @async.with_task_group(group => {
      let newer = group.spawn(() => {
        store.save_if_newer({ revision: 9UL, payload: b"new", })
      })
      let older = group.spawn(() => {
        store.save_if_newer({ revision: 7UL, payload: b"older", })
      })
      assert_true(newer.wait() is Applied)
      ignore(older.wait())
    })
    assert_eq(store.current().revision, 9UL)
    let enter = @async.Semaphore(1, initial_value=0)
    @async.with_task_group(group => {
      let updating = group.spawn(
        () => {
          enter.release()
          store.save_if_newer({ revision: 10UL, payload: b"final", })
        },
        allow_failure=true,
      )
      enter.acquire()
      updating.cancel()
      store.close()
    })
    let reopened = CheckpointStore::open(dir)
    defer reopened.close()
    assert_true(
      reopened.current().revision == 9UL || reopened.current().revision == 10UL,
    )
    assert_eq(reopened.current().revision, store.current().revision)
    assert_eq(reopened.current().payload, store.current().payload)
  })
}

///|
async test "writers recheck checkpoint identity under the publication lock" {
  with_checkpoint_directory(dir => {
    let store = CheckpointStore::initialize(dir, {
      revision: 0UL,
      payload: b"empty",
    })
    defer store.close()
    let base = store.current().identity()
    let publish : async (UInt64) -> Bool = revision => {
      let result = store.save_if_newer(
        { revision, payload: b"empty", },
        expected_identity=base,
      ) catch {
        BaseIdentityMismatch(actual) => {
          assert_eq(actual, store.current().revision)
          return false
        }
        err => raise err
      }
      assert_true(result is Applied)
      true
    }
    @async.with_task_group(group => {
      let first = group.spawn(() => publish(1UL))
      let second = group.spawn(() => publish(2UL))
      let won = first.wait()
      assert_true(won != second.wait())
      let current = store.current()
      assert_eq(current.revision, if won { 1UL } else { 2UL })
      assert_eq(
        read_committed_checkpoint(dir + "/policy.snapshot").identity(),
        current.identity(),
      )
      let mismatch = try {
        ignore(
          store.save_if_newer(
            current,
            expected_identity=base,
            expected_revision=current.revision,
          ),
        )
        false
      } catch {
        BaseIdentityMismatch(_) => true
        err => raise err
      }
      assert_true(mismatch)
      assert_true(
        store.save_if_newer(current, expected_identity=current.identity())
        is AlreadyCurrent,
      )
    })
  })
}

///|
async test "concurrent updates from one base install only the winner even with different target revisions" {
  with_checkpoint_directory(dir => {
    let store = CheckpointStore::initialize(dir, {
      revision: 5UL,
      payload: b"initial",
    })
    defer store.close()
    let publish : async (UInt64, Bytes) -> Bool = (revision, payload) => {
      let result = store.save_if_newer(
        { revision, payload, },
        expected_revision=5UL,
      ) catch {
        BaseRevisionMismatch(5UL, actual) => {
          assert_eq(actual, store.current().revision)
          return false
        }
        err => raise err
      }
      assert_true(result is Applied)
      true
    }
    @async.with_task_group(group => {
      let a = group.spawn(() => publish(6UL, b"a"))
      let b = group.spawn(() => publish(7UL, b"b"))
      let won = a.wait()
      assert_true(won != b.wait())
      let committed = read_committed_checkpoint(dir + "/policy.snapshot")
      assert_eq(committed.revision, if won { 6UL } else { 7UL })
      assert_eq(committed.payload, if won { b"a" } else { b"b" })
    })
  })
}

///|
async test "strict concurrent writers at one revision agree on a single committed payload" {
  with_checkpoint_directory(dir => {
    let store = CheckpointStore::initialize(dir, {
      revision: 0UL,
      payload: b"initial",
    })
    defer store.close()
    let write : async (Bytes) -> Bool = payload => {
      let result = store.save_if_newer(
        { revision: 1UL, payload, },
        reject_conflicts=true,
      ) catch {
        ConflictingRevision(1UL) => return false
        err => raise err
      }
      assert_true(result is Applied)
      true
    }
    @async.with_task_group(group => {
      let a = group.spawn(() => write(b"a"))
      let b = group.spawn(() => write(b"b"))
      let won = a.wait()
      assert_true(won != b.wait())
      let expected = if won { b"a" } else { b"b" }
      assert_eq(store.current().payload, expected)
      assert_eq(
        read_committed_checkpoint(dir + "/policy.snapshot").payload,
        expected,
      )
      assert_true(
        store.save_if_newer(store.current(), reject_conflicts=true)
        is AlreadyCurrent,
      )
    })
  })
}

///|
async test "queued cancellation skips publication and callbacks observe only a committed revision" {
  with_checkpoint_directory(dir => {
    let store = CheckpointStore::initialize(
      dir,
      { revision: 2UL, payload: b"old", },
      max_concurrent_updates=1,
    )
    defer store.close()
    let next : PolicySnapshot = { revision: 3UL, payload: b"new", }
    let called : Array[UInt64] = []
    let prepare : () -> (() -> Unit) raise = () => {
      () => called.push(store.current().revision)
    }
    let queued = @async.Semaphore(1, initial_value=0)
    store.mutex.acquire()
    @async.with_task_group(group => {
      let writer = group.spawn(
        () => {
          queued.release()
          store.commit_if_newer(next, prepare)
        },
        allow_failure=true,
      )
      queued.acquire()
      assert_eq(store.update_metrics().in_flight, 1UL)
      writer.cancel()
      store.mutex.release()
    })
    assert_eq(store.current().revision, 2UL)
    assert_true(called.is_empty())
    assert_eq(read_committed_checkpoint(dir + "/policy.snapshot").revision, 2UL)
    assert_true(store.commit_if_newer(next, prepare) is Applied)
    assert_true(store.commit_if_newer(next, prepare) is AlreadyCurrent)
    assert_true(
      store.commit_if_newer({ ..next, revision: 0UL, }, prepare) is Stale,
    )
    assert_eq(called, [3UL])
    let metrics = store.update_metrics()
    assert_eq(metrics.in_flight, 0UL)
    assert_eq(metrics.cancelled, 1UL)
    assert_eq(metrics.peak_in_flight, 1UL)
    assert_eq(metrics.overloaded, 0UL)
    assert_eq(metrics.applied, 1UL)
    assert_eq(metrics.current, 1UL)
    assert_eq(metrics.stale, 1UL)
    assert_eq(metrics.store_error, 0UL)
  })
}

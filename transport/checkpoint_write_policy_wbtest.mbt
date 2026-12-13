///|
async test "revision policy protects every update and accepts a stronger identity" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"deny", }
    let second = { ..first, revision: 2UL, }
    let store = CheckpointStore::initialize(
      dir,
      first,
      write_policy=RequireBaseRevision,
    )
    defer store.close()
    for candidate in [{ ..first, revision: 0UL, }, first, second] {
      let missing = try {
        ignore(store.save_if_newer(candidate))
        false
      } catch {
        MissingBaseRevision => true
        err => raise err
      }
      assert_true(missing)
    }
    let conflict = try {
      ignore(
        store.save_if_newer(
          { ..first, payload: b"allow", },
          expected_revision=1UL,
          reject_conflicts=false,
        ),
      )
      false
    } catch {
      ConflictingRevision(1UL) => true
      err => raise err
    }
    assert_true(conflict)
    assert_true(
      store.save_if_newer(first, expected_revision=1UL) is AlreadyCurrent,
    )
    assert_true(
      store.save_if_newer(second, expected_identity=first.identity()) is Applied,
    )
    assert_true(store.save_if_newer(first, expected_revision=2UL) is Stale)
    assert_true(
      read_committed_checkpoint(dir + "/policy.snapshot").identity() ==
      second.identity(),
    )
  })
}

///|
async test "identity policy cannot be weakened by an unconditional or revision-only writer" {
  with_checkpoint_directory(dir => {
    let initial : PolicySnapshot = { revision: 1UL, payload: b"allow", }
    let store = CheckpointStore::initialize(
      dir,
      initial,
      write_policy=RequireBaseIdentity,
    )
    defer store.close()
    let revoke : PolicySnapshot = { revision: 2UL, payload: b"deny", }
    let grant : PolicySnapshot = { revision: 3UL, payload: b"allow", }
    let blind : async (UInt64?) -> Bool = expected_revision => {
      try {
        ignore(store.save_if_newer(grant, expected_revision?))
        false
      } catch {
        MissingBaseIdentity => true
        err => raise err
      }
    }
    @async.with_task_group(group => {
      let writer = group.spawn(() => {
        store.save_if_newer(revoke, expected_identity=initial.identity())
      })
      let unguarded = group.spawn(() => blind(None))
      let revision_only = group.spawn(() => blind(Some(2UL)))
      assert_true(writer.wait() is Applied)
      assert_true(unguarded.wait())
      assert_true(revision_only.wait())
    })
    assert_true(store.current().identity() == revoke.identity())
    assert_true(
      read_committed_checkpoint(dir + "/policy.snapshot").identity() ==
      revoke.identity(),
    )
  })
}

///|
async test "read-only store rejects even an exact base and never stages a file" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 0UL, payload: b"deny", }
    let store = CheckpointStore::initialize(dir, first, write_policy=ReadOnly)
    let next : PolicySnapshot = { revision: 1UL, payload: b"allow", }
    let blocked = try {
      ignore(store.save_if_newer(next, expected_identity=first.identity()))
      false
    } catch {
      ReadOnlyCheckpoint => true
      err => raise err
    }
    assert_true(blocked)
    assert_false(@fs.exists(dir + "/policy.pending"))
    store.close()
    let reopened = CheckpointStore::open(dir)
    defer reopened.close()
    assert_true(reopened.current().identity() == first.identity())
    assert_true(reopened.save_if_newer(next) is Applied)
  })
}

///|
async test "a service rejects missing identity before invoking its policy compiler" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 7UL, payload: b"deny", }
    let next : PolicySnapshot = { revision: 8UL, payload: b"allow", }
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
        let missing = try {
          ignore(live.apply(next, expected_revision=7UL))
          false
        } catch {
          MissingBaseIdentity => true
          err => raise err
        }
        assert_true(missing)
        assert_eq(builds, 1)
        assert_true(
          live.apply(next, expected_identity=first.identity()) is Applied,
        )
        assert_eq(builds, 2)
        assert_true(live.current_identity() == next.identity())
      },
      requirement=ExactIdentity(first.identity()),
      write_policy=RequireBaseIdentity,
    )
  })
}

///|
async test "read-only async server keeps serving its restored decision without rebuilding" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 7UL, payload: b"deny", }
    CheckpointStore::initialize(dir, first).close()
    let mut builds = 0
    with_checkpoint_async_server(
      dir,
      data => {
        builds += 1
        let decision = build_checkpoint_decision(data)
        @authz.AsyncService::new(_ => decision, allowed_headers=[], identity_headers=[])
      },
      live => {
        let blocked = try {
          ignore(
            live.apply(
              { revision: 8UL, payload: b"allow", },
              expected_identity=first.identity(),
            ),
          )
          false
        } catch {
          ReadOnlyCheckpoint => true
          err => raise err
        }
        assert_true(blocked)
        assert_eq(builds, 1)
        with_async_channel(live.server, (channel, _) => {
          assert_eq(
            channel.unary(check_path, request_prefix + b"a").one(),
            versioned_deny_reply,
          )
        })
      },
      write_policy=ReadOnly,
    )
  })
}

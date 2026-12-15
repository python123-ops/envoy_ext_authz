///|
test "a satisfied minimum stays ready above its target at the UInt64 boundary" {
  let snapshot : CheckpointReadinessSnapshot = {
    installed: 18446744073709551615UL,
    minimum: 18446744073709551614UL,
    exact_identity: None,
    ready: true,
    rejected_behind: 0UL,
    rejected_ahead: 0UL,
    rejected_digest_mismatch: 0UL,
  }
  assert_eq(snapshot.state(), TargetSatisfied)
  let text = snapshot.prometheus_text()
  assert_true(text.contains("mode=\"minimum\",state=\"ready\"} 1\n"))
  assert_true(text.contains("mode=\"minimum\",state=\"ahead\"} 0\n"))
  assert_false(text.contains("1844674407370955161"))
}

///|
test "exact readiness metrics never contain policy bytes, digests or revisions" {
  let policy : PolicySnapshot = {
    revision: 9007199254740993UL,
    payload: b"acme=alice",
  }
  let target = policy.identity()
  for
    (installed, ready, state) in [
      (policy.revision - 1UL, false, "behind"),
      (policy.revision, false, "digest_mismatch"),
      (policy.revision, true, "ready"),
      (policy.revision + 1UL, false, "ahead"),
    ] {
    let snapshot : CheckpointReadinessSnapshot = {
      installed,
      minimum: policy.revision,
      exact_identity: Some(target),
      ready,
      rejected_behind: 1UL,
      rejected_ahead: 2UL,
      rejected_digest_mismatch: 3UL,
    }
    let text = snapshot.prometheus_text()
    assert_true(text.contains("mode=\"exact\",reason=\"behind\"} 1\n"))
    assert_true(text.contains("mode=\"exact\",reason=\"ahead\"} 2\n"))
    assert_true(text.contains("mode=\"exact\",reason=\"digest_mismatch\"} 3\n"))
    for label in ["ready", "behind", "ahead", "digest_mismatch"] {
      let value = if label == state { 1 } else { 0 }
      assert_true(
        text.contains("mode=\"exact\",state=\"\{label}\"} \{value}\n"),
      )
    }
    assert_false(text.contains("alice"))
    assert_false(text.contains(target.payload_sha256))
    assert_false(text.contains("900719925474099"))
  }
}

///|
async test "rejections keep the reason at admission across consecutive unready states" {
  with_checkpoint_directory(dir => {
    let first : PolicySnapshot = { revision: 1UL, payload: b"allow", }
    let target : PolicySnapshot = { revision: 2UL, payload: b"deny", }
    CheckpointStore::initialize(dir, first).close()
    let mut calls = 0
    with_checkpoint_server(
      dir,
      data => {
        let decision = build_checkpoint_decision(data)
        @authz.Service::new(
          _ => {
            calls += 1
            decision
          },
          allowed_headers=[],
          identity_headers=[],
        )
      },
      live => {
        with_async_channel(live.server, (channel, _) => {
          let req = request_prefix + b"a"
          let blocked : async (Int32) -> Unit = count => {
            assert_health_state(channel, b"\x08\x02")
            for _ in 0..<count {
              assert_eq(channel.unary(check_path, req).grpc_status, 14)
            }
          }
          blocked(1)
          let before = live.revision_readiness().unwrap()
          assert_true(live.apply({ ..first, revision: 2UL, }) is Applied)
          blocked(2)
          assert_true(live.apply({ ..first, revision: 3UL, }) is Applied)
          blocked(3)
          live.advance_ready_identity({ ..target, revision: 4UL, }.identity())
          blocked(4)
          assert_eq(calls, 0)
          assert_true(live.apply({ ..target, revision: 4UL, }) is Applied)
          assert_eq(channel.unary(check_path, req).one(), versioned_deny_reply)
          assert_eq(calls, 1)
          let after = live.revision_readiness().unwrap()
          assert_true(after.ready)
          assert_eq(after.rejected_behind, 5UL)
          assert_eq(after.rejected_ahead, 3UL)
          assert_eq(after.rejected_digest_mismatch, 2UL)
          assert_eq(before.rejected_behind, 1UL)
          assert_eq(before.rejected_ahead, 0UL)
          assert_eq(before.rejected_digest_mismatch, 0UL)
          assert_eq(live.update_metrics().applied, 3UL)
        })
      },
      ready_at_identity=target.identity(),
    )
  })
}

///|
async test "checkpoint refusals belong to a server lifetime, not the restored file" {
  with_checkpoint_directory(dir => {
    let initial : PolicySnapshot = { revision: 7UL, payload: b"allow", }
    CheckpointStore::initialize(dir, initial).close()
    for _ in 0..<2 {
      with_checkpoint_async_server(
        dir,
        _ => {
          @authz.AsyncService::new(_ => Deny(403), allowed_headers=[], identity_headers=[])
        },
        live => {
          with_async_channel(live.server, (channel, _) => {
            assert_health_state(channel, b"\x08\x02")
            let snapshot = live.revision_readiness().unwrap()
            assert_eq(snapshot.rejected_behind, 0UL)
            let request = request_prefix + b"a"
            @async.with_task_group(group => {
              for _ in 0..<12 {
                group.spawn_bg(() => {
                  assert_eq(channel.unary(check_path, request).grpc_status, 14)
                })
              }
            })
            let observed = live.revision_readiness().unwrap()
            assert_eq(observed.rejected_behind, 12UL)
            assert_eq(observed.rejected_ahead, 0UL)
            assert_eq(observed.rejected_digest_mismatch, 0UL)
            assert_true(
              observed
              .prometheus_text()
              .contains("mode=\"minimum\",reason=\"behind\"} 12\n"),
            )
            assert_eq(snapshot.rejected_behind, 0UL)
          })
        },
        ready_at_revision=8UL,
      )
    }
  })
}

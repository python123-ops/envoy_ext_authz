///|
test "a satisfied minimum stays ready above its target at the UInt64 boundary" {
  let snapshot : CheckpointReadinessSnapshot = {
    installed: 18446744073709551615UL,
    minimum: 18446744073709551614UL,
    exact_identity: None,
    ready: true,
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
    }
    let text = snapshot.prometheus_text()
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

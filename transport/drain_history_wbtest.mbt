///|
test "terminal records are immutable across gaps, duplicates and stale writes" {
  let history = StaleDrainHistory::new(limit=2).unwrap()
  let done : StaleDrainOutcome = Finished({
    initial: 2,
    signalled: 1,
    remaining: 1,
  })
  let stopped : StaleDrainOutcome = Stopped({
    captured: 3,
    pending: 2,
    cancel_requested: Some(1),
  })
  assert_true(history.recent().is_empty())
  assert_false(history.record(0UL, revision=2UL, done))
  assert_true(history.record(2UL, revision=2UL, done))
  assert_true(history.record(9UL, revision=5UL, stopped))
  assert_false(history.record(9UL, revision=6UL, done))
  assert_false(history.record(3UL, revision=6UL, done))
  assert_eq(history.get(2UL), Some({ id: 2UL, revision: 2UL, outcome: done, }))
  assert_eq(history.get(3UL), None)
  let saved = history.recent()
  assert_eq(saved[0], { id: 9UL, revision: 5UL, outcome: stopped, })
  assert_eq(saved[1].id, 2UL)
  saved.clear()
  assert_eq(history.get(9UL).unwrap().outcome, stopped)
  assert_eq(history.recent().length(), 2)
}

///|
test "capacity one and the maximum ID never resurrect an expired record" {
  for limit in [-1, 0, 4097, 2147483647] {
    assert_true(StaleDrainHistory::new(limit~) is None)
  }
  let history = StaleDrainHistory::new(limit=1).unwrap()
  let max_id = 18446744073709551615UL
  let done : StaleDrainOutcome = Finished({
    initial: 0,
    signalled: 0,
    remaining: 0,
  })
  assert_true(history.record(1UL, revision=0UL, done))
  let original = history.recent()
  assert_true(history.record(max_id, revision=max_id, done))
  assert_false(history.record(1UL, revision=0UL, done))
  assert_false(history.record(max_id, revision=0UL, done))
  assert_eq(history.get(1UL), None)
  assert_eq(original[0].id, 1UL)
  assert_eq(history.get(max_id).unwrap().revision, max_id)
}

///|
test "wrapped report lookup agrees with the retained window at every position" {
  for limit in [2, 3, 7, 32, 4096] {
    let history = StaleDrainHistory::new(limit~).unwrap()
    for i in 1..<(limit * 3 + 4) {
      let id = i.to_uint64() * 3UL
      let result : StaleDrainOutcome = Finished({
        initial: i,
        signalled: 0,
        remaining: 0,
      })
      assert_true(history.record(id, revision=i.to_uint64(), result))
      assert_eq(history.get(id).unwrap().outcome, result)
      assert_eq(history.get(id - 1UL), None)
      if i > limit {
        assert_eq(history.get((i - limit).to_uint64() * 3UL), None)
      }
    }
    let records = history.recent()
    assert_eq(records.length(), limit)
    for i, entry in records {
      assert_eq(entry.id, (limit * 3 + 3 - i).to_uint64() * 3UL)
      assert_eq(history.get(entry.id), Some(entry))
    }
  }
}

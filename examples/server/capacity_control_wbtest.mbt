///|
async test "supervisor rejects malformed retirement deadlines and acknowledges an idle poll" {
  let input = @io.MemoryReader() <| writer => {
    writer.write(
      b"retire -1\nretire 01\nretire 2147483648\nretire 0\r\nretire\n",
    )
  }
  defer input.close()
  let replies : Array[String] = []
  supervise_capacity(
    input,
    @transport.Readiness::new(),
    @transport.PolicyCapacity::new(0),
    msg => replies.push(msg),
  )
  assert_eq(replies, [
    "rejected", "rejected", "rejected", "policy-drained", "policy-drained",
  ])
}

///|
test "capacity updates require canonical nonnegative Int32 and preserve the last valid limit" {
  let budget = @transport.PolicyCapacity::new(3)
  for
    field in [
      b"", b"-1", b"+1", b"01", b"1 ", b" 1", b"1_0", b"2147483648", b"\xff",
    ] {
    assert_eq(update_capacity(budget, field), "rejected")
    assert_eq(budget.snapshot().limit, 3)
  }
  assert_eq(update_capacity(budget, b"2147483647"), "applied 2147483647")
  assert_eq(budget.snapshot().limit, 2147483647)
  assert_eq(update_capacity(budget, b"0"), "applied 0")
  assert_eq(budget.snapshot().limit, 0)
}

///|
async test "supervisor applies complete lines in order and discards partial input at EOF" {
  let input = @io.MemoryReader() <| writer => {
    writer.write(b"lim")
    writer.write(
      b"it 2\r\nlimit\nlimit " + Bytes::make(2048, b'0') + b"1\nlimit 1",
    )
  }
  defer input.close()
  let budget = @transport.PolicyCapacity::new(3)
  let replies : Array[String] = []
  supervise_capacity(input, @transport.Readiness::new(), budget, msg => {
    replies.push(msg)
  })
  assert_eq(replies, ["applied 2", "rejected", "rejected"])
  assert_eq(budget.snapshot().limit, 2)
}

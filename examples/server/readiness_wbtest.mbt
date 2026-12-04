///|
async test "only complete ready lines enable service; EOF withdraws readiness" {
  let input = @io.MemoryReader() <| writer => {
    writer.write(b"rea")
    writer.write(b"dy\r\ndrain\nready\nready extra\nready\n")
    writer.write(b"ready")
  }
  defer input.close()
  let states : Array[Bool] = []
  read_commands(input, value => states.push(value), () => ())
  assert_true(states == [true, false, true, false, true, false])
}

///|
async test "only exact terminated retire commands permanently withdraw readiness" {
  let input = @io.MemoryReader() <| writer => {
    writer.write(b"retired\nretire\rjunk\nreti")
    writer.write(b"re\r\nretire\nretire")
  }
  defer input.close()
  let mut count = 0
  read_commands(input, _ => (), () => count += 1)
  assert_eq(count, 2)
}

///|
async test "control read failure withdraws readiness and propagates" {
  let input = @io.MemoryReader() <| _ => { fail("control pipe failed") }
  defer input.close()
  let mut ready = true
  let failed = try {
    read_commands(input, value => ready = value, () => ())
    false
  } catch {
    _ => true
  }
  assert_true(failed && !ready)
}

///|
test "readiness port accepts only integers within the TCP port range" {
  for (text, port) in [("1", 1), ("19004", 19004), ("65535", 65535)] {
    assert_eq(parse_readiness_port(text), port)
  }
  for text in ["", "0", "-1", "65536", "999999999999999", "ready"] {
    let invalid = try {
      ignore(parse_readiness_port(text))
      false
    } catch {
      _ => true
    }
    assert_true(invalid)
  }
}

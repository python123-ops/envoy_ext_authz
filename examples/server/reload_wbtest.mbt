///|
test "a reader snapshot accepts only unique tenants and known users" {
  for
    bad in [
      b"", b" ", b"other", b"=alice", b"Acme=alice", b"acme=", b"acme=mallory", b"acme=alice,acme=bob",
      b"acme=alice,", b"acme=alice,,other=bob", b"acme=alice=other", b"acme=alice\x00",
      b"acme=alice,other=\xff",
    ] {
    let rejected = try {
      ignore(compile_reader_service(bad[:]))
      false
    } catch {
      _ => true
    }
    assert_true(rejected)
  }
  ignore(compile_reader_service(b"empty"))
  ignore(compile_reader_service(b"acme=alice,other=bob"))
}

///|
async test "snapshot control handles CRLF, the byte limit and partial input at EOF" {
  let max_line = Bytes::make(max_snapshot_bytes - 6, b'a') + b"=alice"
  let input = @io.MemoryReader() <| writer => {
    writer.write(b"acme=ali")
    writer.write(b"ce,other=bob\r")
    writer.write(b"\nacme=alice,other=missing\n")
    writer.write(max_line + b"\r\n")
    writer.write(b"a" + max_line + b"\n")
    // A long discarded line must never turn its suffix into a new command.
    writer.write(Bytes::make(4096, b'a') + b"empty\nempty\nacme=bob")
  }
  defer input.close()
  let acks : Array[Bool] = []
  let installs_seen : Array[Int32] = []
  let mut installs = 0
  read_snapshots(input, _ => installs += 1, ok => {
    acks.push(ok)
    installs_seen.push(installs)
  })
  assert_eq(acks, [true, false, true, false, false, true])
  assert_eq(installs_seen, [1, 1, 2, 2, 2, 3])
}

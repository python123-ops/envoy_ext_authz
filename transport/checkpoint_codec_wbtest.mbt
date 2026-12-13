///|
// Python hashlib.sha256 and struct.pack(">QQ", 0x0123456789abcdef, 8).
let checkpoint_v1_fixture : Bytes = b"AUTHZCP\x01\x01\x23\x45\x67\x89\xab\xcd\xef\x00\x00\x00\x00\x00\x00\x00\x08\x00policy\xff" +
  b"\x66\xb6\x47\xe2\x3d\xa4\x33\x2a\xc5\xbf\xdf\xab\xfc\x29\x6f\x1d\xb0\x01\x1a\x6c\x66\xa7\x0c\xec\x26\xf6\x94\x69\x35\x6f\x92\xa0"

///|
test "a supplied identity requires exactly 64 lowercase hexadecimal digits" {
  let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  guard PolicyIdentity::from_sha256(18446744073709551615UL, digest) is Some(id) else {
    fail("valid digest rejected")
  }
  assert_eq(id.revision, 18446744073709551615UL)
  assert_eq(id.payload_sha256, digest)
  let prefix = digest[:63].to_owned()
  for
    invalid in [
      "",
      prefix,
      digest + "0",
      prefix + "F",
      prefix + "g",
      prefix + " ",
    ] {
    assert_true(PolicyIdentity::from_sha256(0UL, invalid) is None)
  }
}

///|
test "checkpoint identity hashes exact payload bytes independently of revision" {
  let snapshot : PolicySnapshot = {
    revision: 18446744073709551615UL,
    payload: b"\x00policy\xff",
  }
  let identity = snapshot.identity()
  assert_eq(identity.revision, 18446744073709551615UL)
  assert_eq(
    identity.payload_sha256,
    "25e3c67823cfe377c38b000659fd92f44888e32239b41d968c8cf544c7a2e726",
  )
  assert_eq(
    { ..snapshot, revision: 0UL, }.identity().payload_sha256,
    identity.payload_sha256,
  )
  assert_eq(
    { ..snapshot, payload: b"", }.identity().payload_sha256,
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  )
}

///|
test "v1 checkpoint matches an independent binary fixture in both directions" {
  let snapshot : PolicySnapshot = {
    revision: 0x0123456789abcdefUL,
    payload: b"\x00policy\xff",
  }
  assert_eq(encode_checkpoint(snapshot), checkpoint_v1_fixture)
  let restored = decode_checkpoint(checkpoint_v1_fixture)
  assert_eq(restored.revision, snapshot.revision)
  assert_eq(restored.payload, snapshot.payload)
}

///|
test "checkpoints accept empty payloads, UInt64 extremes and exactly 64 KiB" {
  let empty = b"AUTHZCP\x01" +
    Bytes::make(16, b'\x00') +
    b"\x55\x7a\x43\x6f\xf6\x55\xcb\x67\xb1\xe5\x7e\xe1\x0f\x73\x8d\x12\xeb\x0e\xa4\x91\xf8\x0b\x2a\xcf\xd1\x77\x5c\x2e\x1f\x71\x55\x01"
  assert_eq(encode_checkpoint({ revision: 0UL, payload: b"", }), empty)
  assert_eq(decode_checkpoint(empty).payload, b"")
  let snapshot : PolicySnapshot = {
    revision: 18_446_744_073_709_551_615UL,
    payload: Bytes::make(65_536, b'\xff'),
  }
  let encoded = encode_checkpoint(snapshot)
  assert_eq(encoded.length(), 65_592)
  let restored = decode_checkpoint(encoded)
  assert_eq(restored.revision, snapshot.revision)
  assert_eq(restored.payload, snapshot.payload)
  let oversized = Ok(
    encode_checkpoint({ ..snapshot, payload: snapshot.payload + b"x", }),
  ) catch {
    e => Err(e)
  }
  assert_true(oversized is Err(InvalidSnapshotSize))
}

///|
test "checkpoint validation detects single-bit changes, truncation and trailing bytes" {
  let fixture = checkpoint_v1_fixture
  for i in 0..<fixture.length() {
    let prefix = fixture[:i].to_owned()
    let truncated = Ok(decode_checkpoint(prefix)) catch { e => Err(e) }
    assert_true(truncated is Err(_))
    let changed = prefix +
      Bytes::make(1, fixture[i] ^ b'\x01') +
      fixture[i + 1:].to_owned()
    let corrupt = Ok(decode_checkpoint(changed)) catch { e => Err(e) }
    assert_true(corrupt is Err(_))
  }
  let trailing = Ok(decode_checkpoint(fixture + b"x")) catch { e => Err(e) }
  assert_true(trailing is Err(_))
}

///|
test "valid digests cannot override the checkpoint version or declared payload bounds" {
  let header = checkpoint_v1_fixture[:24].to_owned()
  let body = checkpoint_v1_fixture[:32].to_owned()
  let oversized = Bytes::make(65_537, b'x')
  for
    bad_body in [
      b"AUTHZCP\x02" + body[8:].to_owned(),
      b"AUTHZXX\x01" + body[8:].to_owned(),
      header[:16].to_owned() +
      b"\xff\xff\xff\xff\xff\xff\xff\xff" +
      body[24:].to_owned(),
      header[:16].to_owned() +
      b"\x00\x00\x00\x01\x00\x00\x00\x08" +
      body[24:].to_owned(),
      body[:31].to_owned(),
      body + b"x",
      header[:16].to_owned() + b"\x00\x00\x00\x00\x00\x01\x00\x01" + oversized,
    ] {
    let rehashed = bad_body + @sha2.hash(bad_body[:], kind=Sha256)
    let invalid = Ok(decode_checkpoint(rehashed)) catch { e => Err(e) }
    assert_true(invalid is Err(_))
  }
}

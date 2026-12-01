///|
fn ephemeral_key() -> @x509.PrivateKey raise {
  guard @env.rand(32) is Some(seed) else { fail("system entropy unavailable") }
  // RFC 8410 PKCS#8 Ed25519 envelope with a fresh seed for each test key.
  let prefix = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20"
  @x509.PrivateKey::read((prefix + seed)[:])
}

///|
fn cert_pem(key : @x509.PrivateKey, exts : @x509.Exts) -> Bytes raise {
  let now = (@env.now() / 1000).reinterpret_as_int64()
  let der = @x509.self_signed(
    key~,
    cn="tls-test",
    serial=b"\x01",
    not_before=now - 3600,
    not_after=now + 3600,
    exts={ ..exts, san: [Dns("tls-test")], },
  )
  @utf8.encode(@x509.pem_wrap(der[:]))
}

///|
fn config_error(chain : Bytes, key : Bytes, ca : Bytes) -> MutualTlsError raise {
  let _ = mutual_tls(chain, key, ca) catch { e => return e }
  fail("invalid TLS configuration accepted")
}

///|
test "mTLS configuration limits protocol and requires fresh client proof" {
  let key = ephemeral_key()
  let exts = @x509.Exts::empty()
  let leaf = cert_pem(key, { ..exts, eku: Some([@x509.eku_server_auth]), })
  let ca = cert_pem(ephemeral_key(), {
    ..exts,
    ca: true,
    eku: Some([@x509.eku_client_auth]),
    key_usage: Some({ bytes: b"\x04", unused: 2, }),
  })
  let second_ca = cert_pem(ephemeral_key(), { ..exts, ca: true, })
  let config = mutual_tls(leaf, @utf8.encode(key.pkcs8_pem()), ca + second_ca)
  assert_eq(config.versions, [@tls.Version::Tls13])
  assert_eq(config.alpn, ["h2"])
  assert_true(config.client_auth.mode is Required)
  assert_true(config.client_auth.policy.usage is Client)
  assert_false(config.client_auth.policy.anchor_leaf)
  assert_eq(config.client_auth.roots.unwrap().length(), 2)
  assert_false(config.tickets.is_on())
  assert_eq(config.early_limit, 0)
  assert_true(config.sessions is None)
  assert_true(config.psk.is_empty())
}

///|
test "mTLS rejects empty and malformed PEM without exposing key material" {
  let key = ephemeral_key()
  let key_pem = @utf8.encode(key.pkcs8_pem())
  let exts = @x509.Exts::empty()
  let leaf = cert_pem(key, exts)
  let ca = cert_pem(ephemeral_key(), { ..exts, ca: true, })
  let unclosed = b"-----BEGIN CERTIFICATE-----\nQQ==\n"
  for bad in [b"", b"\xff", key_pem, unclosed, leaf + unclosed] {
    assert_true(config_error(bad, key_pem, ca) is InvalidServerChain)
  }
  for bad in [b"", b"\xff", key_pem, unclosed, ca + unclosed] {
    assert_true(config_error(leaf, key_pem, bad) is InvalidClientCa)
  }
  let marker = "secret-marker-for-error-test"
  for
    bad in [
      b"",
      b"\xff",
      leaf,
      @utf8.encode("-----BEGIN PRIVATE KEY-----\n" + marker),
      @utf8.encode(
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\n" +
        marker +
        "\n-----END ENCRYPTED PRIVATE KEY-----",
      ),
    ] {
    let e = config_error(leaf, bad, ca)
    assert_true(e is InvalidPrivateKey)
    let message = @debug.to_string(e)
    assert_false(message.contains(marker))
    assert_false(message.contains("-----BEGIN"))
  }
  let other_key = @utf8.encode(ephemeral_key().pkcs8_pem())
  assert_true(config_error(leaf, other_key, ca) is InvalidServerCredentials)
}

///|
test "server and client CA roles honor constrained usages" {
  let key = ephemeral_key()
  let key_pem = @utf8.encode(key.pkcs8_pem())
  let exts = @x509.Exts::empty()
  let leaf = cert_pem(key, exts)
  let ca = cert_pem(key, { ..exts, ca: true, })
  let server_only = Some([@x509.eku_server_auth])
  let client_only = Some([@x509.eku_client_auth])
  let bad_leaf = cert_pem(key, { ..exts, eku: client_only, })
  let no_signing = cert_pem(key, {
    ..exts,
    key_usage: Some({ bytes: b"\x20", unused: 5, }),
  })
  for bad in [ca, bad_leaf, no_signing, leaf + bad_leaf] {
    assert_true(config_error(bad, key_pem, ca) is InvalidServerChain)
  }
  let server_ca = cert_pem(key, { ..exts, ca: true, eku: server_only, })
  let no_cert_sign = cert_pem(key, {
    ..exts,
    ca: true,
    key_usage: Some({ bytes: b"\x80", unused: 7, }),
  })
  for bad in [leaf, server_ca, no_cert_sign, ca + leaf] {
    assert_true(config_error(leaf, key_pem, bad) is InvalidClientCa)
  }
}

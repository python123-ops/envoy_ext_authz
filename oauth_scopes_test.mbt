///|
fn invalid_oauth_scope(value : String) -> Bool {
  ignore(@envoy_ext_authz.OAuthScopes::parse(value)) catch {
    InvalidSyntax => return true
  }
  false
}

///|
test "alternative scopes match complete tokens from either input representation" {
  let alternatives = @envoy_ext_authz.OAuthScopes::parse(
    "orders:audit orders:external-audit",
  )
  for
    grant in [
      "orders:audit", "orders:external-audit", "orders:read orders:audit",
    ] {
    assert_true(
      @envoy_ext_authz.OAuthScopes::parse(grant).contains_any(alternatives),
    )
  }
  let other = @envoy_ext_authz.OAuthScopes::from_tokens([
    "orders:*", "orders:Audit", "orders:auditor",
  ])
  assert_false(other.contains_any(alternatives))
  assert_false(alternatives.contains_any(other))
}

///|
test "array scope grants keep token boundaries and are independent of the caller's array" {
  let input = ["orders:read", "a,b", "a+b", "orders:read", "Orders:Audit"]
  let grant = @envoy_ext_authz.OAuthScopes::from_tokens(input)
  input[0] = "orders:write"
  let expected = @envoy_ext_authz.OAuthScopes::parse(
    "Orders:Audit a+b a,b orders:read",
  )
  assert_true(grant.contains_all(expected))
  assert_true(expected.contains_all(grant))
  assert_false(grant.contains("orders:write"))
  assert_false(grant.contains("orders:audit"))
}

///|
test "array scopes must be nonempty and every element must be one complete token" {
  let invalid : Array[Array[String]] = [
    [],
    [""],
    [" "],
    ["orders:read orders:audit"],
    ["orders:read", ""],
    ["orders:read", "orders\twrite"],
    ["é", "orders:read"],
    ["\"admin\""],
    ["x\\y"],
  ]
  for values in invalid {
    let result = Ok(@envoy_ext_authz.OAuthScopes::from_tokens(values)) catch {
      e => Err(e)
    }
    assert_true(result is Err(InvalidSyntax))
  }
}

///|
test "RFC 6749 single-token grammar across the ASCII range" {
  for code in 0..<128 {
    let token = code.to_char().unwrap().to_string()
    if code == 0x21 ||
      (0x23 <= code && code <= 0x5b) ||
      (0x5d <= code && code <= 0x7e) {
      assert_true(@envoy_ext_authz.OAuthScopes::parse(token).contains(token))
    } else {
      assert_true(invalid_oauth_scope(token))
    }
  }
}

///|
test "only one ASCII space may separate nonempty tokens" {
  for
    invalid in [
      "", " ", " read", "read ", "read  write", "read\twrite", "read\nwrite", "read\rwrite",
      "read\u0000write", "read\u007fwrite", "read\u00a0write", "read\u3000write",
      "é", "读", "🚦", "read \"quoted\"", "read\\write",
    ] {
    assert_true(invalid_oauth_scope(invalid))
  }
  let granted = @envoy_ext_authz.OAuthScopes::parse("read write")
  assert_true(granted.contains("read"))
  assert_true(granted.contains("write"))
  assert_false(granted.contains("read write"))
  assert_false(granted.contains(""))
}

///|
test "all required scopes must occur, regardless of order or repetitions" {
  let granted = @envoy_ext_authz.OAuthScopes::parse(
    "audit orders:read audit orders:list",
  )
  let reordered = @envoy_ext_authz.OAuthScopes::parse(
    "orders:list audit orders:read",
  )
  let subset = @envoy_ext_authz.OAuthScopes::parse(
    "orders:read audit orders:read",
  )
  let missing = @envoy_ext_authz.OAuthScopes::parse("orders:read orders:write")
  assert_true(granted.contains_all(reordered))
  assert_true(reordered.contains_all(granted))
  assert_true(granted.contains_all(subset))
  assert_false(subset.contains_all(granted))
  assert_false(granted.contains_all(missing))
}

///|
test "scope matching is literal and case sensitive" {
  let granted = @envoy_ext_authz.OAuthScopes::parse(
    "orders:Read orders:* a,b a+b %2F",
  )
  for literal in ["orders:Read", "orders:*", "a,b", "a+b", "%2F"] {
    assert_true(granted.contains(literal))
  }
  for
    missing in [
      "orders:read", "orders", "orders:Write", "Read", "*", "a", "b", "/",
    ] {
    assert_false(granted.contains(missing))
    assert_false(
      granted.contains_all(@envoy_ext_authz.OAuthScopes::parse(missing)),
    )
  }
}

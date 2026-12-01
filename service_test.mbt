///|
test "configuration rejects collisions and reserved header names" {
  for
    (incoming, identity) in [
      (["Authorization"], []),
      (["authorization", "authorization"], []),
      (["x-auth-user"], ["x-auth-user"]),
      ([], ["x-envoy-routing"]),
      ([], ["x-authenticated-"]),
    ] {
    let accepted = try {
      ignore(
        @envoy_ext_authz.Service::new(
          _ => Deny(403),
          allowed_headers=incoming,
          identity_headers=identity,
        ),
      )
      true
    } catch {
      _ => false
    }
    assert_false(accepted)
  }
}

///|
test "service captures header configuration at construction" {
  let inputs = ["authorization"]
  let identities = ["x-auth-user"]
  // CheckRequest with GET /a and the map entry authorization=t.
  let request = b"\x0a\x21\x22\x1f\x12\x1d\x12\x03GET\x22\x02/a\x1a\x12\x0a\x0dauthorization\x12\x01t"
  let service = @envoy_ext_authz.Service::new(
    req => {
      if req.headers.get("authorization") == Some("t") {
        Allow([("x-auth-user", "alice")])
      } else {
        Unavailable
      }
    },
    allowed_headers=inputs,
    identity_headers=identities,
  )
  inputs[0] = "another-input"
  identities[0] = "another-output"
  assert_true(service.check(request).length() > 0)
}

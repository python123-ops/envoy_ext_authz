///|
fn token_from_header(value : String) -> String? {
  let req : @envoy_ext_authz.Request = {
    http_method: "GET",
    path: "/",
    headers: { "authorization": value },
  }
  req.bearer_token()
}

///|
test "bearer token preserves its case, alphabet and optional padding" {
  for scheme in ["Bearer ", "bearer ", "BEARER    ", "bEaReR  "] {
    for token in ["a", "Az09-._~+/", "a=", "Aa===", "A+/b=="] {
      assert_eq(token_from_header(scheme + token), Some(token))
    }
  }
}

///|
test "bearer token requires one complete credential with ASCII separators" {
  for
    value in [
      "", "Bearer", "Bearer ", " Bearer x", "BearerX x", "Basic x", "Bearer\tx",
      "Bearer x ", "Bearer x y", "Bearer x\ty", "Bearer =", "Bearer x=y", "Bearer x,y",
      "Bearer é", "Bearer 🙂", "Bearer x\n", "Bearer x:",
    ] {
    assert_eq(token_from_header(value), None)
  }
  let req : @envoy_ext_authz.Request = {
    http_method: "GET",
    path: "/?access_token=query",
    headers: { "cookie": "access_token=cookie" },
  }
  assert_eq(req.bearer_token(), None)
}

///|
fn cookie_request(header : String) -> @envoy_ext_authz.Request {
  { http_method: "GET", path: "/", headers: { "cookie": header }, }
}

///|
test "cookie lookup preserves the exact value and matches one case-sensitive name" {
  let req = cookie_request(
    "theme=a;theme=b;\tsid=Aa+/=%2F; quoted=\"42\"; SID=other; empty=",
  )
  assert_eq(req.cookie("sid"), Some("Aa+/=%2F"))
  assert_eq(req.cookie("quoted"), Some("\"42\""))
  assert_eq(req.cookie("empty"), Some(""))
  assert_eq(req.cookie("SID"), Some("other"))
  assert_eq(req.cookie("theme"), None)
  for name in ["missing", "s", "", "si d", "sid="] {
    assert_eq(req.cookie(name), None)
  }
  let missing : @envoy_ext_authz.Request = {
    ..req,
    headers: { "authorization": "sid=42" },
  }
  assert_eq(missing.cookie("sid"), None)
}

///|
test "malformed cookie pairs invalidate the whole selected header" {
  for
    value in [
      "sid=one; sid=one", "sid=; sid=two", "missing; sid=one", "sid=one; missing",
      "sid=one;", "sid=one;;theme=a", "sid=one; =value", "sid=one; bad name=value",
      "sid =one", "sid= one", "sid=one, theme=a", "sid=\"unclosed", "sid=x\"", "sid=\"a b\"",
      "sid=\"a;b\"", "sid=\"a\\b\"", "sid=\"a\"tail", "sid=é",
    ] {
    assert_eq(cookie_request(value).cookie("sid"), None)
  }
}

///|
test "cookie values accept only RFC 6265 octets inside or outside quotes" {
  for i in 0..<128 {
    let s = i.to_char().unwrap().to_string()
    let valid = i == 0x21 ||
      (0x23 <= i && i <= 0x2b) ||
      (0x2d <= i && i <= 0x3a) ||
      (0x3c <= i && i <= 0x5b) ||
      (0x5d <= i && i <= 0x7e)
    for value in [s, "\"" + s + "\""] {
      assert_eq(
        cookie_request("sid=" + value).cookie("sid"),
        if valid {
          Some(value)
        } else {
          None
        },
      )
    }
  }
}

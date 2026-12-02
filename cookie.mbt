///|
fn valid_cookie_value(value : StringView) -> Bool {
  let content = if value.strip_prefix("\"") is Some(quoted) {
    guard quoted.strip_suffix("\"") is Some(inner) else { return false }
    inner
  } else {
    value
  }
  content
  .iter()
  .all(c => c >= '!' && c <= '~' && !(c is ('"' | ',' | ';' | '\\')))
}

///|
/// Read one case-sensitive name from a selected Cookie header. Preserve the
/// exact value, including quotes and percent escapes. A malformed field or
/// multiple occurrences of the requested name return None.
pub fn Request::cookie(self : Request, name : String) -> String? {
  guard self.headers.get("cookie") is Some(header) && http_token(name) else {
    return None
  }
  let mut found : StringView? = None
  for part in header.split(";") {
    guard part.trim_start(chars=" \t").split_once("=") is Some((key, value)) &&
      http_token(key) &&
      valid_cookie_value(value) else {
      return None
    }
    if key == name[:] {
      guard found is None else { return None }
      found = Some(value)
    }
  }
  found.map(value => value.to_owned())
}

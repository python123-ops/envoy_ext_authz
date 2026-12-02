///|
/// Extract the RFC 6750 token from a selected Authorization header.
/// The policy must verify the returned token before using it as a credential.
pub fn Request::bearer_token(self : Request) -> String? {
  guard self.headers.get("authorization") is Some(value) &&
    value.get_char(6) == Some(' ') &&
    value[:6].equal_ignore_ascii_case("Bearer") else {
    return None
  }
  let mut start = 7
  while value.get_char(start) == Some(' ') {
    start += 1
  }
  let mut end = start
  while value.get_char(end) is Some(c) &&
        (
          c.is_ascii_alphabetic() ||
          c.is_ascii_digit() ||
          c is ('-' | '.' | '_' | '~' | '+' | '/')
        ) {
    end += 1
  }
  guard end > start else { return None }
  while value.get_char(end) == Some('=') {
    end += 1
  }
  guard end == value.length() else { return None }
  Some(value[start:].to_owned())
}

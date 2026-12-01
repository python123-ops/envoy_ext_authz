///|
/// A scope string did not match the grammar in RFC 6749 section 3.3.
#derive(Debug)
pub suberror OAuthScopeError {
  InvalidSyntax
}

///|
/// A set of case-sensitive OAuth scope tokens.
pub struct OAuthScopes {
  priv tokens : Map[String, Unit]
}

///|
/// Parse one or more tokens separated by single ASCII spaces.
pub fn OAuthScopes::parse(value : String) -> OAuthScopes raise OAuthScopeError {
  let tokens : Map[String, Unit] = Map([])
  for token in value.split(" ") {
    guard !token.is_empty() &&
      token.iter().all(c => c >= '!' && c <= '~' && c != '"' && c != '\\') else {
      raise InvalidSyntax
    }
    tokens[token.to_owned()] = ()
  }
  { tokens, }
}

///|
/// Return whether the complete token occurs in the set.
pub fn OAuthScopes::contains(self : OAuthScopes, token : String) -> Bool {
  self.tokens.contains(token)
}

///|
/// Return whether every required token occurs in this set.
pub fn OAuthScopes::contains_all(
  self : OAuthScopes,
  required : OAuthScopes,
) -> Bool {
  required.tokens.keys().all(token => self.contains(token))
}

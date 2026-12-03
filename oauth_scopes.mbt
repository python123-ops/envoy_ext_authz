///|
/// The grant was empty or contained an invalid RFC 6749 scope token.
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
  parse_scope_tokens(value.split(" "))
}

///|
/// Construct a grant from a nonempty array of individual scope tokens.
/// Each element must be one complete token. Repeated tokens are accepted.
pub fn OAuthScopes::from_tokens(
  values : Array[String],
) -> OAuthScopes raise OAuthScopeError {
  parse_scope_tokens(values.iter().map(value => value[:]))
}

///|
fn parse_scope_tokens(
  values : Iter[StringView],
) -> OAuthScopes raise OAuthScopeError {
  let tokens : Map[String, Unit] = Map([])
  for token in values {
    guard !token.is_empty() &&
      token.iter().all(c => c >= '!' && c <= '~' && c != '"' && c != '\\') else {
      raise InvalidSyntax
    }
    tokens[token.to_owned()] = ()
  }
  guard !tokens.is_empty() else { raise InvalidSyntax }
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

///|
/// Return whether any complete, case-sensitive candidate token is granted.
pub fn OAuthScopes::contains_any(
  self : OAuthScopes,
  candidates : OAuthScopes,
) -> Bool {
  candidates.tokens.keys().any(token => self.contains(token))
}

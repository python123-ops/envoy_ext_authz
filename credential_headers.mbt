///|
/// Errors raised when configuring credentials to remove from an allowed request.
#derive(Debug)
pub suberror CredentialHeaderError {
  InvalidHeaderName
  IdentityHeaderConflict
  TooManyCustomHeaders
}

///|
let no_credential_headers : Array[String] = []

///|
fn custom_credential_header(name : String) -> Bool {
  name.has_prefix("x-") &&
  (name.has_suffix("-token") || name.has_suffix("-api-key")) &&
  config_header_name(name) &&
  !name.contains("--") &&
  !name.has_prefix("x-envoy-") &&
  !name.has_prefix("x-forwarded-")
}

///|
fn ServiceConfig::without_upstream_authorization(
  self : ServiceConfig,
) -> ServiceConfig {
  if self.credential_headers.contains("authorization") {
    return self
  }
  { ..self, credential_headers: self.credential_headers + ["authorization"], }
}

///|
fn ServiceConfig::without_upstream_credentials(
  self : ServiceConfig,
  headers : Array[String],
) -> ServiceConfig raise CredentialHeaderError {
  if headers.is_empty() {
    return self
  }
  let selected = self.credential_headers.copy()
  let mut custom_count = selected.iter().count_if(name => name.has_prefix("x-"))
  for name in headers {
    if self.identity_headers.contains(name) {
      raise IdentityHeaderConflict
    }
    if selected.contains(name) {
      continue
    }
    if !(name is ("authorization" | "cookie" | "api-key")) {
      guard custom_credential_header(name) else { raise InvalidHeaderName }
      guard custom_count < 16 else { raise TooManyCustomHeaders }
      custom_count += 1
    }
    selected.push(name)
  }
  { ..self, credential_headers: selected, }
}

///|
/// Remove the named credentials before forwarding allowed requests upstream.
/// Accepts authorization, cookie, api-key, and up to 16 distinct lowercase x- headers
/// ending in -token or -api-key. Custom names use hyphen-separated ASCII
/// alphanumeric segments and have a 128-character limit. Envoy's x-envoy- and
/// x-forwarded- prefixes and declared identity headers are reserved.
/// Repeated calls preserve the first-seen order. The policy can still read
/// any credential selected in allowed_headers.
pub fn Service::without_upstream_credentials(
  self : Service,
  headers : Array[String],
) -> Service raise CredentialHeaderError {
  { ..self, config: self.config.without_upstream_credentials(headers), }
}

///|
/// Remove credentials on allowed upstream requests using the same selection
/// and ordering rules as Service::without_upstream_credentials.
pub fn AsyncService::without_upstream_credentials(
  self : AsyncService,
  headers : Array[String],
) -> AsyncService raise CredentialHeaderError {
  { ..self, config: self.config.without_upstream_credentials(headers), }
}

///|
fn ServiceConfig::with_consumed_credentials(
  self : ServiceConfig,
  headers : Array[String],
) -> ServiceConfig raise CredentialHeaderError {
  let config = self.without_upstream_credentials(headers)
  let visible = self.allowed_headers.copy()
  for name in headers {
    if !visible.contains(name) {
      visible.push(name)
    }
  }
  { ..config, allowed_headers: visible, }
}

///|
/// Expose these credential headers to the policy and remove them on allow.
/// Uses the same names, limits and conflict checks as without_upstream_credentials.
pub fn Service::with_consumed_credentials(
  self : Service,
  headers : Array[String],
) -> Service raise CredentialHeaderError {
  { ..self, config: self.config.with_consumed_credentials(headers), }
}

///|
/// Expose and remove credentials as in Service::with_consumed_credentials.
pub fn AsyncService::with_consumed_credentials(
  self : AsyncService,
  headers : Array[String],
) -> AsyncService raise CredentialHeaderError {
  { ..self, config: self.config.with_consumed_credentials(headers), }
}

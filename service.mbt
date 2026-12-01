///|
/// HTTP metadata delivered by Envoy. Header names are lowercase. Only entries
/// explicitly selected by the service owner are exposed to the policy.
pub(all) struct Request {
  http_method : String
  path : String
  headers : Map[String, String]
}

///|
/// Attributes reported by the Envoy that sent the CheckRequest.
/// `source_principal` is the downstream identity from AttributeContext.source.
/// `route_context` contains the route context keys selected by the service.
pub(all) struct PolicyAttributes {
  source_principal : String?
  route_context : Map[String, String]
}

///|
/// Allow supplies authoritative identity headers. Deny accepts 401 or 403.
/// Unavailable signals an operational failure to the gateway.
pub(all) enum Decision {
  Allow(Array[(String, String)])
  Deny(Int32)
  Unavailable
}

///|
#derive(Debug)
pub(all) suberror CheckError {
  InvalidRequest
  InvalidDecision
  PolicyUnavailable
  RequestTooLarge
}

///|
#derive(Debug)
pub suberror ConfigurationError {
  InvalidHeader(String)
}

///|
#derive(Debug)
pub suberror RouteConfigurationError {
  InvalidHeaderConfiguration(ConfigurationError)
  InvalidContextKey(String)
}

///|
#derive(Debug)
pub suberror BearerRealmError {
  InvalidLength
  InvalidCharacter
}

///|
pub struct Service {
  priv policy : (Request, PolicyAttributes) -> Decision
  priv config : ServiceConfig
}

///|
/// An authorization service whose policy can suspend for I/O.
pub struct AsyncService {
  priv policy : async (Request, PolicyAttributes) -> Decision
  priv config : ServiceConfig
}

///|
priv struct ServiceConfig {
  allowed_headers : Array[String]
  identity_headers : Array[String]
  allowed_context_keys : Array[String]
  read_source_principal : Bool
  bearer_challenge : String?
  remove_authorization : Bool
}

///|
fn config_header_name(name : String) -> Bool {
  if name.is_empty() || name.length() > 128 {
    return false
  }
  for c in name {
    match c {
      'a'..<='z' | '0'..<='9' | '-' => ()
      _ => return false
    }
  }
  true
}

///|
fn ServiceConfig::new(
  allowed_headers : Array[String],
  identity_headers : Array[String],
) -> ServiceConfig raise ConfigurationError {
  let seen : Map[String, Bool] = Map([])
  for name in allowed_headers {
    guard config_header_name(name) && !seen.contains(name) else {
      raise InvalidHeader(name)
    }
    seen[name] = true
  }
  for name in identity_headers {
    guard config_header_name(name) &&
      (
        (name.has_prefix("x-auth-") && name.length() > 7) ||
        (name.has_prefix("x-authenticated-") && name.length() > 16)
      ) &&
      !seen.contains(name) else {
      raise InvalidHeader(name)
    }
    seen[name] = true
  }
  {
    allowed_headers: allowed_headers.copy(),
    identity_headers: identity_headers.copy(),
    allowed_context_keys: [],
    read_source_principal: false,
    bearer_challenge: None,
    remove_authorization: false,
  }
}

///|
fn ServiceConfig::with_context(
  allowed_headers : Array[String],
  identity_headers : Array[String],
  allowed_context_keys : Array[String],
  read_source_principal~ : Bool = false,
) -> ServiceConfig raise RouteConfigurationError {
  let config = ServiceConfig::new(allowed_headers, identity_headers) catch {
    error => raise InvalidHeaderConfiguration(error)
  }
  let context_keys : Map[String, Bool] = Map([])
  for key in allowed_context_keys {
    guard !key.is_empty() && !context_keys.contains(key) else {
      raise InvalidContextKey(key)
    }
    context_keys[key] = true
  }
  {
    ..config,
    allowed_context_keys: allowed_context_keys.copy(),
    read_source_principal,
  }
}

///|
fn ServiceConfig::request(
  self : ServiceConfig,
  data : Bytes,
) -> (Request, PolicyAttributes) raise CheckError {
  guard data.length() <= 65536 else { raise RequestTooLarge }
  let (request, route_context, source_principal) = decode_request_attributes(
    data,
    self.allowed_headers,
    self.allowed_context_keys,
    self.read_source_principal,
  ) catch {
    _ => raise InvalidRequest
  }
  (request, { source_principal, route_context, })
}

///|
fn ServiceConfig::with_bearer_challenge(
  self : ServiceConfig,
  realm : String,
) -> ServiceConfig raise BearerRealmError {
  guard !realm.is_empty() && realm.length() <= 128 else { raise InvalidLength }
  let value = StringBuilder()
  value.write_string("Bearer realm=\"")
  for c in realm {
    guard c >= ' ' && c <= '~' else { raise InvalidCharacter }
    if c == '"' || c == '\\' {
      value.write_char('\\')
    }
    value.write_char(c)
  }
  value.write_char('"')
  { ..self, bearer_challenge: Some(value.to_string()), }
}

///|
fn ServiceConfig::response(
  self : ServiceConfig,
  decision : Decision,
) -> Bytes raise CheckError {
  if decision is Unavailable {
    raise PolicyUnavailable
  }
  encode_response(
    decision,
    self.identity_headers,
    bearer_challenge?=self.bearer_challenge,
    remove_authorization=self.remove_authorization,
  ) catch {
    _ => raise InvalidDecision
  }
}

///|
/// Declare the incoming headers the policy reads and the identity headers it owns.
pub fn Service::new(
  policy : (Request) -> Decision,
  allowed_headers~ : Array[String],
  identity_headers~ : Array[String],
) -> Service raise ConfigurationError {
  {
    policy: (req, _) => policy(req),
    config: ServiceConfig::new(allowed_headers, identity_headers),
  }
}

///|
/// Pass the selected Envoy route context extensions to the policy in a
/// separate map. Keys are case-sensitive and match exactly. An absent key
/// has no map entry. The service takes a copy of all three configuration lists.
pub fn Service::with_context(
  policy : (Request, Map[String, String]) -> Decision,
  allowed_context_keys~ : Array[String],
  allowed_headers~ : Array[String],
  identity_headers~ : Array[String],
) -> Service raise RouteConfigurationError {
  {
    policy: (request, attributes) => policy(request, attributes.route_context),
    config: ServiceConfig::with_context(
      allowed_headers, identity_headers, allowed_context_keys,
    ),
  }
}

///|
/// Pass Envoy's downstream source principal and selected route context to the
/// policy. An absent principal is None. Route keys match exactly and default
/// to an empty selection. Incoming HTTP headers remain on the Request.
pub fn Service::with_attributes(
  policy : (Request, PolicyAttributes) -> Decision,
  allowed_headers~ : Array[String],
  identity_headers~ : Array[String],
  allowed_context_keys~ : Array[String] = [],
) -> Service raise RouteConfigurationError {
  {
    policy,
    config: ServiceConfig::with_context(
      allowed_headers,
      identity_headers,
      allowed_context_keys,
      read_source_principal=true,
    ),
  }
}

///|
/// Evaluate the serialized Envoy v3 CheckRequest.
pub fn Service::check(self : Service, data : Bytes) -> Bytes raise CheckError {
  let (request, attributes) = self.config.request(data)
  self.config.response((self.policy)(request, attributes))
}

///|
/// Return a service that adds a Bearer challenge to 401 denials. The realm
/// accepts 1–128 printable ASCII characters, with quotes and backslashes
/// escaped for the WWW-Authenticate header. A later call replaces the realm.
pub fn Service::with_bearer_challenge(
  self : Service,
  realm : String,
) -> Service raise BearerRealmError {
  { ..self, config: self.config.with_bearer_challenge(realm), }
}

///|
/// Return a service that tells Envoy to remove Authorization before forwarding
/// an allowed request upstream. The policy can still read allowlisted headers.
pub fn Service::without_upstream_authorization(self : Service) -> Service {
  { ..self, config: { ..self.config, remove_authorization: true, }, }
}

///|
/// Apply the same header configuration to a policy that can await a backend.
pub fn AsyncService::new(
  policy : async (Request) -> Decision,
  allowed_headers~ : Array[String],
  identity_headers~ : Array[String],
) -> AsyncService raise ConfigurationError {
  {
    policy: (req, _) => policy(req),
    config: ServiceConfig::new(allowed_headers, identity_headers),
  }
}

///|
/// Await a policy with the selected route context extensions. The exact-key
/// matching and configuration snapshot follow Service::with_context.
pub fn AsyncService::with_context(
  policy : async (Request, Map[String, String]) -> Decision,
  allowed_context_keys~ : Array[String],
  allowed_headers~ : Array[String],
  identity_headers~ : Array[String],
) -> AsyncService raise RouteConfigurationError {
  {
    policy: (request, attributes) => policy(request, attributes.route_context),
    config: ServiceConfig::with_context(
      allowed_headers, identity_headers, allowed_context_keys,
    ),
  }
}

///|
/// Await a policy with the downstream source principal and selected route
/// context. Attribute selection follows Service::with_attributes.
pub fn AsyncService::with_attributes(
  policy : async (Request, PolicyAttributes) -> Decision,
  allowed_headers~ : Array[String],
  identity_headers~ : Array[String],
  allowed_context_keys~ : Array[String] = [],
) -> AsyncService raise RouteConfigurationError {
  {
    policy,
    config: ServiceConfig::with_context(
      allowed_headers,
      identity_headers,
      allowed_context_keys,
      read_source_principal=true,
    ),
  }
}

///|
/// Await the policy in the caller's task. Backend errors become PolicyUnavailable.
/// Structured cancellation propagates through the suspended callback.
pub async fn AsyncService::check(
  self : AsyncService,
  data : Bytes,
) -> Bytes raise CheckError {
  let (request, attributes) = self.config.request(data)
  let decision = (self.policy)(request, attributes) catch {
    _ => raise PolicyUnavailable
  }
  self.config.response(decision)
}

///|
/// Return an async service with the supplied quoted Bearer realm on 401 denials.
/// The realm follows the validation and escaping rules of Service::with_bearer_challenge.
pub fn AsyncService::with_bearer_challenge(
  self : AsyncService,
  realm : String,
) -> AsyncService raise BearerRealmError {
  { ..self, config: self.config.with_bearer_challenge(realm), }
}

///|
/// Return an async service that removes Authorization from allowed upstream
/// requests after the policy has evaluated the incoming headers.
pub fn AsyncService::without_upstream_authorization(
  self : AsyncService,
) -> AsyncService {
  { ..self, config: { ..self.config, remove_authorization: true, }, }
}

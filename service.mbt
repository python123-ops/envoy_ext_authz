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
pub suberror JwtConfigurationError {
  InvalidRouteConfiguration(RouteConfigurationError)
  InvalidPayloadKey
  EmptyClaimSelection
  InvalidClaimName(String)
}

///|
#derive(Debug)
pub suberror BearerRealmError {
  InvalidLength
  InvalidCharacter
}

///|
pub struct Service {
  priv policy : Policy[
    (Request, PolicyAttributes) -> Decision,
    (Request, PolicyAttributes, JwtFields) -> Decision,
  ]
  priv config : ServiceConfig
}

///|
/// An authorization service whose policy can suspend for I/O.
pub struct AsyncService {
  priv policy : Policy[
    async (Request, PolicyAttributes) -> Decision,
    async (Request, PolicyAttributes, JwtFields) -> Decision,
  ]
  priv config : ServiceConfig
}

///|
priv enum Policy[Basic, Jwt] {
  Standard(Basic)
  WithJwt(JwtSelection, Jwt)
}

///|
priv struct JwtSelection {
  payload_key : String
  fields : Map[String, JwtClaimKind]
}

///|
priv enum JwtClaimKind {
  StringClaim
  StringListClaim
  BoolClaim
  NumberClaim
}

///|
priv struct ServiceConfig {
  allowed_headers : Array[String]
  identity_headers : Array[String]
  allowed_context_keys : Array[String]
  read_source_principal : Bool
  bearer_challenge : String?
  denial_no_store : Bool
  unauthorized_problem : Bytes?
  forbidden_problem : Bytes?
  credential_headers : Array[String]
  metrics : CheckMetrics?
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
    denial_no_store: false,
    unauthorized_problem: None,
    forbidden_problem: None,
    credential_headers: no_credential_headers,
    metrics: None,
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
fn jwt_configuration(
  payload_key : String,
  string_claims : Array[String],
  string_list_claims : Array[String],
  bool_claims : Array[String],
  number_claims : Array[String],
  allowed_headers : Array[String],
  identity_headers : Array[String],
  allowed_context_keys : Array[String],
) -> (ServiceConfig, JwtSelection) raise JwtConfigurationError {
  guard !payload_key.is_empty() else { raise InvalidPayloadKey }
  let fields : Map[String, JwtClaimKind] = Map([])
  for
    (names, kind) in [
      (string_claims, StringClaim),
      (string_list_claims, StringListClaim),
      (bool_claims, BoolClaim),
      (number_claims, NumberClaim),
    ] {
    for name in names {
      guard !name.is_empty() && !fields.contains(name) else {
        raise InvalidClaimName(name)
      }
      fields[name] = kind
    }
  }
  guard !fields.is_empty() else { raise EmptyClaimSelection }
  let config = ServiceConfig::with_context(
    allowed_headers,
    identity_headers,
    allowed_context_keys,
    read_source_principal=true,
  ) catch {
    error => raise InvalidRouteConfiguration(error)
  }
  (config, { payload_key, fields, })
}

///|
fn JwtSelection::decode(
  self : JwtSelection,
  data : Bytes,
) -> JwtFields raise CheckError {
  decode_jwt_fields(data, self.payload_key, self.fields) catch {
    _ => raise InvalidRequest
  }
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
  let denial_problem = match decision {
    Unavailable => raise PolicyUnavailable
    Deny(401) => self.unauthorized_problem
    Deny(403) => self.forbidden_problem
    Allow(_) | Deny(_) => None
  }
  encode_response(
    decision,
    self.identity_headers,
    bearer_challenge?=self.bearer_challenge,
    denial_no_store=self.denial_no_store,
    denial_problem?,
    credential_headers=self.credential_headers,
  ) catch {
    _ => raise InvalidDecision
  }
}

///|
fn CheckError::outcome(self : CheckError) -> CheckOutcome {
  match self {
    InvalidRequest => CheckInvalidRequest
    RequestTooLarge => CheckRequestTooLarge
    InvalidDecision => CheckInvalidDecision
    PolicyUnavailable => CheckPolicyUnavailable
  }
}

///|
fn ServiceConfig::measured_response(
  self : ServiceConfig,
  decision : Decision,
) -> (Bytes, CheckOutcome) raise CheckError {
  let bytes = self.response(decision)
  let outcome = match decision {
    Allow(_) => CheckAllowed
    Deny(401) => CheckUnauthenticated
    Deny(403) => CheckForbidden
    Deny(_) => CheckInvalidDecision
    Unavailable => CheckPolicyUnavailable
  }
  (bytes, outcome)
}

///|
fn CheckMetrics::finish_check(
  self : CheckMetrics,
  result : Result[(Bytes, CheckOutcome), CheckError],
) -> Bytes raise CheckError {
  match result {
    Ok((bytes, outcome)) => {
      self.finish(outcome)
      bytes
    }
    Err(error) => {
      self.finish(error.outcome())
      raise error
    }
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
    policy: Standard((req, _) => policy(req)),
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
    policy: Standard((request, attributes) => {
      policy(request, attributes.route_context)
    }),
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
    policy: Standard(policy),
    config: ServiceConfig::with_context(
      allowed_headers,
      identity_headers,
      allowed_context_keys,
      read_source_principal=true,
    ),
  }
}

///|
/// Pass selected top-level string claims from Envoy's jwt_authn filter metadata
/// to the policy. The payload key and claim names match exactly. Missing claims
/// have no map entry. Configure Envoy to verify JWTs and forward this namespace.
pub fn Service::with_jwt_claims(
  policy : (Request, PolicyAttributes, Map[String, String]) -> Decision,
  payload_key~ : String,
  allowed_claims~ : Array[String],
  allowed_headers~ : Array[String],
  identity_headers~ : Array[String],
  allowed_context_keys~ : Array[String] = [],
) -> Service raise JwtConfigurationError {
  Service::with_jwt_fields(
    (request, attributes, fields) => policy(request, attributes, fields.strings),
    payload_key~,
    string_claims=allowed_claims,
    string_list_claims=[],
    allowed_headers~,
    identity_headers~,
    allowed_context_keys~,
  )
}

///|
/// Read selected top-level strings, string arrays, booleans, and numbers from jwt_authn.
/// Select at least one claim and assign each exact name a single type.
pub fn Service::with_jwt_fields(
  policy : (Request, PolicyAttributes, JwtFields) -> Decision,
  payload_key~ : String,
  string_claims~ : Array[String],
  string_list_claims~ : Array[String],
  bool_claims~ : Array[String] = [],
  number_claims~ : Array[String] = [],
  allowed_headers~ : Array[String],
  identity_headers~ : Array[String],
  allowed_context_keys~ : Array[String] = [],
) -> Service raise JwtConfigurationError {
  let (config, selection) = jwt_configuration(
    payload_key, string_claims, string_list_claims, bool_claims, number_claims, allowed_headers,
    identity_headers, allowed_context_keys,
  )
  { config, policy: WithJwt(selection, policy), }
}

///|
fn Service::evaluate(self : Service, data : Bytes) -> Decision raise CheckError {
  let (request, attributes) = self.config.request(data)
  match self.policy {
    Standard(policy) => policy(request, attributes)
    WithJwt(selection, policy) =>
      policy(request, attributes, selection.decode(data))
  }
}

///|
/// Evaluate the serialized Envoy v3 CheckRequest.
pub fn Service::check(self : Service, data : Bytes) -> Bytes raise CheckError {
  guard self.config.metrics is Some(metrics) else {
    return self.config.response(self.evaluate(data))
  }
  metrics.begin()
  let result = Ok(self.config.measured_response(self.evaluate(data))) catch {
    e => Err(e)
  }
  metrics.finish_check(result)
}

///|
/// Return a service that records each check in the supplied metrics.
/// Pass the same metrics to several services to aggregate their outcomes.
pub fn Service::with_metrics(self : Service, metrics : CheckMetrics) -> Service {
  { ..self, config: { ..self.config, metrics: Some(metrics), }, }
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
  { ..self, config: self.config.without_upstream_authorization(), }
}

///|
/// Apply the same header configuration to a policy that can await a backend.
pub fn AsyncService::new(
  policy : async (Request) -> Decision,
  allowed_headers~ : Array[String],
  identity_headers~ : Array[String],
) -> AsyncService raise ConfigurationError {
  {
    policy: Standard((req, _) => policy(req)),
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
    policy: Standard((request, attributes) => {
      policy(request, attributes.route_context)
    }),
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
    policy: Standard(policy),
    config: ServiceConfig::with_context(
      allowed_headers,
      identity_headers,
      allowed_context_keys,
      read_source_principal=true,
    ),
  }
}

///|
/// Await a policy with the selected JWT string claims. Payload and claim
/// selection follow Service::with_jwt_claims.
pub fn AsyncService::with_jwt_claims(
  policy : async (Request, PolicyAttributes, Map[String, String]) -> Decision,
  payload_key~ : String,
  allowed_claims~ : Array[String],
  allowed_headers~ : Array[String],
  identity_headers~ : Array[String],
  allowed_context_keys~ : Array[String] = [],
) -> AsyncService raise JwtConfigurationError {
  AsyncService::with_jwt_fields(
    (request, attributes, fields) => policy(request, attributes, fields.strings),
    payload_key~,
    string_claims=allowed_claims,
    string_list_claims=[],
    allowed_headers~,
    identity_headers~,
    allowed_context_keys~,
  )
}

///|
/// Await a policy with selected JWT strings, string arrays, booleans, and numbers.
/// Claim names and configuration follow Service::with_jwt_fields.
pub fn AsyncService::with_jwt_fields(
  policy : async (Request, PolicyAttributes, JwtFields) -> Decision,
  payload_key~ : String,
  string_claims~ : Array[String],
  string_list_claims~ : Array[String],
  bool_claims~ : Array[String] = [],
  number_claims~ : Array[String] = [],
  allowed_headers~ : Array[String],
  identity_headers~ : Array[String],
  allowed_context_keys~ : Array[String] = [],
) -> AsyncService raise JwtConfigurationError {
  let (config, selection) = jwt_configuration(
    payload_key, string_claims, string_list_claims, bool_claims, number_claims, allowed_headers,
    identity_headers, allowed_context_keys,
  )
  { config, policy: WithJwt(selection, policy), }
}

///|
async fn AsyncService::evaluate(
  self : AsyncService,
  data : Bytes,
) -> Decision raise CheckError {
  let (request, attributes) = self.config.request(data)
  match self.policy {
    Standard(policy) =>
      policy(request, attributes) catch {
        _ => raise PolicyUnavailable
      }
    WithJwt(selection, policy) => {
      let claims = selection.decode(data)
      policy(request, attributes, claims) catch {
        _ => raise PolicyUnavailable
      }
    }
  }
}

///|
/// Await the policy in the caller's task. Backend errors become PolicyUnavailable.
/// Structured cancellation propagates through the suspended callback.
pub async fn AsyncService::check(
  self : AsyncService,
  data : Bytes,
) -> Bytes raise CheckError {
  guard self.config.metrics is Some(metrics) else {
    return self.config.response(self.evaluate(data))
  }
  metrics.begin()
  // Cancellation unwinds the task before it can hand a result to finish_check.
  let mut evaluating = true
  defer (if evaluating { metrics.finish(CheckCancelled) })
  let result = Ok(self.config.measured_response(self.evaluate(data))) catch {
    e => Err(e)
  }
  evaluating = false
  metrics.finish_check(result)
}

///|
/// Return an async service that records in-flight checks and their outcomes in
/// the supplied metrics, including checks cancelled while the policy suspends.
pub fn AsyncService::with_metrics(
  self : AsyncService,
  metrics : CheckMetrics,
) -> AsyncService {
  { ..self, config: { ..self.config, metrics: Some(metrics), }, }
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
  { ..self, config: self.config.without_upstream_authorization(), }
}

///|
/// HTTP metadata delivered by Envoy. Header names are lowercase. Only entries
/// explicitly selected by the service owner are exposed to the policy.
pub(all) struct Request {
  http_method : String
  path : String
  headers : Map[String, String]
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
pub struct Service {
  priv policy : (Request, Map[String, String]) -> Decision
  priv config : ServiceConfig
}

///|
/// An authorization service whose policy can suspend for I/O.
pub struct AsyncService {
  priv policy : async (Request, Map[String, String]) -> Decision
  priv config : ServiceConfig
}

///|
priv struct ServiceConfig {
  allowed_headers : Array[String]
  identity_headers : Array[String]
  allowed_context_keys : Array[String]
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
  }
}

///|
fn ServiceConfig::with_context(
  allowed_headers : Array[String],
  identity_headers : Array[String],
  allowed_context_keys : Array[String],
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
  { ..config, allowed_context_keys: allowed_context_keys.copy(), }
}

///|
fn ServiceConfig::request(
  self : ServiceConfig,
  data : Bytes,
) -> (Request, Map[String, String]) raise CheckError {
  guard data.length() <= 65536 else { raise RequestTooLarge }
  decode_request_context(data, self.allowed_headers, self.allowed_context_keys) catch {
    _ => raise InvalidRequest
  }
}

///|
fn ServiceConfig::response(
  self : ServiceConfig,
  decision : Decision,
) -> Bytes raise CheckError {
  if decision is Unavailable {
    raise PolicyUnavailable
  }
  encode_response(decision, self.identity_headers) catch {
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
    policy,
    config: ServiceConfig::with_context(
      allowed_headers, identity_headers, allowed_context_keys,
    ),
  }
}

///|
/// Evaluate the serialized Envoy v3 CheckRequest.
pub fn Service::check(self : Service, data : Bytes) -> Bytes raise CheckError {
  let (request, context) = self.config.request(data)
  self.config.response((self.policy)(request, context))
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
    policy,
    config: ServiceConfig::with_context(
      allowed_headers, identity_headers, allowed_context_keys,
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
  let (request, context) = self.config.request(data)
  let decision = (self.policy)(request, context) catch {
    _ => raise PolicyUnavailable
  }
  self.config.response(decision)
}

///|
/// Errors raised when configuring a static problem detail for a denial.
#derive(Debug)
pub suberror DenialProblemError {
  UnsupportedStatus
  DetailTooLong
  InvalidDetailEncoding
}

///|
fn validate_denial_detail(detail : String) -> Unit raise DenialProblemError {
  // A valid string needs at least one UTF-8 byte per UTF-16 code unit.
  guard detail.length() <= 1024 else { raise DetailTooLong }
  let mut offset = 0
  while offset < detail.length() {
    guard detail.get_char(offset) is Some(c) else {
      raise InvalidDetailEncoding
    }
    offset += c.utf16_len()
  }
  guard @utf8.encode(detail).length() <= 1024 else { raise DetailTooLong }
}

///|
fn ServiceConfig::with_denial_problem(
  self : ServiceConfig,
  status : Int32,
  detail : String?,
) -> ServiceConfig raise DenialProblemError {
  let title = match status {
    401 => "Unauthorized"
    403 => "Forbidden"
    _ => raise UnsupportedStatus
  }
  let members : Map[String, @json.Json] = {
    "type": @json.Json::string("about:blank"),
    "title": @json.Json::string(title),
    "status": @json.Json::number(status.to_double()),
  }
  if detail is Some(value) {
    validate_denial_detail(value)
    members["detail"] = @json.Json::string(value)
  }
  let body = @utf8.encode(@json.Json::object(members).stringify())
  if status == 401 {
    { ..self, unauthorized_problem: Some(body), }
  } else {
    { ..self, forbidden_problem: Some(body), }
  }
}

///|
/// Send an RFC 9457 problem document when the policy denies this status (401
/// or 403). Each status has its own configuration. Optional detail must be
/// valid Unicode and fit in 1024 UTF-8 bytes.
pub fn Service::with_denial_problem(
  self : Service,
  status : Int32,
  detail? : String,
) -> Service raise DenialProblemError {
  { ..self, config: self.config.with_denial_problem(status, detail), }
}

///|
/// Configure the same static 401 or 403 problem response as
/// Service::with_denial_problem.
pub fn AsyncService::with_denial_problem(
  self : AsyncService,
  status : Int32,
  detail? : String,
) -> AsyncService raise DenialProblemError {
  { ..self, config: self.config.with_denial_problem(status, detail), }
}

///|
/// Return Cache-Control: no-store on both 401 and 403 policy decisions.
/// The response body and any configured Bearer challenge are preserved.
pub fn Service::with_denial_no_store(self : Service) -> Service {
  { ..self, config: { ..self.config, denial_no_store: true, }, }
}

///|
/// Apply the same denial cache policy as Service::with_denial_no_store.
pub fn AsyncService::with_denial_no_store(self : AsyncService) -> AsyncService {
  { ..self, config: { ..self.config, denial_no_store: true, }, }
}

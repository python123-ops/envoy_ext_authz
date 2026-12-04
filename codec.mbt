///|
priv suberror CodecError {
  CodecError(String)
}

///|
priv struct WireCursor {
  data : BytesView
  mut pos : Int32
}

///|
fn WireCursor::varint(self : WireCursor) -> UInt64 raise {
  let (n, used) = @leb128.decode(self.data, at=self.pos)
  guard used < 10 || self.data[self.pos + 9] <= b'\x01' else {
    raise CodecError("protobuf varint exceeds 64 bits")
  }
  self.pos += used
  n
}

///|
fn WireCursor::take(self : WireCursor, len : UInt64) -> BytesView raise {
  guard len <= (self.data.length() - self.pos).to_uint64() else {
    raise CodecError("truncated protobuf field")
  }
  let start = self.pos
  self.pos += len.to_int()
  self.data[start:self.pos]
}

///|
fn WireCursor::tag(self : WireCursor) -> (Int32, Int32) raise {
  let tag = self.varint()
  guard tag >= 8UL && tag <= 0xffffffffUL else {
    raise CodecError("invalid protobuf field number")
  }
  ((tag >> 3).to_int(), (tag & 7UL).to_int())
}

///|
/// Skip unknown scalar and fixed-width fields without allocating their values.
fn WireCursor::payload(self : WireCursor, wire : Int32) -> BytesView? raise {
  match wire {
    0 => {
      ignore(self.varint())
      None
    }
    1 => {
      ignore(self.take(8UL))
      None
    }
    2 => Some(self.take(self.varint()))
    5 => {
      ignore(self.take(4UL))
      None
    }
    _ => raise CodecError("invalid protobuf wire type")
  }
}

///|
fn WireCursor::field(self : WireCursor) -> (Int32, BytesView?) raise {
  let (number, wire) = self.tag()
  (number, self.payload(wire))
}

///|
fn required_payload(data : BytesView?) -> BytesView raise {
  guard data is Some(bytes) else {
    raise CodecError("wrong protobuf wire type")
  }
  bytes
}

///|
fn single_payload(old : BytesView?, next : BytesView?) -> BytesView raise {
  guard old is None else { raise CodecError("duplicate protobuf field") }
  required_payload(next)
}

///|
fn optional_field(data : BytesView, number : Int32) -> BytesView? raise {
  let reader : WireCursor = { data, pos: 0, }
  let mut out : BytesView? = None
  while reader.pos < data.length() {
    let (field, bytes) = reader.field()
    if field == number {
      out = Some(single_payload(out, bytes))
    }
  }
  out
}

///|
fn nested_message(data : BytesView, number : Int32) -> BytesView raise {
  guard optional_field(data, number) is Some(value) else {
    raise CodecError("missing HTTP context")
  }
  value
}

///|
fn http_token(text : StringView) -> Bool {
  !text.is_empty() &&
  text
  .iter()
  .all(fn(c) {
    (c >= 'a' && c <= 'z') ||
    (c >= 'A' && c <= 'Z') ||
    (c >= '0' && c <= '9') ||
    "!#$%&'*+-.^_`|~".contains_char(c)
  })
}

///|
fn codec_header_value(text : String) -> Bool {
  text.iter().all(fn(c) { c == '\t' || (c >= ' ' && c.to_int() != 127) })
}

///|
fn codec_identity_value(text : String) -> Bool {
  guard text.length() <= 16384 &&
    text.iter().next() is Some(first) &&
    text.rev_iter().next() is Some(last) else {
    return false
  }
  !first.is_whitespace() && !last.is_whitespace() && codec_header_value(text)
}

///|
fn codec_read_header(
  data : BytesView,
  raw~ : Bool,
  allowed : Array[String],
  headers : Map[String, String],
  seen : Map[String, Bool],
) -> Unit raise {
  let reader : WireCursor = { data, pos: 0, }
  let mut key : BytesView? = None
  let mut value : BytesView? = None
  while reader.pos < data.length() {
    let (number, bytes) = reader.field()
    match number {
      1 => key = Some(single_payload(key, bytes))
      2 if raw => raise CodecError("expected raw_value in header_map")
      2 => value = Some(single_payload(value, bytes))
      3 if raw => value = Some(single_payload(value, bytes))
      _ => ()
    }
  }
  guard key is Some(key_bytes) else {
    raise CodecError("missing HTTP header name")
  }
  let name = @utf8.decode(key_bytes)
  let valid = if name.has_prefix(":") {
    http_token(name[1:])
  } else {
    http_token(name)
  }
  guard valid && name == name.to_lower() else {
    raise CodecError("invalid HTTP header name")
  }
  let auth = name == "authorization" || name == "proxy-authorization"
  let visible = allowed.contains(name)
  let value_bytes = value.unwrap_or(b""[:])
  // The protobuf map holds UTF-8 strings. Raw fields outside the policy's
  // allowlist can legitimately contain binary octets.
  if visible || auth || !raw {
    let text = @utf8.decode(value_bytes)
    guard codec_header_value(text) else {
      raise CodecError("invalid HTTP header value")
    }
    if visible || auth {
      guard !seen.contains(name) else {
        raise CodecError("duplicate policy header")
      }
      // Envoy's legacy map merges repeated lines. A comma in even a valid
      // Digest credential is ambiguous there. Raw header_map preserves lines.
      if auth && !raw && text.contains(",") {
        raise CodecError("ambiguous merged authorization header")
      }
      seen[name] = true
      if visible {
        headers[name] = text
      }
    }
  }
}

///|
fn read_context_entry(
  data : BytesView,
  allowed : Array[String],
  context : Map[String, String],
) -> Unit raise {
  let reader : WireCursor = { data, pos: 0, }
  let mut key : BytesView? = None
  let mut value : BytesView? = None
  while reader.pos < data.length() {
    let (field, payload) = reader.field()
    match field {
      1 => key = Some(single_payload(key, payload))
      2 => value = Some(single_payload(value, payload))
      _ => ()
    }
  }
  // An omitted string in a protobuf map entry has its scalar default.
  let name = @utf8.decode(key.unwrap_or(b""[:]))
  let text = @utf8.decode(value.unwrap_or(b""[:]))
  if allowed.contains(name) {
    guard !context.contains(name) else {
      raise CodecError("duplicate route context key")
    }
    context[name] = text
  }
}

///|
fn decode_request_attributes(
  data : Bytes,
  allowed_headers : Array[String],
  allowed_context_keys : Array[String],
  read_source_principal : Bool,
) -> (Request, Map[String, String], String?) raise {
  let attributes = nested_message(data[:], 1)
  let context : Map[String, String] = Map([])
  let fields : WireCursor = { data: attributes, pos: 0, }
  let mut request : BytesView? = None
  let mut source : BytesView? = None
  while fields.pos < attributes.length() {
    let (field, payload) = fields.field()
    match field {
      1 if read_source_principal =>
        source = Some(single_payload(source, payload))
      4 => request = Some(single_payload(request, payload))
      10 if !allowed_context_keys.is_empty() =>
        read_context_entry(
          required_payload(payload),
          allowed_context_keys,
          context,
        )
      _ => ()
    }
  }
  guard request is Some(request) else {
    raise CodecError("missing HTTP context")
  }
  let http = nested_message(request, 2)
  let reader : WireCursor = { data: http, pos: 0, }
  let headers : Map[String, String] = Map([])
  let seen : Map[String, Bool] = Map([])
  let mut verb : BytesView? = None
  let mut path : BytesView? = None
  let mut map_seen = false
  let mut raw_map : BytesView? = None
  while reader.pos < http.length() {
    let (number, bytes) = reader.field()
    match number {
      2 => verb = Some(single_payload(verb, bytes))
      3 => {
        guard raw_map is None else {
          raise CodecError("mixed header encodings")
        }
        map_seen = true
        codec_read_header(
          required_payload(bytes),
          raw=false,
          allowed_headers,
          headers,
          seen,
        )
      }
      4 => path = Some(single_payload(path, bytes))
      13 => {
        guard !map_seen else { raise CodecError("mixed header encodings") }
        raw_map = Some(single_payload(raw_map, bytes))
      }
      _ => ()
    }
  }
  if raw_map is Some(raw) {
    let entries : WireCursor = { data: raw, pos: 0, }
    while entries.pos < raw.length() {
      let (number, bytes) = entries.field()
      if number == 1 {
        codec_read_header(
          required_payload(bytes),
          raw=true,
          allowed_headers,
          headers,
          seen,
        )
      }
    }
  }
  let http_method = @utf8.decode(required_payload(verb))
  let path = @utf8.decode(required_payload(path))
  guard http_token(http_method) &&
    !path.is_empty() &&
    path.iter().all(fn(c) { c > ' ' && c.to_int() != 127 }) else {
    raise CodecError("invalid HTTP method or request target")
  }
  let principal = if source is Some(peer) &&
    optional_field(peer, 4) is Some(value) &&
    !value.is_empty() {
    Some(@utf8.decode(value))
  } else {
    None
  }
  ({ http_method, path, headers, }, context, principal)
}

///|
fn overwrite_header(key : String, value : Bytes) -> Bytes {
  let header = @proto.PbWriter::new()
  header.string_(1, key)
  header.bytes_(2, value)
  let option = @proto.PbWriter::new()
  option.message_(1, header.to_bytes())
  option.enum_(3, 2) // HeaderValueOption.OVERWRITE_IF_EXISTS_OR_ADD
  option.to_bytes()
}

///|
let problem_content_type : Bytes = overwrite_header(
  "content-type", b"application/problem+json",
)

///|
let denial_cache_control : Bytes = overwrite_header(
  "cache-control", b"no-store",
)

///|
fn encode_response(
  decision : Decision,
  identity_headers : Array[String],
  bearer_challenge? : String,
  denial_problem? : Bytes,
  denial_no_store~ : Bool = false,
  credential_headers~ : Array[String] = no_credential_headers,
) -> Bytes raise {
  let response = @proto.PbWriter::new()
  match decision {
    Allow(values) => {
      let declared : Map[String, Bool] = Map([])
      for key in identity_headers {
        guard http_token(key) &&
          key.has_prefix("x-") &&
          key.length() > 2 &&
          key == key.to_lower() &&
          !declared.contains(key) else {
          raise CodecError("invalid identity header declaration")
        }
        declared[key] = false
      }
      let ok = @proto.PbWriter::new()
      for pair in values {
        let (key, value) = pair
        guard declared.get(key) is Some(false) && codec_identity_value(value) else {
          raise CodecError("invalid identity header mutation")
        }
        let octets = @utf8.encode(value)
        guard octets.length() <= 16384 else {
          raise CodecError("identity header is too long")
        }
        declared[key] = true
        ok.message_(2, overwrite_header(key, octets))
      }
      for key in identity_headers {
        if declared.get(key) is Some(false) {
          ok.string_(5, key)
        }
      }
      for key in credential_headers {
        ok.string_(5, key)
      }
      response.message_(1, b"") // google.rpc.Status.OK
      response.message_(3, ok.to_bytes())
    }
    Deny(code) => {
      guard code == 401 || code == 403 else {
        raise CodecError("unsupported denial status")
      }
      let status = @proto.PbWriter::new()
      status.int32(1, if code == 401 { 16 } else { 7 })
      let http_status = @proto.PbWriter::new()
      http_status.enum_(1, code)
      let denied = @proto.PbWriter::new()
      denied.message_(1, http_status.to_bytes())
      if code == 401 && bearer_challenge is Some(challenge) {
        denied.message_(
          2,
          overwrite_header("www-authenticate", @utf8.encode(challenge)),
        )
      }
      if denial_problem is Some(body) {
        denied.message_(2, problem_content_type)
        denied.message_(2, denial_cache_control)
        denied.bytes_(3, body)
      } else if denial_no_store {
        denied.message_(2, denial_cache_control)
      }
      response.message_(1, status.to_bytes())
      response.message_(2, denied.to_bytes())
    }
    Unavailable => raise CodecError("unavailable requires a transport status")
  }
  response.to_bytes()
}

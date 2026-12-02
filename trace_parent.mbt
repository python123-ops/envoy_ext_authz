///|
/// Incoming W3C version 00 trace identifiers. The sender controls these values.
pub struct TraceParent {
  trace_id : String
  parent_id : String
  trace_flags : Byte
}

///|
fn lower_hex(part : StringView) -> Bool {
  for offset in 0..<part.length() {
    guard part.get_char(offset) is Some(c) &&
      ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) else {
      return false
    }
  }
  true
}

///|
/// Parse one version 00 traceparent field value, preserving all eight flag bits.
pub fn TraceParent::parse(value : String) -> TraceParent? {
  guard value.length() == 55 &&
    value.has_prefix("00-") &&
    value.get_char(35) == Some('-') &&
    value.get_char(52) == Some('-') else {
    return None
  }
  let trace = value[3:35]
  let parent = value[36:52]
  let flags = value[53:55]
  guard lower_hex(trace) &&
    lower_hex(parent) &&
    lower_hex(flags) &&
    trace != "00000000000000000000000000000000" &&
    parent != "0000000000000000" else {
    return None
  }
  let bits = @string.parse_int(flags, radix=16) catch { _ => return None }
  Some({
    trace_id: trace.to_owned(),
    parent_id: parent.to_owned(),
    trace_flags: bits.to_byte(),
  })
}

///|
/// Read the sampled bit reported by the caller.
pub fn TraceParent::sampled(self : TraceParent) -> Bool {
  (self.trace_flags & 1) != 0
}

///|
/// Read a version 00 traceparent when the service selected that header.
pub fn Request::trace_parent(self : Request) -> TraceParent? {
  self.headers.get("traceparent").bind(TraceParent::parse)
}

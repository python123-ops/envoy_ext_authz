///|
/// Selected top-level claims from the configured Envoy jwt_authn payload.
pub struct JwtFields {
  priv strings : Map[String, String]
  priv lists : Map[String, Array[String]]
  priv numbers : Map[String, Double]
  priv bools : Map[String, Bool]
}

///|
/// Read a selected string claim, preserving an empty string.
pub fn JwtFields::string(self : JwtFields, name : String) -> String? {
  self.strings.get(name)
}

///|
/// Read a finite number from Envoy's binary64 representation of the selected claim.
pub fn JwtFields::number(self : JwtFields, name : String) -> Double? {
  self.numbers.get(name)
}

///|
/// Check the selected auth_time against an inclusive age limit in Unix seconds.
/// Supply the current server time. Missing, fractional, future, and out-of-range
/// values fail the check. Envoy represents numeric claims as binary64.
pub fn JwtFields::authenticated_within(
  self : JwtFields,
  now_seconds~ : UInt64,
  max_age_seconds~ : UInt64,
) -> Bool {
  guard self.number("auth_time") is Some(value) &&
    value >= 0.0 &&
    value <= 9007199254740991.0 &&
    value == value.floor() else {
    return false
  }
  let timestamp = value.to_uint64()
  timestamp <= now_seconds && now_seconds - timestamp <= max_age_seconds
}

///|
/// Read a selected JSON boolean. Missing and differently typed claims return None.
pub fn JwtFields::boolean(self : JwtFields, name : String) -> Bool? {
  self.bools.get(name)
}

///|
/// Read a selected list of strings in claim order. Each call returns a copy.
pub fn JwtFields::string_list(
  self : JwtFields,
  name : String,
) -> Array[String]? {
  self.lists.get(name).map(items => items.copy())
}

///|
/// Match a complete, case-sensitive element in a selected string-list claim.
/// Missing claims and values of another type have no matching element.
pub fn JwtFields::string_list_contains(
  self : JwtFields,
  name : String,
  value : String,
) -> Bool {
  self.lists.get(name) is Some(items) && items.contains(value)
}

///|
// map<string, message> appears in both Metadata and google.protobuf.Struct.
// Inspect keys first: map entry fields may be in either order, and values
// outside the selection can contain arbitrary nested protobuf messages.
fn jwt_selected_entries(
  data : BytesView,
  map_field : Int32,
  selected : (String) -> Bool,
) -> Map[String, BytesView] raise {
  let entries : Map[String, BytesView] = Map([])
  let reader : WireCursor = { data, pos: 0, }
  while reader.pos < data.length() {
    let (field, bytes) = reader.field()
    if field == map_field {
      let entry = required_payload(bytes)
      let key = @utf8.decode(optional_field(entry, 1).unwrap_or(b""[:]))
      if selected(key) {
        guard !entries.contains(key) else {
          raise CodecError("duplicate selected metadata key")
        }
        entries[key] = optional_field(entry, 2).unwrap_or(b""[:])
      }
    }
  }
  entries
}

///|
priv enum JwtMetadataValue {
  Text(String)
  NumberValue(Double)
  BoolValue(UInt64)
  Object(BytesView)
  List(BytesView)
  Other
}

///|
// A selected google.protobuf.Value must have exactly one recognized kind.
// The caller decides whether to traverse a selected object or list.
fn jwt_metadata_value(data : BytesView) -> JwtMetadataValue raise {
  let reader : WireCursor = { data, pos: 0, }
  let mut value : JwtMetadataValue? = None
  while reader.pos < data.length() {
    let (kind, wire) = reader.tag()
    if kind < 1 || kind > 6 {
      ignore(reader.payload(wire))
      continue
    }
    guard value is None else { raise CodecError("ambiguous metadata Value") }
    value = Some(
      match (kind, wire) {
        (1, 0) => {
          guard reader.varint() == 0UL else {
            raise CodecError("invalid NullValue")
          }
          Other
        }
        (2, 1) => {
          guard reader.take(8UL) is [u64le(bits)] else {
            raise CodecError("truncated JSON number")
          }
          let number = bits.reinterpret_as_double()
          guard number.is_finite() else {
            raise CodecError("invalid JSON number")
          }
          NumberValue(number)
        }
        (3, 2) => Text(@utf8.decode(required_payload(reader.payload(wire))))
        (4, 0) => BoolValue(reader.varint())
        (5, 2) => Object(required_payload(reader.payload(wire)))
        (6, 2) => List(required_payload(reader.payload(wire)))
        _ => raise CodecError("wrong metadata Value wire type")
      },
    )
  }
  guard value is Some(value) else {
    raise CodecError("missing metadata Value kind")
  }
  value
}

///|
fn jwt_string_list(data : BytesView) -> Array[String]? raise {
  let reader : WireCursor = { data, pos: 0, }
  let mut result : Array[String]? = Some([])
  while reader.pos < data.length() {
    let (field, payload) = reader.field()
    if field == 1 {
      // A type mismatch drops the entire claim. Validate subsequent Value
      // messages as well, so the outcome of malformed data is order-independent.
      match jwt_metadata_value(required_payload(payload)) {
        Text(text) => if result is Some(items) { items.push(text) }
        _ => result = None
      }
    }
  }
  result
}

///|
fn decode_jwt_fields(
  data : Bytes,
  payload_key : String,
  selection : Map[String, JwtClaimKind],
) -> JwtFields raise {
  let claims : JwtFields = {
    strings: Map([]),
    lists: Map([]),
    bools: Map([]),
    numbers: Map([]),
  }
  let attributes = nested_message(data[:], 1)
  guard optional_field(attributes, 11) is Some(metadata) else { return claims }
  let jwt_filter = "envoy.filters.http.jwt_authn"
  let select_namespace = (key : String) => key == jwt_filter
  // Envoy gives typed_filter_metadata precedence for the same namespace.
  guard jwt_selected_entries(metadata, 2, select_namespace).is_empty() else {
    raise CodecError("unsupported typed JWT metadata")
  }
  guard jwt_selected_entries(metadata, 1, select_namespace).get(jwt_filter)
    is Some(provider) else {
    return claims
  }
  guard jwt_selected_entries(provider, 1, key => key == payload_key).get(
      payload_key,
    )
    is Some(payload) else {
    return claims
  }
  guard jwt_metadata_value(payload) is Object(object) else { return claims }
  let fields = jwt_selected_entries(object, 1, key => selection.contains(key))
  for key, data in fields {
    match (selection[key], jwt_metadata_value(data)) {
      (NumberClaim, NumberValue(v)) => claims.numbers[key] = v
      (BoolClaim, BoolValue(v)) =>
        match v {
          0UL => claims.bools[key] = false
          1UL => claims.bools[key] = true
          _ => raise CodecError("invalid boolean claim value")
        }
      (StringClaim, Text(text)) => claims.strings[key] = text
      (StringListClaim, List(data)) =>
        if jwt_string_list(data) is Some(items) {
          claims.lists[key] = items
        }
      _ => ()
    }
  }
  claims
}

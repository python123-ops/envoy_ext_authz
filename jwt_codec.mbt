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
  Object(BytesView)
  Other
}

///|
// A selected google.protobuf.Value must have exactly one recognized kind.
// Only the payload object is traversed; claim objects and lists stay opaque.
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
          guard reader.take(8UL) is [u64le(bits)] &&
            bits.reinterpret_as_double().is_finite() else {
            raise CodecError("invalid JSON number")
          }
          Other
        }
        (3, 2) => Text(@utf8.decode(required_payload(reader.payload(wire))))
        (4, 0) => {
          ignore(reader.varint())
          Other
        }
        (5, 2) => Object(required_payload(reader.payload(wire)))
        (6, 2) => {
          ignore(reader.payload(wire))
          Other
        }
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
fn decode_jwt_claims(
  data : Bytes,
  payload_key : String,
  allowed_claims : Map[String, Bool],
) -> Map[String, String] raise {
  let claims : Map[String, String] = Map([])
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
  let fields = jwt_selected_entries(object, 1, key => {
    allowed_claims.contains(key)
  })
  for key, data in fields {
    if jwt_metadata_value(data) is Text(text) {
      claims[key] = text
    }
  }
  claims
}

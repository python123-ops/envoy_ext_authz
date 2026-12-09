///|
fn update_capacity(
  budget : @transport.PolicyCapacity,
  field : BytesView,
) -> String {
  try {
    guard field.length() > 0 && field.length() <= 10 else { return "rejected" }
    let text = @utf8.decode(field)
    let limit = @string.parse_int(text, radix=10)
    guard limit >= 0 && limit.to_string() == text else { return "rejected" }
    budget.set_limit(limit)
    "applied " + text
  } catch {
    _ => "rejected"
  }
}

///|
async fn supervise_capacity(
  input : &@io.Reader,
  readiness : @transport.Readiness,
  capacity : @transport.PolicyCapacity,
  reply : async (String) -> Unit,
) -> Unit {
  defer readiness.retire()
  read_snapshot_lines(input, line => {
    if line is [.. b"limit ", .. field] {
      reply(update_capacity(capacity, field))
    } else if line == b"limit" {
      reply("rejected")
    } else if line == b"retire" {
      readiness.retire()
      capacity.wait_idle()
      reply("policy-drained")
    } else {
      readiness.set_ready(line == b"ready")
    }
  })
}

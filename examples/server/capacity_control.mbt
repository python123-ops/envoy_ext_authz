///|
fn control_number(field : BytesView) -> Int32? {
  try {
    guard field.length() > 0 && field.length() <= 10 else { return None }
    let text = @utf8.decode(field)
    let number = @string.parse_int(text, radix=10)
    guard number >= 0 && number.to_string() == text else { return None }
    Some(number)
  } catch {
    _ => None
  }
}

///|
fn update_capacity(
  budget : @transport.PolicyCapacity,
  field : BytesView,
) -> String {
  guard control_number(field) is Some(limit) else { return "rejected" }
  try {
    budget.set_limit(limit)
    "applied " + limit.to_string()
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
    } else if line is [.. b"retire ", .. field] {
      if control_number(field) is Some(timeout_ms) {
        let idle = readiness.retire_and_wait(capacity, timeout_ms~)
        reply(if idle { "policy-drained" } else { "policy-drain-timeout" })
      } else {
        readiness.set_ready(false)
        reply("rejected")
      }
    } else {
      readiness.set_ready(line == b"ready")
    }
  })
}

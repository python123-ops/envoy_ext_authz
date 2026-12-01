///|
async fn main {
  let args = @env.args()
  let allowed_headers = ["authorization"]
  let identity_headers = ["x-authenticated-user"]
  if args is [_, "async"] {
    let service = @authz.AsyncService::new(
      directory_policy,
      allowed_headers~,
      identity_headers~,
    )
    @transport.new_async_server(service, policy_timeout_ms=350, max_in_flight=2).serve(
      host="127.0.0.1",
      port=19001,
    )
    return
  }
  if args is [_, "readiness", ..] {
    let port = match args {
      [_, _] => 19001
      [_, _, value] => parse_readiness_port(value)
      _ => fail("Usage: server readiness [port]")
    }
    let service = @authz.Service::new(
      simple_policy,
      allowed_headers~,
      identity_headers~,
    )
    serve_with_readiness(service, port)
    return
  }
  let service = match args {
    [_, "simple"] =>
      @authz.Service::new(simple_policy, allowed_headers~, identity_headers~)
    [_, "bearer"] =>
      @authz.Service::new(simple_policy, allowed_headers~, identity_headers~)
      .with_bearer_challenge("orders")
      .without_upstream_authorization()
    [_, "tenant"] =>
      @authz.Service::new(tenant_policy(), allowed_headers~, identity_headers~)
    [_, "route"] =>
      @authz.Service::with_context(
        route_policy,
        allowed_context_keys=["resource", "permission"],
        allowed_headers~,
        identity_headers~,
      )
    _ =>
      fail(
        "Usage: server simple | bearer | tenant | async | route | readiness [port]",
      )
  }
  @transport.serve(service, host="127.0.0.1", port=19001)
}

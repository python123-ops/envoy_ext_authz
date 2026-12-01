///|
// These public fixture credentials belong to the loopback demo only.
fn demo_user(request : @authz.Request) -> String? {
  match request.headers.get("authorization") {
    Some("Bearer alice-demo") => Some("alice")
    Some("Bearer bob-demo") => Some("bob")
    _ => None
  }
}

///|
fn simple_policy(request : @authz.Request) -> @authz.Decision {
  guard demo_user(request) is Some(user) else { return Deny(401) }
  if user == "alice" &&
    request.http_method == "GET" &&
    request.path == "/tenants/acme/orders/1" {
    Allow([("x-authenticated-user", user)])
  } else {
    Deny(403)
  }
}

///|
// Envoy supplies these values from its matched route configuration.
fn route_policy(
  request : @authz.Request,
  context : Map[String, String],
) -> @authz.Decision {
  guard demo_user(request) is Some(user) else { return Deny(401) }
  guard request.http_method == "GET" &&
    context.get("resource") == Some("orders") else {
    return Deny(403)
  }
  match context.get("permission") {
    Some("read") => Allow([("x-authenticated-user", user)])
    Some("manage") if user == "bob" => Allow([("x-authenticated-user", user)])
    _ => Deny(403)
  }
}

///|
fn workload_policy(
  request : @authz.Request,
  attributes : @authz.PolicyAttributes,
) -> @authz.Decision {
  guard request.http_method == "GET" &&
    attributes.route_context.get("resource") == Some("orders") &&
    attributes.route_context.get("permission") == Some("read") &&
    attributes.source_principal ==
    Some("spiffe://example.test/workload/orders-reader") else {
    return Deny(403)
  }
  Allow([("x-authenticated-user", "orders-reader")])
}

///|
// Match literal, canonical paths. The demo upstream serves numeric order IDs
// and lowercase tenant slugs. Other request targets have no route here.
fn order_tenant(path : String) -> String? {
  match path.split("/").collect() {
    ["", "tenants", tenant, "orders", order] if !tenant.is_empty() &&
      tenant.iter().all(c => c >= 'a' && c <= 'z') &&
      !order.is_empty() &&
      order.iter().all(c => c >= '0' && c <= '9') => Some(tenant.to_owned())
    _ => None
  }
}

///|
fn jwt_order_policy(
  request : @authz.Request,
  claims : Map[String, String],
) -> @authz.Decision {
  guard request.http_method == "GET" &&
    order_tenant(request.path) is Some(tenant) &&
    claims.get("tenant") == Some(tenant) &&
    claims.get("sub") is Some(user) &&
    (user == "alice" || user == "bob") else {
    return Deny(403)
  }
  Allow([("x-authenticated-user", user)])
}

///|
fn tenant_policy() -> (@authz.Request) -> @authz.Decision {
  let engine = @policy.PolicyEngine::new()
  ignore(
    engine.add_rule(
      @policy.PolicyRule::direct_allow("tenant", "read_orders", "reader"),
    ),
  )
  for (tenant, user) in [("acme", "alice"), ("other", "bob")] {
    ignore(
      engine.add_tuple(
        @policy.RelationTuple::new(
          @policy.ObjectRef::new("tenant", tenant),
          "reader",
          @policy.SubjectRef::direct("user", user),
        ),
      ),
    )
  }
  fn(request) {
    guard demo_user(request) is Some(user) else { return Deny(401) }
    guard request.http_method == "GET" else { return Deny(403) }
    guard order_tenant(request.path) is Some(tenant) else { return Deny(403) }
    let result = engine.check(
      @policy.ObjectRef::new("tenant", tenant),
      "read_orders",
      @policy.SubjectRef::direct("user", user),
    )
    if result.allowed {
      Allow([("x-authenticated-user", user)])
    } else {
      Deny(403)
    }
  }
}

///|
// These public fixture credentials belong to the loopback demo only.
fn demo_user(request : @authz.Request) -> String? {
  match request.bearer_token() {
    Some("alice-demo") => Some("alice")
    Some("bob-demo") => Some("bob")
    _ => None
  }
}

///|
fn simple_policy(request : @authz.Request) -> @authz.Decision {
  read_demo_order(request, demo_user(request))
}

///|
fn orders_with_maintenance(request : @authz.Request) -> @authz.Decision {
  if request.path == "/maintenance" {
    Unavailable
  } else {
    simple_policy(request)
  }
}

///|
fn api_key_policy(request : @authz.Request) -> @authz.Decision {
  let user = match request.headers.get("x-api-key") {
    Some("alice-demo") => Some("alice")
    Some("bob-demo") => Some("bob")
    _ => None
  }
  read_demo_order(request, user)
}

///|
fn read_demo_order(
  request : @authz.Request,
  verified_user : String?,
) -> @authz.Decision {
  guard verified_user is Some(user) else { return Deny(401) }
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
fn order_tenant(path : String, allow_audit~ : Bool = false) -> String? {
  let order_path = if allow_audit {
    path.strip_suffix("/audit").unwrap_or(path[:])
  } else {
    path[:]
  }
  match order_path.split("/").collect() {
    ["", "tenants", tenant, "orders", order] if !tenant.is_empty() &&
      tenant.iter().all(c => c >= 'a' && c <= 'z') &&
      !order.is_empty() &&
      order.iter().all(c => c >= '0' && c <= '9') => Some(tenant.to_owned())
    _ => None
  }
}

///|
fn jwt_order_user(
  request : @authz.Request,
  subject : String?,
  token_tenant : String?,
  allow_audit~ : Bool = false,
) -> String? {
  guard request.http_method == "GET" &&
    order_tenant(request.path, allow_audit~) is Some(tenant) &&
    token_tenant == Some(tenant) &&
    subject is Some(user) &&
    (user == "alice" || user == "bob") else {
    return None
  }
  Some(user)
}

///|
fn jwt_order_policy(
  request : @authz.Request,
  claims : Map[String, String],
) -> @authz.Decision {
  guard jwt_order_user(request, claims.get("sub"), claims.get("tenant"))
    is Some(user) else {
    return Deny(403)
  }
  Allow([("x-authenticated-user", user)])
}

///|
fn scoped_order_policy(
  request : @authz.Request,
  attributes : @authz.PolicyAttributes,
  claims : Map[String, String],
) -> @authz.Decision {
  guard claims.get("scope") is Some(grant) else { return Deny(403) }
  let granted = @authz.OAuthScopes::parse(grant) catch { _ => return Deny(403) }
  check_order_scopes(
    request,
    attributes,
    claims.get("sub"),
    claims.get("tenant"),
    granted,
  )
}

///|
fn scoped_array_order_policy(
  request : @authz.Request,
  attributes : @authz.PolicyAttributes,
  fields : @authz.JwtFields,
) -> @authz.Decision {
  guard fields.string_list("scp") is Some(tokens) else { return Deny(403) }
  let granted = @authz.OAuthScopes::from_tokens(tokens) catch {
    _ => return Deny(403)
  }
  check_order_scopes(
    request,
    attributes,
    fields.string("sub"),
    fields.string("tenant"),
    granted,
  )
}

///|
fn check_order_scopes(
  request : @authz.Request,
  attributes : @authz.PolicyAttributes,
  subject : String?,
  tenant : String?,
  granted : @authz.OAuthScopes,
) -> @authz.Decision {
  guard jwt_order_user(request, subject, tenant, allow_audit=true) is Some(user) else {
    return Deny(403)
  }
  guard attributes.route_context.get("required_scopes") is Some(requirement) else {
    return Unavailable
  }
  let required = @authz.OAuthScopes::parse(requirement) catch {
    _ => return Unavailable
  }
  if attributes.route_context.get("required_any_scopes") is Some(value) {
    let alternatives = @authz.OAuthScopes::parse(value) catch {
      _ => return Unavailable
    }
    guard granted.contains_any(alternatives) else { return Deny(403) }
  }
  guard granted.contains_all(required) else { return Deny(403) }
  Allow([("x-authenticated-user", user)])
}

///|
fn role_order_policy(
  request : @authz.Request,
  _attributes : @authz.PolicyAttributes,
  fields : @authz.JwtFields,
) -> @authz.Decision {
  guard jwt_order_user(request, fields.string("sub"), fields.string("tenant"))
    is Some(user) &&
    fields.string_list("roles") is Some(roles) &&
    roles.contains("orders-reader") else {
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

///|
fn recently_authenticated(auth_time : Double?, now_seconds : Double) -> Bool {
  guard auth_time is Some(seconds) else { return false }
  seconds >= 0.0 &&
  seconds == seconds.floor() &&
  seconds <= now_seconds &&
  now_seconds - seconds <= 300.0
}

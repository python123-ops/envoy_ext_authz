///|
fn fixture_request(
  path : String,
  token~ : String = "Bearer alice-demo",
  method_~ : String = "GET",
) -> @authz.Request {
  let headers : Map[String, String] = Map([])
  if !token.is_empty() {
    headers["authorization"] = token
  }
  { http_method: method_, path, headers, }
}

///|
fn assert_denied(decision : @authz.Decision, expected : Int32) -> Unit raise {
  match decision {
    Deny(code) => assert_eq(code, expected)
    _ => fail("Expected the policy to deny the request")
  }
}

///|
fn assert_identity(decision : @authz.Decision, user : String) -> Unit raise {
  match decision {
    Allow(headers) => assert_true(headers == [("x-authenticated-user", user)])
    _ => fail("Expected the policy to allow the request")
  }
}

///|
test "simple policy restricts the fixture credential to one route" {
  let path = "/tenants/acme/orders/1"
  assert_identity(simple_policy(fixture_request(path)), "alice")
  assert_denied(simple_policy(fixture_request(path, token="")), 401)
  assert_denied(
    simple_policy(fixture_request(path, token="Bearer unknown")),
    401,
  )
  assert_denied(
    simple_policy(fixture_request(path, token="Bearer bob-demo")),
    403,
  )
  assert_denied(simple_policy(fixture_request(path, method_="DELETE")), 403)
  assert_denied(simple_policy(fixture_request("/tenants/acme/orders/2")), 403)
}

///|
test "workload identity grants only GET on routes marked for order reads" {
  let reader : @authz.PolicyAttributes = {
    source_principal: Some("spiffe://example.test/workload/orders-reader"),
    route_context: { "resource": "orders", "permission": "read" },
  }
  let request = fixture_request("/orders/view", token="")
  assert_identity(workload_policy(request, reader), "orders-reader")
  assert_denied(
    workload_policy({ ..request, http_method: "POST", }, reader),
    403,
  )
  for
    route in [
      Map([]),
      { "resource": "orders" },
      { "resource": "invoices", "permission": "read" },
      { "resource": "orders", "permission": "manage" },
    ] {
    assert_denied(
      workload_policy(request, { ..reader, route_context: route, }),
      403,
    )
  }
}

///|
test "JWT tenant reads require a known subject, GET and a canonical order path" {
  let claims = { "sub": "alice", "tenant": "acme" }
  let request = fixture_request("/tenants/acme/orders/42", token="")
  assert_identity(jwt_order_policy(request, claims), "alice")
  assert_denied(
    jwt_order_policy({ ..request, http_method: "POST", }, claims),
    403,
  )
  assert_denied(
    jwt_order_policy(
      { ..request, path: "/tenants/acme/orders/%34%32", },
      claims,
    ),
    403,
  )
  for
    rejected in [
      { "sub": "alice" },
      { "sub": "alice", "tenant": "" },
      { "sub": "", "tenant": "acme" },
      { "sub": "unknown", "tenant": "acme" },
    ] {
    assert_denied(jwt_order_policy(request, rejected), 403)
  }
}

///|
test "order routes require every configured scope and accept the tenant from the verified claims" {
  let read : @authz.PolicyAttributes = {
    source_principal: None,
    route_context: { "required_scopes": "orders:read" },
  }
  let audit = {
    ..read,
    route_context: { "required_scopes": "orders:read orders:audit" },
  }
  let order = fixture_request("/tenants/acme/orders/42", token="")
  let audited = { ..order, path: order.path + "/audit", }
  let alice = {
    "sub": "alice",
    "tenant": "acme",
    "scope": "profile orders:audit orders:read",
  }
  let bob = { "sub": "bob", "tenant": "other", "scope": "orders:read" }
  assert_identity(scoped_order_policy(order, read, alice), "alice")
  assert_identity(scoped_order_policy(audited, audit, alice), "alice")
  assert_identity(
    scoped_order_policy(
      { ..order, path: "/tenants/other/orders/1", },
      read,
      bob,
    ),
    "bob",
  )
  assert_denied(scoped_order_policy(order, read, bob), 403)
  assert_denied(jwt_order_policy(audited, alice), 403)
  for
    scope in [
      "orders:read", "orders:audit", "orders:reader orders:audit", "Orders:read orders:audit",
    ] {
    assert_denied(
      scoped_order_policy(audited, audit, {
        "sub": "alice",
        "tenant": "acme",
        "scope": scope,
      }),
      403,
    )
  }
  for
    path in [
      "/tenants/Acme/orders/42", "/tenants/acme/orders/%34%32/audit", "/tenants/acme/orders/42/audit/",
      "/tenants/acme/orders/42/audit/audit", "/tenants/acme/orders/42/audit?scope=orders:audit",
      "/tenants/acme/orders/42//audit",
    ] {
    assert_denied(scoped_order_policy({ ..order, path, }, audit, alice), 403)
  }
  assert_denied(
    scoped_order_policy({ ..audited, http_method: "POST", }, audit, alice),
    403,
  )
}

///|
test "scope policy separates malformed grants from errors in route requirements" {
  let attrs : @authz.PolicyAttributes = {
    source_principal: Some("alice"),
    route_context: Map([]),
  }
  let request = fixture_request("/tenants/acme/orders/1")
  request.headers["scope"] = "orders:read"
  request.headers["required_scopes"] = "orders:read"
  let valid = { "sub": "alice", "tenant": "acme", "scope": "orders:read" }
  for
    context in [
      Map([]),
      { "required_scopes": "" },
      { "required_scopes": "orders:read  orders:audit" },
      { "required_scopes": "orders:read\torders:audit" },
    ] {
    let broken = { ..attrs, route_context: context, }
    assert_true(scoped_order_policy(request, broken, valid) is Unavailable)
    for
      claims in [
        { "sub": "alice", "tenant": "acme" },
        { "sub": "alice", "tenant": "acme", "scope": "" },
        { "sub": "alice", "tenant": "acme", "scope": "orders:read " },
        {
          "sub": "alice",
          "tenant": "acme",
          "scope": "orders:read\torders:audit",
        },
        { "sub": "alice", "tenant": "other", "scope": "orders:read" },
        { "sub": "mallory", "tenant": "acme", "scope": "orders:read" },
        { "tenant": "acme", "scope": "orders:read" },
      ] {
      assert_denied(scoped_order_policy(request, broken, claims), 403)
    }
  }
}

///|
test "tenant relation grants only the member access" {
  let check = tenant_policy()
  assert_identity(check(fixture_request("/tenants/acme/orders/1")), "alice")
  assert_identity(
    check(fixture_request("/tenants/other/orders/42", token="Bearer bob-demo")),
    "bob",
  )
  assert_denied(check(fixture_request("/tenants/other/orders/1")), 403)
  assert_denied(
    check(fixture_request("/tenants/acme/orders/1", token="Bearer bob-demo")),
    403,
  )
  assert_denied(check(fixture_request("/tenants/acme/orders/1", token="")), 401)
  assert_denied(
    check(fixture_request("/tenants/acme/orders/1", token="Bearer unknown")),
    401,
  )
  assert_denied(
    check(fixture_request("/tenants/acme/orders/1", method_="POST")),
    403,
  )
}

///|
test "reject ambiguous and unrecognized route spellings" {
  let check = tenant_policy()
  for
    path in [
      "/tenants//orders/1", "/tenants/acme/orders/", "/tenants/acme/orders/1/", "/tenants/acme/orders/../1",
      "/tenants/acme/orders/%31", "/tenants/acme%2fother/orders/1", "/tenants/acme/orders/1?tenant=other",
      "/tenants/acme/orders/1;tenant=other", "/tenants/acme/orders/１", "/tenants/acme/orders/1\\x",
    ] {
    assert_denied(check(fixture_request(path)), 403)
  }
}

///|
test "client identity headers cannot substitute for the fixture credential" {
  let request : @authz.Request = {
    http_method: "GET",
    path: "/tenants/acme/orders/1",
    headers: { "x-authenticated-user": "alice" },
  }
  assert_denied(simple_policy(request), 401)
  assert_denied(tenant_policy()(request), 401)
}

///|
async test "directory policy checks credentials and route before network access" {
  assert_denied(
    directory_policy(fixture_request("/tenants/acme/orders/1", token="")),
    401,
  )
  assert_denied(
    directory_policy(
      fixture_request("/tenants/acme/orders/1", method_="DELETE"),
    ),
    403,
  )
  assert_denied(
    directory_policy(fixture_request("/tenants/%61cme/orders/1")),
    403,
  )
}

///|
test "route policy applies permissions from Envoy to authenticated readers and managers" {
  let read : Map[String, String] = {
    "resource": "orders",
    "permission": "read",
  }
  let manage : Map[String, String] = {
    "resource": "orders",
    "permission": "manage",
  }
  let alice = fixture_request("/arbitrary-alias")
  let bob = fixture_request("/arbitrary-alias", token="Bearer bob-demo")
  assert_identity(route_policy(alice, read), "alice")
  assert_identity(route_policy(bob, read), "bob")
  assert_identity(route_policy(bob, manage), "bob")
  assert_denied(route_policy(alice, manage), 403)
  assert_denied(
    route_policy(fixture_request("/orders", method_="POST"), read),
    403,
  )
  assert_denied(route_policy(fixture_request("/orders", token=""), read), 401)
}

///|
test "unusable route configuration stays denied despite client headers" {
  let alice = fixture_request("/orders")
  alice.headers["resource"] = "orders"
  alice.headers["permission"] = "read"
  let contexts : Array[Map[String, String]] = [
    Map([]),
    { "permission": "read" },
    { "resource": "orders" },
    { "resource": "", "permission": "read" },
    { "resource": "orders", "permission": "" },
    { "resource": "billing", "permission": "read" },
    { "resource": "orders", "permission": "audit" },
    { "resource": "orders", "permission": "manage" },
  ]
  for context in contexts {
    assert_denied(route_policy(alice, context), 403)
  }
}

///|
test "order authentication age includes both window endpoints" {
  for value in [1000.0, 700.0] {
    assert_true(recently_authenticated(Some(value), 1000.0))
  }
  for value in [699.0, 1001.0, 999.5, -1.0] {
    assert_false(recently_authenticated(Some(value), 1000.0))
  }
  assert_false(recently_authenticated(None, 1000.0))
}

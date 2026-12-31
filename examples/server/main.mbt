///|
async fn read_tls_input(path : String, description : String) -> Bytes {
  @fs.read_file(path).binary() catch {
    _ => fail("Could not read " + description)
  }
}

///|
async fn main {
  let args = @env.args()
  let allowed_headers = ["authorization"]
  let identity_headers = ["x-authenticated-user"]
  if args is [_, "trace"] {
    let traces : @async.Queue[@authz.TraceParent] = @async.Queue::Queue(
      kind=DiscardLatest(128),
    )
    let service = @authz.Service::new(
      request => {
        if request.trace_parent() is Some(parent) {
          ignore(traces.try_put(parent)) catch {
            _ => ()
          }
        }
        simple_policy(request)
      },
      allowed_headers=["authorization", "traceparent"],
      identity_headers~,
    ).without_upstream_authorization()
    @async.any([
      () => @transport.serve(service, host="127.0.0.1", port=19001),
      () => {
        for ;; {
          let parent = traces.get()
          @stdio.stdout.write(
            "trace_id=\{parent.trace_id} parent_id=\{parent.parent_id} sampled=\{parent.sampled()}\n",
          ) catch {
            _ => ()
          }
        }
      },
    ])
    return
  }
  if args is [_, "mtls", ..] {
    guard args is [_, _, chain, key, ca] else {
      fail("Usage: server mtls <chain.pem> <key.pem> <client-ca.pem>")
    }
    let tls = @transport.mutual_tls(
      read_tls_input(chain, "server certificate chain"),
      read_tls_input(key, "server private key"),
      read_tls_input(ca, "client CA bundle"),
    )
    let service = @authz.Service::new(
      simple_policy,
      allowed_headers~,
      identity_headers~,
    )
    @transport.new_server(service).serve(host="127.0.0.1", port=19001, tls~)
    return
  }
  if args is [_, mode, first, second, ..] &&
    (mode == "shared-capacity" || mode == "supervised-capacity") {
    let a = parse_readiness_port(first)
    let b = parse_readiness_port(second)
    guard a != b else { fail("Listener ports must be distinct") }
    let metrics_port = match args {
      [_, _, _, _] => None
      [_, _, _, _, text] => {
        let port = parse_readiness_port(text)
        guard port != a && port != b else {
          fail("Metrics port must be distinct")
        }
        Some(port)
      }
      _ => fail("Usage: server " + mode + " <port> <port> [metrics-port]")
    }
    let capacity = @transport.PolicyCapacity::new(3)
    let policy = @authz.AsyncService::new(
      directory_policy,
      allowed_headers~,
      identity_headers~,
    )
    let readiness = @transport.Readiness::new()
    let primary = readiness.new_async_server(
      policy,
      max_in_flight=2,
      policy_timeout_ms=4000,
      shared_capacity=capacity,
    )
    let secondary = @transport.new_reloadable_async_server(
      policy,
      readiness~,
      max_in_flight=2,
      policy_timeout_ms=4000,
      shared_capacity=capacity,
    )
    readiness.set_ready(true)
    let listeners : Array[async () -> Unit] = [
      () => primary.serve(port=a),
      () => secondary.server.serve(port=b),
    ]
    if metrics_port is Some(port) {
      listeners.push(() => {
        serve_metrics(
          () => capacity.prometheus_text() + readiness.prometheus_text(),
          port~,
        )
      })
    }
    @async.with_task_group(group => {
      if mode == "supervised-capacity" {
        group.spawn_bg(no_wait=true, () => {
          supervise_capacity(@stdio.stdin, readiness, capacity, message => {
            @stdio.stdout.write(message + "\n")
          })
        })
      }
      @async.any(listeners)
    })
    return
  }
  if args is [_, "async"] || args is [_, "async", "--metrics"] {
    let service = @authz.AsyncService::new(
      directory_policy,
      allowed_headers~,
      identity_headers~,
    )
    if args is [_, _, "--metrics"] {
      let metrics = @authz.CheckMetrics::new()
      @async.any([
        () => serve_directory(service.with_metrics(metrics)),
        () => serve_metrics(() => metrics.prometheus_text()),
      ])
    } else {
      serve_directory(service)
    }
    return
  }
  if args is [_, "reload"] {
    serve_reloadable_orders()
    return
  }
  if args is [_, "reload-versioned", .. rest] {
    serve_versioned_orders(revision_port_arg(rest))
    return
  }
  if args is [_, "checkpoint-init", directory] {
    let store = @transport.CheckpointStore::initialize(directory, {
      revision: 0UL,
      payload: b"empty",
    })
    store.close()
    return
  }
  if args is [_, "reload-checkpoint", directory, .. rest] {
    serve_checkpoint_orders(directory, checkpoint_options(rest))
    return
  }
  if args is [_, "reload-checkpoint-async", directory, .. rest] {
    let (options, stale_mode, limit) = async_checkpoint_options(rest)
    serve_checkpoint_orders(
      directory,
      options,
      directory_limit=limit,
      stale_mode~,
    )
    return
  }
  if args is [_, "metrics"] {
    let metrics = @authz.CheckMetrics::new()
    let service = @authz.Service::new(
        orders_with_maintenance,
        allowed_headers~,
        identity_headers~,
      )
      .without_upstream_authorization()
      .with_metrics(metrics)
    @async.any([
      () => @transport.serve(service, host="127.0.0.1", port=19001),
      () => serve_metrics(() => metrics.prometheus_text()),
    ])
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
    [_, "bearer-no-store"] =>
      @authz.Service::new(
        orders_with_maintenance,
        allowed_headers~,
        identity_headers~,
      )
      .with_bearer_challenge("orders")
      .with_denial_no_store()
      .without_upstream_authorization()
    [_, "problems"] =>
      @authz.Service::new(
        orders_with_maintenance,
        allowed_headers~,
        identity_headers~,
      )
      .with_bearer_challenge("orders")
      .with_denial_problem(401, detail="Provide an order access token.")
      .with_denial_problem(
        403,
        detail="This account cannot read the requested order.",
      )
      .without_upstream_authorization()
    [_, "session"] =>
      @authz.Service::new(
        request => {
          let user = match request.cookie("orders_session") {
            Some("alice-session") => Some("alice")
            Some("bob-session") => Some("bob")
            _ => None
          }
          read_demo_order(request, user)
        },
        allowed_headers=["cookie"],
        identity_headers~,
      ).without_upstream_credentials(["cookie", "authorization"])
    [_, mode] if mode == "credentials" || mode == "api-key" => {
      let header = if mode == "api-key" { "api-key" } else { "x-api-key" }
      @authz.Service::new(
        request => read_demo_order(request, api_key_user(request, header)),
        allowed_headers=[header],
        identity_headers~,
      ).without_upstream_credentials([
        "authorization", "cookie", "x-api-key", "x-orders-token", "api-key",
      ])
    }
    [_, "paired-credentials"] =>
      @authz.Service::new(
        request => {
          guard demo_user(request) is Some(user) &&
            api_key_user(request, "api-key") == Some(user) else {
            return Deny(401)
          }
          read_demo_order(request, Some(user))
        },
        allowed_headers=[],
        identity_headers~,
      ).with_consumed_credentials(["authorization", "api-key"])
    [_, "tenant"] =>
      @authz.Service::new(
        tenant_policy(),
        allowed_headers=[],
        identity_headers~,
      )
      .with_consumed_credentials(["authorization"])
      .with_bearer_challenge("orders")
      .with_denial_no_store()
    [_, "route"] =>
      @authz.Service::with_context(
        route_policy,
        allowed_context_keys=["resource", "permission"],
        allowed_headers~,
        identity_headers~,
      )
    [_, "principal"] =>
      @authz.Service::with_attributes(
        workload_policy,
        allowed_context_keys=["resource", "permission"],
        allowed_headers=[],
        identity_headers~,
      )
    [_, "jwt"] =>
      @authz.Service::with_jwt_claims(
        (request, _, claims) => jwt_order_policy(request, claims),
        payload_key="orders",
        allowed_claims=["sub", "tenant"],
        allowed_headers=[],
        identity_headers~,
      ).without_upstream_authorization()
    [_, "scopes"] =>
      @authz.Service::with_jwt_claims(
        scoped_order_policy,
        payload_key="orders",
        allowed_claims=["sub", "tenant", "scope"],
        allowed_context_keys=["required_scopes", "required_any_scopes"],
        allowed_headers=[],
        identity_headers~,
      ).without_upstream_authorization()
    [_, "scope-array"] =>
      @authz.Service::with_jwt_fields(
        scoped_array_order_policy,
        payload_key="orders",
        string_claims=["sub", "tenant"],
        string_list_claims=["scp"],
        allowed_context_keys=["required_scopes", "required_any_scopes"],
        allowed_headers=[],
        identity_headers~,
      ).without_upstream_authorization()
    [_, mode] if mode == "recent-auth" || mode == "recent-mfa" =>
      @authz.Service::with_jwt_fields(
        (request, _, fields) => {
          guard (
              mode == "recent-auth" || fields.string_list_contains("amr", "mfa")
            ) &&
            fields.authenticated_within(
              now_seconds=@env.now() / 1000UL,
              max_age_seconds=300UL,
            ) &&
            jwt_order_user(
              request,
              fields.string("sub"),
              fields.string("tenant"),
            )
            is Some(user) else {
            return Deny(403)
          }
          Allow([("x-authenticated-user", user)])
        },
        payload_key="orders",
        string_claims=["sub", "tenant"],
        string_list_claims=if mode == "recent-mfa" { ["amr"] } else { [] },
        number_claims=["auth_time"],
        allowed_headers=[],
        identity_headers~,
      ).without_upstream_authorization()
    [_, "order-access"] =>
      @authz.Service::with_jwt_fields(
        (request, _, fields) => {
          guard fields.boolean("orders_enabled") == Some(true) &&
            jwt_order_user(
              request,
              fields.string("sub"),
              fields.string("tenant"),
            )
            is Some(user) else {
            return Deny(403)
          }
          Allow([("x-authenticated-user", user)])
        },
        payload_key="orders",
        string_claims=["sub", "tenant"],
        string_list_claims=[],
        bool_claims=["orders_enabled"],
        allowed_headers=[],
        identity_headers~,
      ).without_upstream_authorization()
    [_, "roles"] =>
      @authz.Service::with_jwt_fields(
        role_order_policy,
        payload_key="orders",
        string_claims=["sub", "tenant"],
        string_list_claims=["roles"],
        allowed_headers=[],
        identity_headers~,
      ).without_upstream_authorization()
    _ =>
      fail(
        "Usage: server simple | trace | bearer | bearer-no-store | problems | session | credentials | api-key | paired-credentials | tenant | async | shared-capacity <port> <port> [metrics-port] | supervised-capacity <port> <port> [metrics-port] | route | principal | jwt | scopes | scope-array | roles | recent-auth | recent-mfa | order-access | reload | reload-versioned [revision-port] | checkpoint-init <directory> | reload-checkpoint-async <directory> [--cancel-stale-checks | --manual-stale-cancellation] [--max-in-flight <limit>] [checkpoint options] | reload-checkpoint <directory> [revision-port] [--grpc-port <port>] [--strict-revisions] [--write-policy revision|identity|read-only] [--max-updates <limit>] [--queue-timeout-ms <ms>] [--ready-at-revision <revision> | --ready-at-identity <revision> <sha256>] [--min-revision <revision> | --require-identity <revision> <sha256>] | metrics | readiness [port] | mtls <chain.pem> <key.pem> <client-ca.pem>",
      )
  }
  @transport.serve(service, host="127.0.0.1", port=19001)
}

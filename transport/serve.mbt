///|
let authorization_service_name = "envoy.service.auth.v3.Authorization"

///|
let check_path : String = "/" + authorization_service_name + "/Check"

///|
fn fail_check(ctx : @stream.RpcContext, error : @authz.CheckError) -> Unit {
  let (code, message) : (@wire.Status, String) = match error {
    @authz.CheckError::InvalidRequest =>
      (InvalidArgument, "invalid CheckRequest")
    @authz.CheckError::RequestTooLarge =>
      (ResourceExhausted, "CheckRequest exceeds 64 KiB")
    @authz.CheckError::InvalidDecision =>
      (Internal, "invalid authorization decision")
    @authz.CheckError::PolicyUnavailable =>
      (Unavailable, "authorization policy unavailable")
  }
  ctx.fail(code.code(), message)
}

///|
fn configured_server(readiness : Readiness?) -> @grpc.GrpcServer {
  let server = @grpc.GrpcServer::new()
  server.set_max_message_size(recv=65536, send=65536)
  if readiness is Some(state) {
    server.register_health(state.health)
  }
  server
}

///|
fn admit_check(
  readiness : Readiness?,
  ctx : @stream.RpcContext,
  count : Int32,
) -> Bool {
  if readiness is Some(state) &&
    !(state.health.check(authorization_service_name) is Serving) {
    ctx.fail(
      @wire.Status::Unavailable.code(),
      "authorization service not ready",
    )
    return false
  }
  if count != 1 {
    ctx.fail(@wire.Status::InvalidArgument.code(), "Check expects one request")
    return false
  }
  true
}

///|
/// Create a native gRPC server with Authorization.Check registered and a
/// 64 KiB send/receive message limit. Call bind(port=0) to obtain a listening
/// address, then serve() to use that listener. For a TLS listener, supply a
/// moonrpc-compatible TLS server configured for ALPN h2 at bind or serve.
/// Call graceful_stop() from another task to drain in-flight calls.
pub fn new_server(service : @authz.Service) -> @grpc.GrpcServer {
  make_server(() => service, None)
}

///|
fn make_server(
  current_service : () -> @authz.Service,
  readiness : Readiness?,
) -> @grpc.GrpcServer {
  let server = configured_server(readiness)
  server.add_interceptor((info, ctx, requests, next) => {
    if info.path == check_path &&
      !admit_check(readiness, ctx, requests.length()) {
      return []
    }
    next(requests)
  })
  server.register_unary(check_path, (ctx, request) => {
    let service = current_service()
    service.check(request) catch {
      error => {
        fail_check(ctx, error)
        b""
      }
    }
  })
  server
}

///|
/// Serve Envoy v3 Authorization.Check on a native HTTP/2 cleartext listener.
/// The default loopback address is suitable for a local Envoy sidecar.
/// Cancellation of the enclosing task closes the listener and its connections.
pub async fn serve(
  service : @authz.Service,
  host~ : String = "127.0.0.1",
  port~ : Int32 = 9001,
) -> Unit {
  new_server(service).serve(host~, port~)
}

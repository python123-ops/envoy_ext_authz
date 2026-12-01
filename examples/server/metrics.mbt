///|
async fn serve_metrics(metrics : @authz.CheckMetrics) -> Unit {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:19006"))
  defer server.close()
  server.run_forever(allow_failure=true, max_connections=16) <| ((req, _, conn) => {
    if req.path != "/metrics" {
      conn.send_response(404, "Not Found")
    } else if req.meth != Get {
      conn.send_response(405, "Method Not Allowed", extra_headers={
        "Allow": "GET",
      })
    } else {
      conn.send_response(200, "OK", extra_headers={
        "Content-Type": "text/plain; version=0.0.4; charset=utf-8",
        "Cache-Control": "no-store",
      })
      conn.write_string(metrics.prometheus_text())
    }
  })
}

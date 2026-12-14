///|
async fn serve_metrics(render : () -> String, port~ : Int32 = 19006) -> Unit {
  serve_text_endpoint(port, { "/metrics": render })
}

///|
async fn serve_text_endpoint(
  port : Int32,
  routes : Map[String, () -> String],
) -> Unit {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:\{port}"))
  defer server.close()
  server.run_forever(allow_failure=true, max_connections=16) <| ((req, _, conn) => {
    guard routes.get(req.path) is Some(render) else {
      conn.send_response(404, "Not Found")
      return
    }
    if req.meth != Get {
      conn.send_response(405, "Method Not Allowed", extra_headers={
        "Allow": "GET",
      })
    } else {
      let content_type = if req.path == "/metrics" {
        "text/plain; version=0.0.4; charset=utf-8"
      } else {
        "text/plain; charset=utf-8"
      }
      conn.send_response(200, "OK", extra_headers={
        "Content-Type": content_type,
        "Cache-Control": "no-store",
      })
      conn.write_string(render())
    }
  })
}

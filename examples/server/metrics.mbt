///|
async fn serve_metrics(render : () -> String, port~ : Int32 = 19006) -> Unit {
  serve_text_endpoint(
    port, "/metrics", "text/plain; version=0.0.4; charset=utf-8", render,
  )
}

///|
async fn serve_text_endpoint(
  port : Int32,
  path : String,
  content_type : String,
  render : () -> String,
) -> Unit {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:\{port}"))
  defer server.close()
  server.run_forever(allow_failure=true, max_connections=16) <| ((req, _, conn) => {
    if req.path != path {
      conn.send_response(404, "Not Found")
    } else if req.meth != Get {
      conn.send_response(405, "Method Not Allowed", extra_headers={
        "Allow": "GET",
      })
    } else {
      conn.send_response(200, "OK", extra_headers={
        "Content-Type": content_type,
        "Cache-Control": "no-store",
      })
      conn.write_string(render())
    }
  })
}

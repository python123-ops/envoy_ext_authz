///|
#derive(Debug)
pub(all) suberror AsyncServerConfigError {
  InvalidPolicyTimeout
  InvalidMaxInFlight
  ConflictingStaleCancellationModes
}

///|
let default_policy_timeout_ms : Int32 = 250

///|
let default_max_in_flight : Int32 = 64

///|
priv struct AsyncResultGuard {
  readiness : Readiness?
  mut current : CheckBatch
  previous : Map[(UInt64, UInt64), CheckBatch]
  mut replacements : UInt64
  mut discarded : UInt64
  manual : Bool
  replaced : @cond_var.Cond?
  mut cancelled : UInt64
}

///|
/// Compare both counters on the same event loop before handing the response
/// to the transport. A withdrawal followed by immediate recovery still counts.
async fn AsyncResultGuard::check(
  self : AsyncResultGuard,
  service : @authz.AsyncService,
  ctx : @stream.RpcContext,
  request : Bytes,
  timeout_ms : Int32,
) -> Bytes? {
  let readiness = self.readiness
  let batch = self.current_batch()
  batch.pending += 1
  defer self.release_batch(batch)
  let (replacements, withdrawals) = batch.key
  let outcome = if self.manual || self.replaced is Some(_) {
    // Check the generation before waiting so an early broadcast cannot be lost.
    // Outer None means superseded. The inner None is a policy timeout.
    let pending : Result[Bytes, @authz.CheckError]?? = @async.with_task_group(group => {
      if batch.cancel_signal is Some(signal) {
        if batch.cancel_requested {
          return None
        }
        group.spawn_bg(no_wait=true, () => {
          while !batch.cancel_requested {
            signal.wait()
          }
          group.return_immediately(None)
        })
      } else if self.replaced is Some(replaced) {
        if self.replacements != replacements ||
          (readiness is Some(gate) && gate.withdrawals != withdrawals) {
          return None
        }
        group.spawn_bg(no_wait=true, () => {
          while self.replacements == replacements {
            replaced.wait()
          }
          group.return_immediately(None)
        })
        if readiness is Some(gate) {
          group.spawn_bg(no_wait=true, () => {
            while gate.withdrawals == withdrawals {
              gate.withdrawn.wait()
            }
            group.return_immediately(None)
          })
        }
      }
      Some(timed_policy(service, request, timeout_ms))
    })
    guard pending is Some(result) else {
      self.cancelled += 1UL
      ctx.fail(@wire.Status::Unavailable.code(), "authorization policy changed")
      return None
    }
    result
  } else {
    timed_policy(service, request, timeout_ms)
  }
  let response = finish_policy(ctx, outcome)
  guard response is Some(_) else { return None }
  if replacements != self.replacements ||
    (readiness is Some(gate) && withdrawals != gate.withdrawals) {
    self.discarded += 1UL
    ctx.fail(@wire.Status::Unavailable.code(), "authorization policy changed")
    return None
  }
  response
}

///|
async fn timed_policy(
  service : @authz.AsyncService,
  request : Bytes,
  timeout_ms : Int32,
) -> Result[Bytes, @authz.CheckError]? {
  let started = @bench.monotonic_clock_start()
  let result : Result[Bytes, @authz.CheckError]? = @async.with_timeout_opt(
    timeout_ms,
    () => Ok(service.check(request)) catch { error => Err(error) },
  )
  // A synchronous section of an async callback can delay the timer.
  // Check the service's own budget again before accepting its result.
  let elapsed_us = @bench.monotonic_clock_end(started)
  if elapsed_us < timeout_ms.to_double() * 1000.0 {
    result
  } else {
    None
  }
}

///|
fn finish_policy(
  ctx : @stream.RpcContext,
  result : Result[Bytes, @authz.CheckError]?,
) -> Bytes? {
  guard result is Some(checked) else {
    ctx.fail(
      @wire.Status::DeadlineExceeded.code(),
      "authorization policy timed out",
    )
    return None
  }
  match checked {
    Ok(bytes) => Some(bytes)
    Err(error) => {
      fail_check(ctx, error)
      None
    }
  }
}

///|
/// Register an asynchronous Authorization.Check policy on a native gRPC server.
/// The policy timeout starts when a decoded gRPC message is admitted. The
/// transport independently enforces the peer's grpc-timeout and cancels the
/// handler when the stream closes. The concurrency limit covers the server
/// instance across connections. Saturation returns RESOURCE_EXHAUSTED.
/// Moonrpc invokes this asynchronous handler directly, bypassing registered
/// unary interceptors. Apply authorization checks inside the policy callback.
pub fn new_async_server(
  service : @authz.AsyncService,
  policy_timeout_ms~ : Int32 = default_policy_timeout_ms,
  max_in_flight~ : Int32 = default_max_in_flight,
  shared_capacity? : PolicyCapacity,
) -> @grpc.GrpcServer raise AsyncServerConfigError {
  make_async_server(
    () => service,
    None,
    policy_timeout_ms,
    max_in_flight,
    shared_capacity,
  )
}

///|
fn make_async_server(
  current_service : () -> @authz.AsyncService,
  readiness : Readiness?,
  policy_timeout_ms : Int32,
  max_in_flight : Int32,
  shared_capacity : PolicyCapacity?,
  result_guard? : AsyncResultGuard,
) -> @grpc.GrpcServer raise AsyncServerConfigError {
  guard policy_timeout_ms > 0 else { raise InvalidPolicyTimeout }
  guard max_in_flight > 0 else { raise InvalidMaxInFlight }
  let server = configured_server(readiness)
  let mut in_flight = 0
  server.register_handler(
    check_path,
    Pushed((ctx, requests, out) => {
      guard admit_check(readiness, ctx, requests.length()) else {
        return (out.finish)()
      }
      let listener_full = in_flight >= max_in_flight
      let admitted = match shared_capacity {
        Some(budget) => budget.try_acquire(listener_full~)
        None => !listener_full
      }
      guard admitted else {
        ctx.fail(
          @wire.Status::ResourceExhausted.code(),
          "authorization policy is busy",
        )
        return (out.finish)()
      }
      let response = {
        in_flight += 1
        defer {
          in_flight -= 1
          if shared_capacity is Some(budget) {
            budget.release()
          }
        }
        let service = current_service()
        match result_guard {
          None =>
            finish_policy(
              ctx,
              timed_policy(service, requests[0], policy_timeout_ms),
            )
          Some(g) => g.check(service, ctx, requests[0], policy_timeout_ms)
        }
      }
      if response is Some(bytes) {
        (out.send)([bytes])
      }
      (out.finish)()
    }),
  )
  server
}

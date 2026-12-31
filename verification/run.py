"""Exercise the MoonBit authorization service through a real local Envoy (Linux)."""

import argparse
import base64
import copy
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import platform
import re
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time

import yaml


CONFIG = Path(__file__).with_name("envoy.yaml")
IDENTITY_CONFIG = Path(__file__).resolve().parents[1] / "examples/gateway-identity/envoy.yaml"
CLIENT_TLS = Path(__file__).resolve().parents[1] / "examples/client-principal/downstream-tls.yaml"
JWT_FILTER = Path(__file__).resolve().parents[1] / "examples/jwt-claims/jwt-authn.yaml"
OAUTH_SCOPES = Path(__file__).resolve().parents[1] / "examples/oauth-scopes/virtual-host.yaml"
ORDERS_HOST = "orders.example.test"
READER_URI = "spiffe://example.test/workload/orders-reader"
ORDER = "/tenants/acme/orders/1"
HEADERS = {"Authorization": "Bearer alice-demo"}


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def do_GET(self):
        self.send_order(write_body=True)

    def do_HEAD(self):
        self.send_order(write_body=False)

    def send_order(self, *, write_body):
        with self.server.lock:
            self.server.requests += 1
            self.server.requests_with_authorization += int("Authorization" in self.headers)
        identity = self.headers.get_all("x-authenticated-user", [])
        body = json.dumps(identity).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if write_body:
            self.wfile.write(body)

    def log_message(self, *args):
        pass


@contextmanager
def business_upstream(port, handler):
    with ThreadingHTTPServer(("127.0.0.1", port), handler) as upstream:
        upstream.requests = 0
        upstream.requests_with_authorization = 0
        upstream.lock = threading.Lock()
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        try:
            yield upstream
        finally:
            upstream.shutdown()
            thread.join()


class DirectoryHandler(BaseHTTPRequestHandler):
    """Local permission directory used by the async policy example."""

    def do_GET(self):
        directory = self.server
        directory.lookups.append(self.path)
        if any(name in self.headers for name in (
            "Authorization", "Proxy-Authorization", "x-authenticated-user"
        )):
            directory.received_credentials = True
        if self.path == "/allow/alice" and not directory.release_alice.is_set():
            directory.alice_waiting.release()
            directory.release_alice.wait(directory.hold_timeout)
            directory.alice_resumed.release()
        status, body = directory.entries.get(self.path, (404, b""))
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass  # A timed-out policy has already closed the client connection.

    def log_message(self, *args):
        pass


@contextmanager
def permission_directory(hold_timeout=3):
    with ThreadingHTTPServer(("127.0.0.1", 19003), DirectoryHandler) as directory:
        directory.entries = {"/allow/alice": (200, b"acme"), "/allow/bob": (200, b"other")}
        directory.lookups = []
        directory.hold_timeout = hold_timeout
        directory.received_credentials = False
        directory.alice_waiting = threading.Semaphore(0)
        directory.alice_resumed = threading.Semaphore(0)
        directory.release_alice = threading.Event()
        directory.release_alice.set()
        worker = threading.Thread(target=directory.serve_forever, daemon=True)
        worker.start()
        try:
            yield directory
        finally:
            directory.release_alice.set()
            directory.shutdown()
            worker.join()


@contextmanager
def running(command, log, port, *, stdin=None, cwd=None):
    with log.open("wb") as output, subprocess.Popen(
        command, cwd=cwd, stdin=stdin, stdout=output, stderr=subprocess.STDOUT
    ) as process:
        try:
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f"{command[0]} exited: {log.read_text()[-3000:]}")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise TimeoutError(f"listener {port} did not start")
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(4)
                except subprocess.TimeoutExpired:
                    process.kill()


def call(conn, path=ORDER, headers=HEADERS, *, method="GET"):
    conn.request(method, path, headers=headers)
    response = conn.getresponse()
    return response, response.read()


def call_gateway(path=ORDER, headers=HEADERS, *, tls_context=None, method="GET"):
    conn = http.client.HTTPConnection("127.0.0.1", 19000, timeout=3)
    try:
        if tls_context is not None:
            conn.connect()
            conn.sock = tls_context.wrap_socket(conn.sock, server_hostname=ORDERS_HOST)
        if method == "HEAD":
            conn.request("HEAD", path, headers={**headers, "Connection": "close"})
            with conn.getresponse() as response:
                # HTTPResponse.read() discards HEAD bodies by design. Check the
                # buffered socket after its parsed headers, including read-ahead.
                # EOF proves zero wire bytes; one byte is enough to fail the test.
                prefix = response.fp.read(1)
            return response, prefix
        return call(conn, path, headers, method=method)
    finally:
        conn.close()


def verify_request(upstream, name, expected, *, path=ORDER, headers=HEADERS, user=None,
                   challenges=None, upstream_authorization=None, tls_context=None, method="GET", inspect_response=None):
    before = upstream.requests
    before_authorization = upstream.requests_with_authorization
    response, body = call_gateway(path, headers, tls_context=tls_context, method=method)
    status = response.status
    arrived = upstream.requests - before
    if status != expected or arrived != int(expected == 200):
        raise AssertionError(f"{name}: got HTTP {status}, upstream delta {arrived}, {body!r}")
    case = {"case": name, "http": status, "upstream_requests": arrived}
    if user is not None:
        identities = json.loads(body)
        if identities != [user]:
            raise AssertionError(f"{name}: upstream identity {body!r}")
        case["upstream_identity"] = identities[0]
    if challenges is not None:
        actual = response.headers.get_all("WWW-Authenticate", [])
        if actual != challenges:
            raise AssertionError(f"{name}: incorrect WWW-Authenticate field(s)")
        case["www_authenticate_count"] = len(actual)
    if upstream_authorization is not None:
        count = upstream.requests_with_authorization - before_authorization
        if arrived != 1 or count != int(upstream_authorization):
            raise AssertionError(f"{name}: unexpected Authorization presence at upstream")
        case["upstream_authorization_present"] = bool(count)
    if inspect_response is not None:
        case.update(inspect_response(response, body))
    return case


def verify_async(upstream):
    cases = []
    def check_concurrency(name, current, peak):
        response, body = fetch_admin_text("/metrics")
        lines = body.decode("utf-8").splitlines()
        if response.status != 200 or any(lines.count(f"{metric} {value}") != 1 for metric, value in [
            ("envoy_ext_authz_checks_in_flight", current), ("envoy_ext_authz_checks_in_flight_peak", peak),
        ]):
            raise AssertionError(f"{name}: expected current={current}, peak={peak}")
        cases.append({"case": name, "in_flight": current, "peak_in_flight": peak})
    with permission_directory() as directory:
        cases.append(verify_request(upstream, "unauthenticated request skips directory", 401, headers={}))
        if directory.lookups:
            raise AssertionError("anonymous request reached permission directory")
        cases.append(verify_request(upstream, "directory authorizes owner", 200, user="alice"))
        cases.append(verify_request(upstream, "directory denies other tenant", 403,
                                    path="/tenants/other/orders/1"))
        for reply, expected, name in [
            ((404, b""), 403, "unknown directory principal"),
            ((503, b""), 503, "directory service error"),
            ((200, b"acme\n"), 503, "malformed directory reply"),
            ((200, b"a" * 4096), 503, "oversize directory reply"),
        ]:
            directory.entries["/allow/alice"] = reply
            cases.append(verify_request(upstream, name, expected))
        directory.entries["/allow/alice"] = (200, b"acme")

        # Hold one dependency lookup open. Bob must finish before we release
        # Alice, and Alice must then resume with her own identity.
        before = upstream.requests
        directory.release_alice.clear()
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending = pool.submit(call_gateway)
            try:
                if not directory.alice_waiting.acquire(timeout=2):
                    raise AssertionError("policy did not reach permission directory")
                response, body = call_gateway("/tenants/other/orders/1",
                                             {"Authorization": "Bearer bob-demo"})
                if response.status != 200 or json.loads(body) != ["bob"] or pending.done():
                    raise AssertionError("independent authorization failed while first lookup waited")
                second = pool.submit(call_gateway)
                if not directory.alice_waiting.acquire(timeout=2):
                    raise AssertionError("second policy did not reach permission directory")
                calls_at_capacity = len(directory.lookups)
                cases.append(verify_request(upstream, "async policy at capacity", 503))
                check_concurrency("two admitted checks reach the concurrency peak", 2, 2)
                if len(directory.lookups) != calls_at_capacity:
                    raise AssertionError("overloaded request reached permission directory")
            finally:
                directory.release_alice.set()
            for future in (pending, second):
                response, body = future.result(timeout=3)
                if response.status != 200 or json.loads(body) != ["alice"]:
                    raise AssertionError("suspended authorization failed to resume correctly")
        if upstream.requests != before + 3:
            raise AssertionError("wrong number of concurrent requests reached the upstream")
        cases.append({"case": "suspended and independent authorizations", "http": 200,
                      "upstream_requests": 3})
        check_concurrency("concurrency peak survives completed checks", 0, 2)

        directory.release_alice.clear()
        try:
            cases.append(verify_request(upstream, "permission directory timeout", 503))
        finally:
            directory.release_alice.set()
        cases.append(verify_request(upstream, "authorized after timeout", 200, user="alice"))
        if directory.received_credentials:
            raise AssertionError("gateway credentials were forwarded to the directory")
    cases.append(verify_request(upstream, "permission directory offline", 503))
    return cases


def verify_route(upstream, envoy, tmp):
    host = {"Host": "orders.example.test"}
    alice = {**host, **HEADERS}
    bob = {**host, "Authorization": "Bearer bob-demo"}
    with running(envoy + [str(CONFIG)], tmp / "routes-envoy.log", 19000):
        cases = [
            verify_request(upstream, "virtual host grants read", 200,
                           path="/orders/view", headers=alice, user="alice"),
            verify_request(upstream, "route overrides read with manage", 403,
                           path="/orders/manage", headers=alice),
            verify_request(upstream, "manager receives inherited resource and route permission", 200,
                           path="/orders/manage", headers=bob, user="bob"),
            verify_request(upstream, "client permission header cannot weaken route", 403,
                           path="/orders/manage", headers={**alice, "permission": "read"}),
            verify_request(upstream, "route requires a credential", 401,
                           path="/orders/view", headers=host),
            verify_request(upstream, "unconfigured host has no permission", 403,
                           path="/orders/view", headers=HEADERS),
            verify_request(upstream, "headers cannot supply missing route context", 403,
                           path="/orders/view", headers={**HEADERS, "resource": "orders", "permission": "read"}),
        ]
    # Keep the authorization process running. Change only Envoy's required
    # permission and repeat the same request, including its original URL.
    config = yaml.safe_load(CONFIG.read_text())
    hosts = http_manager(config)["route_config"]["virtual_hosts"]
    orders_host = next(vhost for vhost in hosts if "orders.example.test" in vhost["domains"])
    settings = orders_host["typed_per_filter_config"]["envoy.filters.http.ext_authz"]["check_settings"]
    settings["context_extensions"]["permission"] = "manage"
    updated = tmp / "updated-routes.yaml"
    updated.write_text(yaml.safe_dump(config))
    with running(envoy + [str(updated)], tmp / "updated-routes.log", 19000):
        cases.append(verify_request(upstream, "same request after tightening route permission", 403,
                                    path="/orders/view", headers=alice))
        cases.append(verify_request(upstream, "manager can use reconfigured route", 200,
                                    path="/orders/view", headers=bob, user="bob"))
    return cases


def verify_shared_capacity(args, tmp, upstream, envoy):
    # Pin each gateway entry to a distinct gRPC listener for deterministic admission checks.
    config = yaml.safe_load(CONFIG.read_text())
    resources = config["static_resources"]
    listener = resources["listeners"].pop()
    authz = next(c for c in resources["clusters"] if c["name"] == "authz")
    resources["clusters"].remove(authz)
    endpoints = []
    for index in range(4):
        cluster = copy.deepcopy(authz)
        name = f"authz_{index}"
        cluster["name"] = cluster["load_assignment"]["cluster_name"] = name
        endpoint = cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]
        endpoint["address"]["socket_address"]["port_value"] = 19110 + index
        endpoints.append(copy.deepcopy(cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0]))
        resources["clusters"].append(cluster)
        gateway = copy.deepcopy(listener)
        gateway["name"] = f"orders_{index}"
        gateway["address"]["socket_address"]["port_value"] = 19100 + index
        manager = gateway["filter_chains"][0]["filters"][0]["typed_config"]
        manager["stat_prefix"] = gateway["name"]
        ext = next(f["typed_config"] for f in manager["http_filters"] if f["name"] == "envoy.filters.http.ext_authz")
        ext["grpc_service"]["envoy_grpc"]["cluster_name"] = name
        ext["grpc_service"]["timeout"] = "6s"
        resources["listeners"].append(gateway)
    authz["load_assignment"]["endpoints"][0]["lb_endpoints"] = endpoints
    configure_health_probe(config, authz, {
        "grpc_health_check": {"service_name": "envoy.service.auth.v3.Authorization"},
    })
    resources["clusters"].append(authz)
    listener["address"]["socket_address"]["port_value"] = 19104
    resources["listeners"].append(listener)
    path = tmp / "shared-capacity.yaml"
    path.write_text(yaml.safe_dump(config))
    cases = []

    def request(index, user="alice"):
        conn = http.client.HTTPConnection("127.0.0.1", 19100 + index, timeout=8)
        try:
            route = ORDER if user == "alice" else "/tenants/other/orders/1"
            response, body = call(conn, route, {"Authorization": f"Bearer {user}-demo"})
            if response.status == 200 and json.loads(body) != [user]:
                raise AssertionError("wrong upstream identity on shared listener")
            return response.status
        finally:
            conn.close()

    with ExitStack() as stack:
        directory = stack.enter_context(permission_directory(hold_timeout=8))
        replicas = []
        for i in (0, 2):
            ports = [str(19110 + i), str(19111 + i), str(19120 + i // 2)]
            mode = "supervised-capacity" if i == 0 else "shared-capacity"
            replicas.append(stack.enter_context(running(
                [str(args.server), mode, *ports], tmp / f"capacity-{i}.log", int(ports[0]),
                stdin=subprocess.PIPE if i == 0 else None)))
        admin_file = tmp / "capacity-admin.addr"
        command = envoy + [str(path), "--admin-address-path", str(admin_file)]
        stack.enter_context(running(command, tmp / "capacity-envoy.log", 19100))
        admin_port = int(admin_file.read_text().strip().rsplit(":", 1)[1])

        def verify_pool(healthy, label):
            wait_for_health(admin_port, healthy)
            before = upstream.requests
            status = 200 if healthy else 503
            for _ in range(12):
                if request(4) != status:
                    raise AssertionError(label)
            arrived = upstream.requests - before
            if arrived != (12 if healthy else 0):
                raise AssertionError(label)
            cases.append({"case": label, "healthy_endpoints": healthy, "requests": 12,
                          "http": status, "upstream_requests": arrived})

        listener_rejections = [0, 0]

        def verify_capacity(replica, active, peak, rejected, label, limit=3, readiness="ready",
                            not_ready_rejected=0, retired_rejected=0):
            response, body = fetch_admin_text("/metrics", port=19120 + replica)
            prefix = "envoy_ext_authz_capacity_"
            expected = {"limit": limit, "in_flight": active, "in_flight_peak": peak,
                        "rejected_total": rejected, "listener_rejected_total": listener_rejections[replica]}
            lines = body.decode().splitlines()
            samples = [line for line in lines if line and not line.startswith("#")]
            expected_samples = [f"{prefix}{name} {value}" for name, value in expected.items()]
            state_metric = "envoy_ext_authz_readiness_state"
            expected_samples.extend(f'{state_metric}{{state="{state}"}} {int(state == readiness)}'
                                    for state in ("not_ready", "ready", "retired"))
            refusal_metric = "envoy_ext_authz_readiness_rejected_total"
            refusals = {"not_ready": not_ready_rejected, "retired": retired_rejected}
            expected_samples.extend(f'{refusal_metric}{{state="{state}"}} {count}'
                                    for state, count in refusals.items())
            if (response.status != 200 or sorted(samples) != sorted(expected_samples)
                    or f"# TYPE {refusal_metric} counter" not in lines
                    or f"# TYPE {state_metric} gauge" not in lines):
                raise AssertionError(f"{label}: unexpected replica metrics {samples}")
            for name in expected:
                kind = "counter" if name.endswith("_total") else "gauge"
                if f"# TYPE {prefix}{name} {kind}" not in lines:
                    raise AssertionError(f"{label}: missing metric type for {name}")
            cases.append({"case": label, **expected, "readiness": readiness, "readiness_rejected": refusals})

        verify_pool(4, "both replica pairs enter the gateway pool")
        if request(2) != 200:
            raise AssertionError("replica B did not accept its initial check")
        def denied(index, label):
            arrived, lookups = upstream.requests, len(directory.lookups)
            status = request(index, "bob")
            if status != 503 or upstream.requests != arrived or len(directory.lookups) != lookups:
                raise AssertionError(label)
            cases.append({"case": label, "http": status, "directory_lookups": 0, "upstream_requests": 0})

        with ThreadPoolExecutor(max_workers=6) as pool:
            pending = []
            directory.release_alice.clear()
            before = upstream.requests
            try:
                for index in (0, 0, 1, 2, 2, 3):
                    pending.append(pool.submit(request, index))
                    if not directory.alice_waiting.acquire(timeout=2):
                        raise AssertionError("admitted request did not reach the directory")
                    if len(pending) == 2:
                        denied(0, "listener rejects a third check with replica capacity available")
                        listener_rejections[0] = 1
                        verify_capacity(0, 2, 2, 0, "listener-only rejection leaves a shared slot available")
                    if len(pending) == 3:
                        denied(1, "replica A rejects at its shared limit")
                        verify_capacity(0, 3, 3, 1, "shared-only rejection leaves listener counter unchanged")
                        denied(0, "full listener rejects while shared capacity is also exhausted")
                        listener_rejections[0] = 2
                        verify_capacity(0, 3, 3, 1, "simultaneous limits count a single listener rejection")
                        verify_capacity(1, 0, 1, 0, "idle replica B keeps an independent budget")
                denied(3, "replica B independently enforces its shared limit")
                verify_capacity(1, 3, 3, 1, "saturated replica B reports three reservations")
                if any(task.done() for task in pending) or upstream.requests != before:
                    raise AssertionError("expected all six admitted requests to remain in flight")
            finally:
                directory.release_alice.set()
            if [f.result() for f in pending] != [200] * 6 or upstream.requests - before != 6:
                raise AssertionError("six reserved checks did not finish")
            cases.append({"case": "two replica budgets admit six blocked checks", "upstream_requests": 6})
            verify_capacity(0, 0, 3, 1, "replica A keeps its peak after releasing all slots")
            verify_capacity(1, 0, 3, 1, "replica B keeps its peak after releasing all slots")

            def cycle(index):
                for n in range(48):
                    if request(index, "bob" if n % 2 else "alice") != 200:
                        raise AssertionError("shared capacity did not recover")
            before = upstream.requests
            list(pool.map(cycle, range(4)))
            if upstream.requests - before != 192:
                raise AssertionError("incorrect post-saturation upstream count")
            cases.append({"case": "four listeners reuse released slots for both tenants", "upstream_requests": 192})
            with (tmp / "capacity-0.log").open("rb") as replies:
                directory.release_alice.clear()
                before = upstream.requests
                try:
                    active = [pool.submit(request, index) for index in (0, 1)]
                    for _ in active:
                        if not directory.alice_waiting.acquire(timeout=2):
                            raise AssertionError("policy did not start before resize")
                    send_reload_update(replicas[0], replies, b"limit 1\n", b"applied 1")
                    denied(0, "shrinking below occupancy blocks new checks")
                    verify_capacity(0, 2, 3, 2, "both existing reservations survive shrink", limit=1)
                finally:
                    directory.release_alice.set()
                if [f.result() for f in active] != [200, 200] or upstream.requests != before + 2:
                    raise AssertionError("shrink interrupted admitted checks")
                cases.append({"case": "both admitted requests reach upstream after shrink",
                              "http": 200, "upstream_requests": 2})
                send_reload_update(replicas[0], replies, b"limit 0\r\n", b"applied 0")
                send_reload_update(replicas[0], replies, b"limit 2147483648\n", b"rejected")
                denied(1, "invalid update leaves zero limit in force")
                verify_capacity(0, 0, 3, 3, "paused budget retains previous peak", limit=0)
                if request(2) != 200:
                    raise AssertionError("pausing replica A affected its peer")
                send_reload_update(replicas[0], replies, b"limit 3\n", b"applied 3")
                if request(0) != 200 or request(1) != 200:
                    raise AssertionError("resized listeners did not resume")
                verify_capacity(0, 0, 3, 3, "restored budget serves both listeners")
            directory.release_alice.clear()
            before = upstream.requests
            held = []
            drain_log = tmp / "capacity-0.log"
            def wait_drain_reply(reply):
                deadline = time.monotonic() + 2
                while reply not in drain_log.read_bytes().splitlines():
                    if time.monotonic() >= deadline:
                        raise AssertionError(f"missing retirement reply {reply!r}")
                    time.sleep(0.01)

            try:
                for listener in (0, 1):
                    held.append(pool.submit(request, listener))
                    if not directory.alice_waiting.acquire(timeout=2):
                        raise AssertionError("policy did not start before retirement")
                replicas[0].stdin.write(b"retire 25\n")
                replicas[0].stdin.flush()
                wait_drain_reply(b"policy-drain-timeout")
                if any(f.done() for f in held) or upstream.requests != before:
                    raise AssertionError("retirement timeout disturbed pending requests")
                cases.append({"case": "bounded retirement times out with both checks still pending",
                              "timeout_ms": 25, "upstream_requests": 0})
                with drain_log.open("rb") as replies:
                    replies.seek(0, os.SEEK_END)
                    send_reload_update(replicas[0], replies, b"ready\nlimit 4\n", b"applied 4")
                wait_for_health(admin_port, 2)
                denied(0, "retired primary listener refuses new work during drain")
                denied(1, "retired secondary listener refuses new work during drain")
                verify_capacity(0, 2, 3, 3, "late resize and ready commands preserve retirement",
                                limit=4, readiness="retired", retired_rejected=2)
                verify_capacity(1, 0, 3, 1, "peer remains ready while retired replica drains")
                replicas[0].stdin.write(b"retire\n")
                replicas[0].stdin.flush()
                if b"policy-drained" in drain_log.read_bytes().splitlines():
                    raise AssertionError("retirement acknowledged while policies were running")
                if request(4, "bob") != 200 or upstream.requests != before + 1:
                    raise AssertionError("healthy peer did not serve traffic during retirement")
                cases.append({"case": "healthy peer forwards traffic while replica drains",
                              "http": 200, "upstream_requests": 1})
            finally:
                directory.release_alice.set()
            if [f.result() for f in held] != [200, 200] or upstream.requests != before + 3:
                raise AssertionError("admitted requests did not reach upstream across retirement")
            wait_drain_reply(b"policy-drained")
            verify_capacity(0, 0, 3, 3, "retired replica stays withdrawn after its last policy finishes",
                            limit=4, readiness="retired", retired_rejected=2)
            cases.append({"case": "both admitted checks finish and supervisor observes idle budget",
                          "http": 200, "upstream_requests": 2, "ack": "policy-drained"})
        replicas[0].terminate()
        replicas[0].wait(timeout=5)
        denied(0, "terminated replica fails closed")
        before = upstream.requests
        if request(3) != 200 or upstream.requests != before + 1:
            raise AssertionError("surviving replica unavailable")
        cases.append({"case": "surviving replica serves after peer termination", "upstream_requests": 1})
        verify_pool(2, "gateway routes to surviving replica after loss of its peer")
        replicas[1].terminate()
        replicas[1].wait(timeout=5)
        verify_pool(0, "gateway fails closed after both replicas exit")
        replacement = stack.enter_context(running(
            [str(args.server), "supervised-capacity", "19110", "19111", "19120"],
            tmp / "capacity-restart.log", 19110, stdin=subprocess.PIPE))
        listener_rejections[0] = 0
        verify_capacity(0, 0, 0, 0, "replacement budget starts with empty metrics")
        verify_pool(2, "replacement replica rejoins the gateway pool")
        with (tmp / "capacity-restart.log").open("rb") as replies:
            send_reload_update(replacement, replies, b"retire -1\n", b"rejected")
        verify_pool(0, "invalid retirement deadline temporarily withdraws the replica")
        verify_capacity(0, 0, 1, 0, "temporary withdrawal is observable", readiness="not_ready")
        denied(1, "pinned request reaches the temporarily withdrawn readiness gate")
        verify_capacity(0, 0, 1, 0, "only the pinned check increments temporary refusals",
                        readiness="not_ready", not_ready_rejected=1)
        replacement.stdin.write(b"ready\n")
        replacement.stdin.flush()
        verify_pool(2, "readiness recovers after a rejected retirement command")
        verify_capacity(0, 0, 1, 0, "recovered replica reports ready", not_ready_rejected=1)
        replacement.stdin.close()
        verify_pool(0, "closed supervisor pipe withdraws both replacement listeners")
        if replacement.poll() is not None:
            raise AssertionError("withdrawn replica exited before supervisor shutdown")
        denied(0, "pinned request reaches the permanently retired readiness gate")
        verify_capacity(0, 0, 1, 0, "metrics stay available after control pipe closes",
                        readiness="retired", not_ready_rejected=1, retired_rejected=1)
    return cases


def http_manager(config):
    listener = config["static_resources"]["listeners"][0]
    return listener["filter_chains"][0]["filters"][0]["typed_config"]


def wait_for_health(admin_port, expected_count):
    """Wait for a probe result as well as membership, including the initial failure."""
    deadline = time.monotonic() + 10
    counter = "cluster.authz.health_check." + ("success" if expected_count else "failure")
    membership = "cluster.authz.membership_healthy"
    while time.monotonic() < deadline:
        conn = http.client.HTTPConnection("127.0.0.1", admin_port, timeout=2)
        try:
            response, body = call(conn, "/stats?format=json&filter=cluster.authz", headers={})
        finally:
            conn.close()
        if response.status != 200:
            raise AssertionError(f"admin stats returned {response.status}")
        stats = {s["name"]: s.get("value") for s in json.loads(body)["stats"] if "name" in s}
        if stats.get(membership) == expected_count and stats.get(counter, 0) > 0:
            return stats[membership]
        time.sleep(0.05)
    raise AssertionError(f"Envoy did not report {expected_count} healthy endpoints: "
                         f"{membership}={stats.get(membership)}, {counter}={stats.get(counter)}")


def configure_health_probe(config, authz, probe):
    authz["health_checks"] = [{
        "timeout": "0.5s", "interval": "0.2s", "no_traffic_interval": "0.2s",
        "healthy_threshold": 1, "unhealthy_threshold": 1, **probe,
    }]
    authz["common_lb_config"] = {"healthy_panic_threshold": {"value": 0}, "update_merge_window": "0s"}
    config["admin"] = {"address": {"socket_address": {"address": "127.0.0.1", "port_value": 0}}}


def verify_readiness(args, tmp, upstream, envoy):
    config = yaml.safe_load(CONFIG.read_text())
    authz = next(c for c in config["static_resources"]["clusters"] if c["name"] == "authz")
    replica_port = 19004
    endpoints = authz["load_assignment"]["endpoints"][0]["lb_endpoints"]
    endpoints.append({"endpoint": {"address": {
        "socket_address": {"address": "127.0.0.1", "port_value": replica_port},
    }}})
    configure_health_probe(config, authz, {
        "grpc_health_check": {"service_name": "envoy.service.auth.v3.Authorization"},
    })
    config_path = tmp / "readiness.yaml"
    config_path.write_text(yaml.safe_dump(config))
    address_path = tmp / "admin.addr"
    command = envoy + [str(config_path), "--admin-address-path", str(address_path)]
    cases = []
    instance = [str(args.server), "readiness"]
    with ExitStack() as processes:
        service = processes.enter_context(running(instance, tmp / "readiness.log", 19001,
                                                  stdin=subprocess.PIPE))
        replica = processes.enter_context(running(instance + [str(replica_port)], tmp / "replica.log",
                                                  replica_port, stdin=subprocess.PIPE))
        processes.enter_context(running(command, tmp / "health-envoy.log", 19000))
        admin_port = int(address_path.read_text().strip().rsplit(":", 1)[1])

        def verify_membership(expected_count, name, requests=1):
            count = wait_for_health(admin_port, expected_count)
            status = 200 if count else 503
            arrived = 0
            for _ in range(requests):
                case = verify_request(upstream, name, status, user="alice" if count else None)
                arrived += case["upstream_requests"]
            cases.append({"case": name, "http": status, "upstream_requests": arrived,
                          "requests": requests, "healthy_authz_endpoints": count})

        verify_membership(0, "startup before policy is ready")
        for target, control, expected_count, name in [
            (service, b"ready\n", 1, "policy ready"),
            (service, b"drain\n", 0, "policy draining"),
            (service, b"ready\n", 1, "policy resumed"),
            (replica, b"ready\n", 2, "both authorization replicas ready"),
            (service, b"drain\n", 1, "replica serves during primary drain"),
            (service, b"ready\n", 2, "primary resumes before permanent retirement"),
            (service, b"retire\r\nready\n", 1, "late ready cannot reactivate retired primary"),
            (replica, b"drain\n", 0, "no traffic reaches upstream with retired primary and paused replica"),
            (replica, b"ready\n", 1, "independent replica resumes after primary retirement"),
        ]:
            target.stdin.write(control)
            target.stdin.flush()
            verify_membership(expected_count, name, requests=8)
        cases.append(verify_request(upstream, "ready service still enforces credentials", 401, headers={}))
        for target, expected_count, name in [
            (service, 1, "replica serves after primary exits"),
            (replica, 0, "last replica control channel closed"),
        ]:
            target.stdin.close()
            if target.wait(timeout=5) != 0:
                raise AssertionError("readiness service failed to stop on EOF")
            verify_membership(expected_count, name, requests=8)
    return cases


def issue_test_certificates(directory):
    """Create temporary P-256 certificates for each gateway trust scenario."""
    def openssl(*arguments):
        result = subprocess.run(["openssl", *arguments], cwd=directory,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        if result.returncode:
            raise RuntimeError(f"OpenSSL {arguments[0]} failed to generate mTLS fixtures")

    key_flags = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-sha256"]
    for ca in ("server-ca", "gateway-ca", "foreign", "workload-ca"):
        openssl("req", "-x509", *key_flags, "-days", "1", "-subj", "/CN=" + ca,
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", ca + ".key", "-out", ca + ".pem")
    gateway_dns = "DNS:envoy.example.test"
    orders_sans = gateway_dns + ",URI:spiffe://example.test/gateway/orders"
    for serial, (name, ca, usage, sans) in enumerate([
        ("server", "server-ca", "serverAuth", "DNS:authz.example.test"),
        ("gateway", "gateway-ca", "clientAuth", gateway_dns),
        ("server-only-gateway", "gateway-ca", "serverAuth", gateway_dns),
        ("foreign-gateway", "foreign", "clientAuth", orders_sans),
        ("gateway-orders", "gateway-ca", "clientAuth", orders_sans),
        ("gateway-orders-revoked", "gateway-ca", "clientAuth", orders_sans),
        ("gateway-orders-renewed", "gateway-ca", "clientAuth", orders_sans),
        ("gateway-orders-reader", "gateway-ca", "clientAuth", orders_sans + "-reader"),
        ("orders-gateway", "server-ca", "serverAuth", "DNS:" + ORDERS_HOST),
        ("orders-reader", "workload-ca", "clientAuth", "URI:" + READER_URI),
        ("other-workload", "workload-ca", "clientAuth", "URI:" + READER_URI + "-other"),
        ("two-uri-workload", "workload-ca", "clientAuth",
         "URI:" + READER_URI + "-other,URI:" + READER_URI),
        ("foreign-reader", "foreign", "clientAuth", "URI:" + READER_URI),
        ("dns-workload", "workload-ca", "clientAuth", "DNS:workload.example.test"),
    ], start=1):
        common_name = "gateway" if usage == "clientAuth" else name
        openssl("req", "-new", *key_flags, "-subj", "/CN=" + common_name,
                "-keyout", name + ".key", "-out", name + ".csr")
        (directory / "leaf.ext").write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage={usage}\nsubjectAltName={sans}\n"
        )
        openssl("x509", "-req", "-in", name + ".csr", "-CA", ca + ".pem",
                "-CAkey", ca + ".key", "-set_serial", str(serial), "-days", "1",
                "-sha256", "-extfile", "leaf.ext", "-out", name + ".pem")

    (directory / "gateway-ca.index").write_text("")
    (directory / "gateway-ca.crlnumber").write_text("01\n")
    (directory / "gateway-ca.cnf").write_text(
        "[ca]\ndefault_ca=gateway\n[gateway]\n"
        "database=gateway-ca.index\ncertificate=gateway-ca.pem\nprivate_key=gateway-ca.key\n"
        "crlnumber=gateway-ca.crlnumber\ndefault_md=sha256\ndefault_crl_days=1\n"
        "crl_extensions=crl_ext\n[crl_ext]\nauthorityKeyIdentifier=keyid:always\n"
    )
    openssl("ca", "-config", "gateway-ca.cnf", "-revoke", "gateway-orders-revoked.pem",
            "-crl_reason", "superseded")
    openssl("ca", "-config", "gateway-ca.cnf", "-gencrl", "-out", "gateway-crl.pem")


def mtls_gateway_config(directory, client, ca, dns_name, *, authz_port=19001):
    config = yaml.safe_load(CONFIG.read_text())
    cluster = next(c for c in config["static_resources"]["clusters"] if c["name"] == "authz")
    endpoint = cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]
    endpoint["address"]["socket_address"]["port_value"] = authz_port
    common = {
        "tls_params": {"tls_minimum_protocol_version": "TLSv1_3",
                       "tls_maximum_protocol_version": "TLSv1_3",
                       "ecdh_curves": ["P-256"]},
        "alpn_protocols": ["h2"],
        "validation_context": {
            "trusted_ca": {"filename": str(directory / (ca + ".pem"))},
            "match_typed_subject_alt_names": [{"san_type": "DNS", "matcher": {"exact": dns_name}}],
        },
    }
    if client is not None:
        common["tls_certificates"] = [{
            "certificate_chain": {"filename": str(directory / (client + ".pem"))},
            "private_key": {"filename": str(directory / (client + ".key"))},
        }]
    cluster["transport_socket"] = {
        "name": "envoy.transport_sockets.tls",
        "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
            "sni": "authz.example.test",
            "common_tls_context": common,
        },
    }
    return config


def verify_mtls(args, tmp, upstream, envoy, directory):
    server_name = "authz.example.test"
    valid = ("gateway", "server-ca", server_name)
    service = [str(args.server), "mtls", str(directory / "server.pem"),
               str(directory / "server.key"), str(directory / "gateway-ca.pem")]
    cases = []
    with running(service, tmp / "mtls-server.log", 19001) as authz:
        for index, (name, credentials, expected) in enumerate([
            ("trusted gateway and server", valid, 200),
            ("missing gateway certificate", (None, "server-ca", server_name), 503),
            ("untrusted gateway certificate", ("foreign-gateway", "server-ca", server_name), 503),
            ("gateway certificate with only serverAuth rejected",
             ("server-only-gateway", "server-ca", server_name), 503),
            ("gateway rejects server CA", ("gateway", "foreign", server_name), 503),
            ("gateway rejects server SAN", ("gateway", "server-ca", "wrong.example.test"), 503),
            ("trusted gateway after handshake failures", valid, 200),
        ]):
            config_path = directory / "gateway.yaml"
            config_path.write_text(yaml.safe_dump(mtls_gateway_config(directory, *credentials)))
            # Restart only Envoy so each case negotiates a fresh TLS connection.
            with running(envoy + [str(config_path)], tmp / f"mtls-envoy-{index}.log", 19000):
                cases.append(verify_request(upstream, "mTLS " + name, expected,
                                            user="alice" if expected == 200 else None))
                if index == 0:
                    cases.append(verify_request(upstream, "mTLS requires business credential", 401,
                                                headers={}))
                    cases.append(verify_request(upstream, "mTLS enforces business permission", 403,
                                                headers={"Authorization": "Bearer bob-demo"}))
                if authz.poll() is not None:
                    raise AssertionError("authorization service exited during mTLS checks")
    return cases


def verify_gateway_identity(args, tmp, upstream, envoy, directory):
    # Use the deployed sample verbatim, including its paths relative to cwd.
    (directory / "authz-chain.pem").symlink_to("server.pem")
    (directory / "authz-key.pem").symlink_to("server.key")
    cases = []
    approved_uri = "spiffe://example.test/gateway/orders"
    forged_headers = {**HEADERS, "X-Forwarded-Client-Cert": "URI=" + approved_uri,
                      "X-Gateway-Identity": approved_uri}
    with ExitStack() as processes:
        authz = processes.enter_context(running([str(args.server), "readiness"],
                                                tmp / "identity-authz.log", 19001,
                                                stdin=subprocess.PIPE))
        authz.stdin.write(b"ready\n")
        authz.stdin.flush()
        proxy = processes.enter_context(running(envoy + [str(IDENTITY_CONFIG)],
                                               tmp / "identity-sidecar.log", 19005, cwd=directory))
        for name, client, expected in [
            ("allowed gateway URI", "gateway-orders", 200),
            ("service ingress requires a client certificate", None, 503),
            ("allowed URI under untrusted CA", "foreign-gateway", 503),
            ("similar gateway URI", "gateway-orders-reader", 503),
            ("gateway certificate without URI", "gateway", 503),
            ("revoked gateway certificate", "gateway-orders-revoked", 503),
            ("renewed gateway certificate", "gateway-orders-renewed", 200),
        ]:
            config = mtls_gateway_config(directory, client, "server-ca", "authz.example.test",
                                         authz_port=19005)
            config_path = directory / "edge-envoy.yaml"
            config_path.write_text(yaml.safe_dump(config))
            with running(envoy + [str(config_path)], tmp / f"edge-{client}.log", 19000):
                cases.append(verify_request(upstream, name, expected,
                                            user="alice" if expected == 200 else None))
                if client == "gateway-orders":
                    cases.append(verify_request(upstream, "approved gateway still requires business credential",
                                                401, headers={}))
                    cases.append(verify_request(upstream, "approved gateway still checks business permission",
                                                403, headers={"Authorization": "Bearer bob-demo"}))
                elif client == "gateway":
                    cases.append(verify_request(upstream, "HTTP identity headers cannot replace gateway URI",
                                                503, headers=forged_headers))
                if authz.poll() is not None or proxy.poll() is not None:
                    raise AssertionError("authorization service or its gateway exited during identity checks")
        cases.extend(verify_identity_routes(directory))
    return cases


def verify_identity_routes(directory):
    # An empty HealthCheckRequest selects the whole server. The response frame
    # contains the two-byte protobuf encoding of HealthCheckResponse(SERVING).
    request = bytes(5)
    serving = bytes.fromhex("00 00 00 00 02 08 01")
    health = "/grpc.health.v1.Health/"
    address = "authz.example.test:19005"
    curl = ["curl", "--disable", "--silent", "--show-error", "--noproxy", "*", "--http2",
            "--resolve", address + ":127.0.0.1", "--cacert", "server-ca.pem",
            "--cert", "gateway-orders.pem", "--key", "gateway-orders.key",
            "--write-out", "\\n%{http_code} %{http_version}"]
    cases = []
    for name, method, path, status in [
        ("service ingress health check", "POST", health + "Check", 200),
        ("service ingress health watch", "POST", health + "Watch", 200),
        ("service ingress rejects GET", "GET", health + "Check", 404),
        ("service ingress rejects unknown RPC", "POST", health + "Other", 404),
        ("service ingress rejects query suffix", "POST", health + "Check?extra=1", 404),
    ]:
        watch = path == health + "Watch"
        command = curl + ["--max-time", "2" if watch else "5", "--request", method]
        if status == 200:
            command += ["--header", "content-type: application/grpc", "--header", "te: trailers",
                        "--data-binary", "@-"]
        # Cut off the open Watch stream after observing the initial status.
        result = subprocess.run(command + ["https://" + address + path], cwd=directory,
                                input=request if status == 200 else b"", capture_output=True)
        if result.returncode != (28 if watch else 0):
            raise AssertionError(f"{name}: curl exit {result.returncode}, {result.stderr!r}")
        body, protocol = result.stdout.rsplit(b"\n", 1)
        if protocol != f"{status} 2".encode() or body != (serving if status == 200 else b""):
            raise AssertionError(f"{name}: unexpected HTTP/2 response {result.stdout!r}")
        case = {"case": name, "http": status, "http_version": "2"}
        if status == 200:
            case["health_status"] = "SERVING"
        cases.append(case)
    return cases


def workload_tls(directory, client):
    context = ssl.create_default_context(cafile=str(directory / "server-ca.pem"))
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    if client:
        context.load_cert_chain(directory / (client + ".pem"), directory / (client + ".key"))
    return context


def verify_source_principal(args, tmp, upstream, envoy, directory):
    (directory / "orders-gateway-chain.pem").symlink_to("orders-gateway.pem")
    (directory / "orders-gateway-key.pem").symlink_to("orders-gateway.key")
    config = yaml.safe_load(CONFIG.read_text())
    chain = config["static_resources"]["listeners"][0]["filter_chains"][0]
    chain["transport_socket"] = yaml.safe_load(CLIENT_TLS.read_text())
    config_path = directory / "orders-gateway.yaml"
    config_path.write_text(yaml.safe_dump(config))
    view = "/orders/view"
    host = {"Host": ORDERS_HOST}
    forged = {**host, "X-Forwarded-Client-Cert": "URI=" + READER_URI,
              "X-Source-Principal": READER_URI, "x-authenticated-user": "orders-reader"}
    reader = workload_tls(directory, "orders-reader")
    other = workload_tls(directory, "other-workload")
    cases = []
    with running([str(args.server), "principal"], tmp / "principal-authz.log", 19001):
        with running(envoy + [str(config_path)], tmp / "principal-envoy.log", 19000, cwd=directory):
            cases.extend([
                verify_request(upstream, "certified workload reads orders", 200,
                               path=view, headers=host, user="orders-reader", tls_context=reader),
                verify_request(upstream, "reader cannot manage orders", 403,
                               path="/orders/manage", headers=host, tls_context=reader),
                verify_request(upstream, "reader denied without trusted route context", 403,
                               path=view, headers={"Host": "other.example.test"}, tls_context=reader),
                verify_request(upstream, "similar trusted workload URI denied", 403,
                               path=view, headers=host, tls_context=other),
                verify_request(upstream, "only the first workload URI is the source principal", 403,
                               path=view, headers=host, tls_context=workload_tls(directory, "two-uri-workload")),
                verify_request(upstream, "HTTP identity headers cannot grant workload permission", 403,
                               path=view, headers=forged, tls_context=other),
            ])
            for name, client, alerts in [
                ("workload certificate required", None, {"TLSV13_ALERT_CERTIFICATE_REQUIRED"}),
                ("untrusted workload issuer", "foreign-reader", {"TLSV1_ALERT_UNKNOWN_CA"}),
                ("trusted workload missing URI SAN", "dns-workload",
                 {"SSLV3_ALERT_CERTIFICATE_UNKNOWN", "SSLV3_ALERT_BAD_CERTIFICATE"}),
            ]:
                before = upstream.requests
                tls = workload_tls(directory, client)
                try:
                    # TLS 1.3 may deliver the peer's certificate alert just after
                    # wrap_socket returns. Read it before writing any HTTP data.
                    with socket.create_connection(("127.0.0.1", 19000), timeout=3) as sock:
                        with tls.wrap_socket(sock, server_hostname=ORDERS_HOST) as secured:
                            secured.recv(1)
                except ssl.SSLError as error:
                    if error.reason not in alerts:
                        raise AssertionError(f"{name}: unexpected TLS error {error.reason}") from error
                    alert = error.reason
                else:
                    raise AssertionError(f"{name}: expected peer TLS certificate alert")
                arrived = upstream.requests - before
                if arrived:
                    raise AssertionError(f"{name}: rejected handshake reached the upstream")
                cases.append({"case": name, "tls_alert": alert, "upstream_requests": arrived})
            cases.append(verify_request(upstream, "certified reader after failed handshakes", 200,
                                        path=view, headers={**host, "x-authenticated-user": "forged"},
                                        user="orders-reader", tls_context=reader))
        with running(envoy + [str(CONFIG)], tmp / "principal-plaintext.log", 19000):
            cases.append(verify_request(upstream, "plaintext identity headers cannot supply a principal",
                                        403, path=view, headers=forged))
    return cases


def base64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def create_jwt_key(directory):
    key = directory / "issuer.key"
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                    "-pkeyopt", "rsa_keygen_pubexp:65537", "-out", str(key)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    modulus = subprocess.check_output(["openssl", "rsa", "-in", str(key), "-noout", "-modulus"],
                                      text=True).strip()
    if not modulus.startswith("Modulus="):
        raise ValueError("OpenSSL did not return the RSA public modulus")
    jwk = {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "orders",
           "e": "AQAB", "n": base64url(bytes.fromhex(modulus.split("=", 1)[1]))}
    (directory / "orders-jwks.json").write_text(json.dumps({"keys": [jwk]}))
    return key


def sign_jwt(key, claims, corrupt_signature=False):
    header = {"alg": "RS256", "kid": "orders"}
    segments = [base64url(json.dumps(obj, separators=(",", ":")).encode()) for obj in (header, claims)]
    signed = ".".join(segments)
    signature = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", str(key)],
                                        input=signed.encode("ascii"))
    if corrupt_signature:
        signature = bytes([signature[0] ^ 1]) + signature[1:]
    return signed + "." + base64url(signature)


def jwt_gateway_config():
    config = yaml.safe_load(CONFIG.read_text())
    manager = http_manager(config)
    jwt = yaml.safe_load(JWT_FILTER.read_text())
    filters = manager["http_filters"]
    authz = next(f["typed_config"] for f in filters if f["name"] == "envoy.filters.http.ext_authz")
    filters.insert(0, jwt)
    authz["metadata_context_namespaces"] = [jwt["name"]]
    log_format = manager["access_log"][0]["typed_config"]["log_format"]
    log_format["text_format_source"]["inline_string"] = "jwt %REQ(X-Verification-Case)% %RESPONSE_CODE_DETAILS%\n"
    return config, jwt, authz


def run_jwt_gateway(config, directory, envoy, log):
    config_path = directory / "gateway.yaml"
    config_path.write_text(yaml.safe_dump(config))
    return running(envoy + [str(config_path)], log, 19000, cwd=directory)


def record_envoy_denials(logs, cases, denials):
    observed = {}
    for log in logs:
        for index, details in re.findall(r"^jwt (\d+) (\S+)$", log.read_text(), re.MULTILINE):
            observed[int(index)] = details
    for index, expected in denials.items():
        if observed.get(index, "").split("{", 1)[0] != expected:
            raise AssertionError(f"{cases[index]['case']}: unexpected Envoy response details {observed.get(index)}")
        cases[index]["envoy_response_detail"] = observed[index]


def verify_jwt(args, directory, upstream, envoy, key, valid):
    now = int(time.time())
    config, jwt, authz = jwt_gateway_config()
    forged = {"sub": "alice", "tenant": "acme", "x-jwt-sub": "alice", "x-jwt-tenant": "acme",
              "x-authenticated-user": "forged"}
    other_order = "/tenants/other/orders/2"
    cases = []
    denials = {}
    logs = []

    def check(name, status, *, claims=valid, path=ORDER, headers=None,
              user=None, jwt_denial=False, corrupt_signature=False):
        index = len(cases)
        fields = {**(headers or {}), "X-Verification-Case": str(index)}
        if claims is not None:
            fields["Authorization"] = "Bearer " + sign_jwt(key, claims, corrupt_signature)
        cases.append(verify_request(upstream, name, status, headers=fields, path=path, user=user,
                                    upstream_authorization=False if status == 200 else None))
        if status != 200:
            denials[index] = "jwt_authn_access_denied" if jwt_denial else "ext_authz_denied"

    def gateway(label):
        log = directory / (label + ".log")
        logs.append(log)
        return run_jwt_gateway(config, directory, envoy, log)

    with running([str(args.server), "jwt"], directory / "authz.log", 19001):
        with gateway("claims"):
            check("verified JWT supplies authoritative subject", 200, headers=forged, user="alice")
            check("second JWT tenant reads its own order", 200, path=other_order,
                  claims={**valid, "sub": "bob", "tenant": "other"}, user="bob")
            check("verified JWT cannot cross tenants with forged headers", 403,
                  path=other_order, headers={**forged, "tenant": "other", "x-jwt-tenant": "other"})
            for claim in ("sub", "tenant"):
                check("signed JWT missing " + claim, 403, headers=forged,
                      claims={k: v for k, v in valid.items() if k != claim})
            check("non-string JWT tenant is denied", 403, claims={**valid, "tenant": ["acme"]})
            check("unrecognized JWT subject is denied", 403, claims={**valid, "sub": "unknown"})
            check("JWT with non-string subject", 401, claims={**valid, "sub": 123}, jwt_denial=True)
            check("JWT issuer mismatch", 401, claims={**valid, "iss": "https://other.example.test"},
                  jwt_denial=True)
            check("JWT audience mismatch", 403, claims={**valid, "aud": "other-api"}, jwt_denial=True)
            check("JWT invalid signature", 401, corrupt_signature=True, jwt_denial=True)
            check("expired JWT", 401, claims={**valid, "exp": now - 600}, jwt_denial=True)
            check("JWT not yet valid", 401, claims={**valid, "nbf": now + 300}, jwt_denial=True)
            check("JWT without expiry", 401, claims={k: v for k, v in valid.items() if k != "exp"},
                  jwt_denial=True)
            check("missing JWT with forged claims headers", 401, claims=None, headers=forged, jwt_denial=True)
        del authz["metadata_context_namespaces"]
        with gateway("no-metadata"):
            check("valid JWT without forwarded metadata is denied despite headers", 403, headers=forged)
        authz["metadata_context_namespaces"] = [jwt["name"]]
        jwt["typed_config"]["providers"]["orders"]["forward"] = True
        with gateway("forwarded-token"):
            check("SDK consumes JWT retained by authentication filter", 200, headers=forged, user="alice")

    # Distinguish a filter's audience rejection from the policy's HTTP 403.
    record_envoy_denials(logs, cases, denials)
    return cases


def verify_oauth_scopes(args, directory, upstream, envoy, key, valid):
    config, _, _ = jwt_gateway_config()
    hosts = http_manager(config)["route_config"]["virtual_hosts"]
    scoped_host = yaml.safe_load(OAUTH_SCOPES.read_text())
    host_index = next(i for i, host in enumerate(hosts) if ORDERS_HOST in host["domains"])
    hosts[host_index] = scoped_host
    cases = []
    denials = {}
    logs = []

    def token(**claims):
        return sign_jwt(key, {**valid, **claims})

    def check(name, status, bearer, *, path=ORDER, host=ORDERS_HOST, extra=None, user=None):
        index = len(cases)
        headers = {"Host": host, "Authorization": "Bearer " + bearer, "x-authenticated-user": "forged",
                   "X-Verification-Case": str(index), **(extra or {})}
        cases.append(verify_request(upstream, name, status, headers=headers, path=path, user=user,
                                    upstream_authorization=False if status == 200 else None))
        if status != 200:
            denials[index] = {401: "jwt_authn_access_denied", 403: "ext_authz_denied", 503: "ext_authz_error"}[status]

    def gateway(label):
        log = directory / ("scopes-" + label + ".log")
        logs.append(log)
        return run_jwt_gateway(config, directory, envoy, log)

    route_contexts = [route["typed_per_filter_config"]["envoy.filters.http.ext_authz"]
                      ["check_settings"]["context_extensions"] for route in scoped_host["routes"]]
    audit_context = next(c for c in route_contexts if c["required_scopes"] == "orders:read orders:audit")
    reader = token(scope="orders:read")
    auditor = token(scope="orders:audit orders:read")
    audit = ORDER + "/audit"
    forged = {"scope": "orders:read orders:audit", "x-jwt-scope": "orders:read orders:audit",
              "x-required-scopes": "orders:read", "required-scopes": "orders:read"}
    with running([str(args.server), "scope-array"], directory / "scope-array-authz.log", 19001):
        with gateway("array"):
            array_reader = token(scp=["orders:read"])
            array_auditor = token(scp=["orders:audit", "orders:read", "orders:audit"])
            check("scope array grants order read", 200, array_reader, user="alice")
            check("scope array satisfies both audit requirements", 200, array_auditor, path=audit, user="alice")
            check("scope array still needs audit permission", 403, array_reader, path=audit)
            check("scope array remains tenant scoped", 403, array_auditor, path="/tenants/other/orders/2")
            check("scope array is required even with a signed scope string", 403, auditor, extra=forged)
            for label, grant in (("empty", []), ("mixed", ["orders:read", True]),
                                 ("embedded space", ["orders:read orders:audit"]),
                                 ("empty member", ["orders:read", ""]), ("scalar", "orders:read")):
                check("scope array rejects " + label, 403, token(scp=grant))
            check("scope array requires configured route permissions", 503, array_reader,
                  host="unconfigured.example.test", extra=forged)
            check("scope array requires a verified signature", 401,
                  sign_jwt(key, {**valid, "scp": ["orders:read"]}, corrupt_signature=True))
    with running([str(args.server), "scopes"], directory / "scopes-authz.log", 19001):
        with gateway("orders"):
            check("read scope grants order access", 200, reader, user="alice")
            check("all audit scopes grant access in any order", 200, auditor, path=audit, user="alice")
            check("second scoped tenant reads its own order", 200,
                  token(scope="orders:read", sub="bob", tenant="other"),
                  path="/tenants/other/orders/2", user="bob")
            check("audit requires its audit scope", 403, reader, path=audit)
            check("audit also requires its read scope", 403, token(scope="orders:audit"), path=audit)
            check("forged scope and route headers cannot widen access", 403, reader, path=audit, extra=forged)
            for name, grant in [
                ("similar scope token", "orders:reader"), ("different scope case", "orders:Read"),
                ("empty scope", ""), ("doubled scope separator", "orders:read  orders:audit"),
                ("array-valued scope", ["orders:read"]),
            ]:
                check(name + " is denied", 403, token(scope=grant))
            check("scope must be present in the verified token", 403, token(), extra=forged)
            check("scopes cannot authorize a different tenant", 403, auditor, path="/tenants/other/orders/1")
            check("scopes cannot authorize an unknown subject", 403, token(scope="orders:read", sub="unknown"))
            check("missing route scope configuration fails closed", 503, auditor,
                  host="unconfigured.example.test", extra=forged)
            check("configured audit route still serves after denials", 200, auditor, path=audit, user="alice")

        read_requirement = next(c for c in route_contexts if c["required_scopes"] == "orders:read")
        read_requirement["required_scopes"] = "orders:read  orders:audit"
        with gateway("invalid-config"):
            check("malformed route scope configuration fails closed", 503, auditor)

        read_requirement["required_scopes"] = "orders:read orders:audit"
        with gateway("tightened-config"):
            check("same read token denied after route scopes tighten", 403, reader)
            check("valid token serves after route scope repair", 200, auditor, user="alice")

    audit_context.update(required_scopes="orders:read", required_any_scopes="orders:audit orders:external-audit")
    for mode, claim in (("scopes", "scope"), ("scope-array", "scp")):
        def grant(value):
            return token(**{claim: value.split() if claim == "scp" else value})

        with running([str(args.server), mode], directory / f"alternatives-{mode}.log", 19001):
            with gateway("alternatives-" + mode):
                for label, scopes, status in (
                    ("internal auditor", "orders:read orders:audit", 200),
                    ("external auditor", "orders:read orders:external-audit", 200),
                    ("missing alternative", "orders:read", 403),
                    ("missing mandatory scope", "orders:external-audit", 403),
                ):
                    check(f"{mode} alternative route {label}", status, grant(scopes), path=audit,
                          user="alice" if status == 200 else None,
                          extra={"x-required-any-scopes": "orders:read"})
                check(f"{mode} alternatives remain tenant scoped", 403, grant("orders:read orders:audit"),
                      path="/tenants/other/orders/2/audit")
            audit_context["required_any_scopes"] = "orders:audit  orders:external-audit"
            with gateway("invalid-alternatives-" + mode):
                check(f"{mode} rejects malformed route alternatives", 503, grant("orders:read orders:audit"), path=audit)
            audit_context["required_any_scopes"] = "orders:audit orders:external-audit"
    record_envoy_denials(logs, cases, denials)
    return cases


@contextmanager
def signed_claim_checks(args, directory, upstream, envoy, key, mode, cases):
    config, _, _ = jwt_gateway_config()
    log = directory / f"{mode}-envoy.log"
    denials = {}

    def check(name, status, claims, *, path=ORDER, user=None, headers=None, corrupt_signature=False):
        index = len(cases)
        fields = {"Authorization": "Bearer " + sign_jwt(key, claims, corrupt_signature),
                  "x-authenticated-user": "forged", "X-Verification-Case": str(index), **(headers or {})}
        cases.append(verify_request(upstream, name, status, headers=fields, path=path, user=user,
                                    upstream_authorization=False if status == 200 else None))
        if status != 200:
            denials[index] = "jwt_authn_access_denied" if corrupt_signature else "ext_authz_denied"

    with running([str(args.server), mode], directory / f"{mode}-authz.log", 19001):
        with run_jwt_gateway(config, directory, envoy, log):
            yield check
    record_envoy_denials([log], cases, denials)


def verify_jwt_roles(args, directory, upstream, envoy, key, valid):
    role = "orders-reader"
    reader = {**valid, "roles": [role]}
    forged = {"roles": role, "x-jwt-roles": '["orders-reader"]', "x-roles": role}
    cases = []
    with signed_claim_checks(args, directory, upstream, envoy, key, "roles", cases) as check:
        check("signed JWT role grants order access", 200, reader, user="alice")
        check("second tenant finds exact role after unrelated entries", 200,
              {**reader, "sub": "bob", "tenant": "other", "roles": ["viewer", role]},
              path="/tenants/other/orders/2", user="bob")
        check("HTTP role headers cannot supply a missing JWT role", 403, valid, headers=forged)
        for name, roles in [
            ("empty role array", []),
            ("scalar role string", role),
            ("mixed array with exact role before number", [role, 7]),
            ("mixed array with exact role after boolean", [False, role]),
            ("nested role array", [[role]]),
            ("case-mismatched role", ["Orders-Reader"]),
            ("role with a longer matching prefix", [role + "-admin"]),
            ("space-separated roles in one element", ["viewer " + role]),
        ]:
            check(name + " is denied", 403, {**valid, "roles": roles})
        check("nested claim cannot supply a top-level role", 403,
              {**valid, "realm_access": {"roles": [role]}})
        check("signed role cannot cross tenants", 403, reader, path="/tenants/other/orders/2")
        check("signed role cannot authorize an unknown subject", 403, {**reader, "sub": "unknown"})
        check("invalid JWT signature cannot grant a role", 401, reader, headers=forged,
              corrupt_signature=True)
        check("role authorizes after rejected requests", 200, reader, user="alice")
    return cases


def verify_jwt_booleans(args, directory, upstream, envoy, key, valid):
    cases = []
    enabled = {**valid, "orders_enabled": True}
    with signed_claim_checks(args, directory, upstream, envoy, key, "order-access", cases) as check:
        check("signed boolean enables tenant order access", 200, enabled, user="alice")
        for name, value in (("false", False), ("string", "true"), ("number", 1),
                            ("null", None), ("array", [True]), ("object", {"enabled": True})):
            check(f"order access rejects {name} claim", 403, {**valid, "orders_enabled": value})
        check("order access requires a signed top-level flag", 403, valid,
              headers={"x-orders-enabled": "true"})
        check("enabled order access remains tenant scoped", 403, enabled, path="/tenants/other/orders/2")
        check("order access requires a verified signature", 401, enabled, corrupt_signature=True)
    return cases


def verify_recent_auth(args, directory, upstream, envoy, key, valid):
    cases = []
    with signed_claim_checks(args, directory, upstream, envoy, key, "recent-auth", cases) as check:
        now = int(time.time())
        recent = {**valid, "auth_time": now - 30}
        check("recent authentication grants order read", 200, recent, user="alice")
        for label, value in (("old", now - 600), ("future", now + 600), ("fractional", now - 0.5),
                             ("string", str(now)), ("boolean", True), ("negative", -1),
                             ("unsafe integer", 2**53), ("null", None)):
            check("recent authentication rejects " + label, 403, {**valid, "auth_time": value})
        check("issue time cannot replace authentication time", 403, {**valid, "iat": now},
              headers={"x-auth-time": str(now)})
        check("recent authentication remains tenant scoped", 403, recent, path="/tenants/other/orders/2")
        check("recent authentication requires verified signature", 401, recent, corrupt_signature=True)
    return cases


def verify_recent_mfa(args, directory, upstream, envoy, key, valid):
    cases = []
    with signed_claim_checks(args, directory, upstream, envoy, key, "recent-mfa", cases) as check:
        now = int(time.time())
        recent = {**valid, "auth_time": now - 30}
        verified = {**recent, "amr": ["pwd", "mfa"]}
        check("recent MFA grants tenant order read", 200, verified, user="alice")
        for label, methods in (("password alone", ["pwd"]), ("uppercase marker", ["MFA"]),
                               ("scalar", "mfa"), ("mixed types", ["mfa", 1]),
                               ("method count alone", ["pwd", "otp"])):
            check("recent MFA rejects " + label, 403, {**recent, "amr": methods})
        check("recent MFA requires signed methods", 403, recent, headers={"x-amr": "mfa"})
        check("recent MFA requires authentication time", 403, {**valid, "amr": ["mfa"]})
        check("recent MFA expires", 403, {**verified, "auth_time": now - 600})
        check("recent MFA enforces tenant isolation", 403, verified, path="/tenants/other/orders/2")
        check("recent MFA requires a verified signature", 401, verified, corrupt_signature=True)
    return cases


def is_reload_ack(line):
    return line.partition(b" ")[0] in (
        b"applied", b"rejected", b"current", b"stale", b"conflict", b"base-mismatch", b"identity-mismatch",
        b"revision-required", b"identity-required", b"read-only", b"overloaded", b"queue-timeout",
        b"updates-drained", b"updates-pending", b"draining", b"ready", b"waiting",
        b"stale-pending", b"stale-drained", b"stale-disabled", b"cancel-requested", b"no-cancel",
        b"drain-complete", b"drain-pending", b"drain-started", b"drain-running", b"drain-finished",
        b"drain-report", b"drain-interrupted",
        b"drain-busy", b"drain-stopped", b"drain-unknown", b"drain-progress", b"drain-signalled",
        b"threshold-regression", b"readiness-disabled", b"target-conflict", b"readiness-mode")


def send_reload_update(process, output, data, expected, *, interim=None):
    process.stdin.write(data)
    process.stdin.flush()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        position = output.tell()
        line = output.readline()
        if line.endswith(b"\n"):
            reply = line[:-2] if line.endswith(b"\r\n") else line[:-1]
            if is_reload_ack(reply):
                if reply == interim:
                    # Repeat only the read-only poll under the original deadline.
                    time.sleep(0.01)
                    process.stdin.write(data)
                    process.stdin.flush()
                    continue
                if reply != expected:
                    raise AssertionError(f"reload: expected {expected!r}, received {reply!r}")
                return reply.decode("ascii")
            continue
        # The writer can flush a partial line before its terminating newline.
        output.seek(position)
        if process.poll() is not None:
            raise AssertionError("reload service exited before acknowledging the update")
        time.sleep(0.01)
    raise TimeoutError(f"reload service did not acknowledge {expected!r}")


def verify_reload(args, tmp, upstream, envoy):
    service_log = tmp / "reload-authz.log"
    cases = []
    acknowledgements = []
    other = "/tenants/other/orders/2"
    alice = {**HEADERS, "x-authenticated-user": "forged"}
    bob = {"Authorization": "Bearer bob-demo", "x-authenticated-user": "forged"}

    def check(name, status, headers, *, path=ORDER, user=None, ack=None):
        case = verify_request(upstream, name, status, headers=headers, path=path, user=user,
                              upstream_authorization=False if status == 200 else None)
        if ack is not None:
            case["snapshot_ack"] = ack
        cases.append(case)

    with ExitStack() as processes:
        service = processes.enter_context(running([str(args.server), "reload"], service_log, 19001,
                                                  stdin=subprocess.PIPE))
        processes.enter_context(running(envoy + [str(CONFIG)], tmp / "reload-envoy.log", 19000))
        output = processes.enter_context(service_log.open("rb"))

        def update(data, expected):
            reply = send_reload_update(service, output, data, expected)
            acknowledgements.append(reply.encode("ascii"))
            return reply

        check("reload starts without tenant grants", 403, alice)
        check("reload requires a business credential", 401, {})
        reply = update(b"acme=alice,other=bob\r\n", b"applied")
        check("loaded snapshot grants first tenant", 200, alice, user="alice", ack=reply)
        check("loaded snapshot grants second tenant", 200, bob, path=other, user="bob")
        check("loaded snapshot separates tenants", 403, alice, path=other)

        service.stdin.write(b"acme=bob")
        service.stdin.flush()
        check("partial snapshot leaves active grant in place", 200, alice, user="alice")
        reply = update(b"\n", b"applied")
        check("replacement immediately revokes previous reader", 403, alice, ack=reply)
        check("replacement removes omitted tenant", 403, bob, path=other)
        check("new reader receives authoritative identity", 200, bob, user="bob")

        prefix, suffix = b"acme=alice,", b"=bob"
        at_limit = prefix + b"t" * (1024 - len(prefix) - len(suffix)) + suffix
        for reason, snapshot in [
            ("duplicate tenant", b"acme=alice,acme=alice"),
            ("unknown user", b"acme=alice,other=carol"),
            ("invalid tenant spelling", b"acme=alice,Other=bob"),
            ("oversized valid table", at_limit + b",z=alice"),
        ]:
            reply = update(snapshot + b"\n", b"rejected")
            check("active snapshot survives " + reason, 200, bob, user="bob", ack=reply)
        check("rejected snapshots never grant their first entry", 403, alice)

        reply = update(b"empty\n", b"applied")
        check("empty snapshot revokes remaining grant", 403, bob, ack=reply)
        reply = update(at_limit + b"\r\n", b"applied")
        check("1024-byte snapshot restores service", 200, alice, user="alice", ack=reply)
        service.stdin.write(b"acme=bob")
        service.stdin.close()
        if service.wait(timeout=5) != 0:
            raise AssertionError("reload service failed to stop on EOF")
        check("gateway fails closed after reload service EOF", 503, alice)

    actual = [line for line in service_log.read_bytes().splitlines() if is_reload_ack(line)]
    if actual != acknowledgements:
        raise AssertionError("reload service did not emit exactly one acknowledgement per complete line")
    return cases


def read_revision(expected):
    response, body = fetch_admin_text("/revision")
    if (response.status != 200 or body != (expected + "\n").encode("ascii")
            or response.headers.get_content_type() != "text/plain"
            or response.headers.get_content_charset() != "utf-8"
            or response.headers.get("Cache-Control") != "no-store"):
        raise AssertionError(f"unexpected revision response: {response.status} {body!r}")
    return body.decode("ascii").rstrip("\n")


def verify_versioned_reload(args, tmp, upstream, envoy):
    service_log = tmp / "versioned-authz.log"
    cases = []
    acknowledgements = []
    pending = []
    alice = {**HEADERS, "x-authenticated-user": "forged"}

    with ExitStack() as processes:
        service = processes.enter_context(running([str(args.server), "reload-versioned", "19006"], service_log,
                                                  19001, stdin=subprocess.PIPE))
        processes.enter_context(running(envoy + [str(CONFIG)], tmp / "versioned-envoy.log", 19000))
        output = processes.enter_context(service_log.open("rb"))
        cases.append({"case": "initial revision is readable before any snapshot", "revision": read_revision("0")})
        for path, method, status in [("/revision", "POST", 405), ("/metrics", "GET", 404)]:
            response, _ = fetch_admin_text(path, method)
            if response.status != status or (status == 405 and response.headers.get("Allow") != "GET"):
                raise AssertionError("unexpected revision endpoint routing or allowed methods")
            cases.append({"case": f"{method} {path} on the revision listener", "http": response.status})

        def send(command, expected):
            data = (command + "\n").encode("ascii")
            reply = send_reload_update(service, output, data, expected.encode("ascii"))
            acknowledgements.append(reply.encode("ascii"))
            pending.append(reply)

        def check(name, status):
            case = verify_request(upstream, name, status, headers=alice,
                                  user="alice" if status == 200 else None,
                                  upstream_authorization=False if status == 200 else None)
            case["snapshot_acks"] = pending.copy()
            case["revision"] = read_revision(pending[-1].split()[-1])
            pending.clear()
            cases.append(case)

        send("0 acme=alice", "current 0")
        check("bootstrap revision zero grants no access", 403)
        send("1 acme=alice", "applied 1")
        check("higher revision grants tenant access", 200)
        send("2 empty", "applied 2")
        check("versioned empty snapshot revokes access", 403)
        send("1 acme=alice", "stale 2")
        check("late previous grant cannot undo revocation", 403)
        send("2 empty", "current 2")
        send("2 acme=alice", "current 2")
        check("same revision cannot replace revoked policy", 403)

        send("03 acme=alice", "rejected 2")
        send("3 acme=unknown", "rejected 2")
        check("rejected revision leaves the active policy intact", 403)
        send("3 acme=alice", "applied 3")
        check("corrected higher revision restores the earlier grant", 200)

        # Count the version prefix as part of the 1024-byte control line.
        # The following revisions collide if held in a binary64 number.
        prefix, suffix = "9007199254740992 ", "=bob"
        tenant = "t" * (1024 - len(prefix) - len(suffix))
        send(prefix + "t" + tenant + suffix, "rejected 3")
        check("overlong versioned line preserves current grant", 200)
        send(prefix + tenant + suffix, "applied 9007199254740992")
        check("1024-byte versioned snapshot revokes old grant", 403)
        send("9007199254740993 acme=alice", "applied 9007199254740993")
        check("adjacent revision above binary64 precision restores access", 200)
        send("9007199254740992 empty", "stale 9007199254740993")
        check("preceding large revision cannot revoke a current grant", 200)
        send("18446744073709551615 empty", "applied 18446744073709551615")
        check("maximum unsigned revision revokes access", 403)
        send("18446744073709551616 acme=alice", "rejected 18446744073709551615")
        check("overflow cannot wrap or replace maximum revision", 403)
        service.stdin.close()
        if service.wait(timeout=5) != 0:
            raise AssertionError("versioned reload service failed to stop on EOF")

    actual = [line for line in service_log.read_bytes().splitlines() if is_reload_ack(line)]
    if actual != acknowledgements:
        raise AssertionError("versioned reload service emitted unexpected acknowledgements")
    return cases


def verify_checkpoint(args, tmp, upstream, envoy):
    directory = tmp / "checkpoint"
    directory.mkdir(mode=0o700)
    active = directory / "policy.snapshot"
    command = [str(args.server), "reload-checkpoint", str(directory), "19006"]
    initialize = [str(args.server), "checkpoint-init", str(directory)]
    config = yaml.safe_load(CONFIG.read_text())
    authz = next(c for c in config["static_resources"]["clusters"] if c["name"] == "authz")
    configure_health_probe(config, authz, {"tcp_health_check": {}})
    config_path = tmp / "checkpoint-envoy.yaml"
    config_path.write_text(yaml.safe_dump(config))
    address_path = tmp / "checkpoint-admin.addr"
    cases = []

    def identity(label, revision, payload):
        digest = hashlib.sha256(payload).hexdigest()
        expected = f"{revision} {digest}\n".encode("ascii")
        response, body = fetch_admin_text("/checkpoint-identity")
        if (response.status != 200 or body != expected or response.headers.get("Cache-Control") != "no-store"
                or response.headers.get_content_type() != "text/plain"):
            raise AssertionError(f"{label}: checkpoint identity does not match expected payload and revision")
        cases.append({"case": label, "revision": str(revision), "payload_sha256": digest})
        return body.rstrip(b"\n")

    def metrics(label, mode, *, limit=0, peak=0, queue_ms=0, draining=False, **counts):
        response, body = fetch_admin_text("/metrics")
        headers = response.headers
        if (response.status != 200 or headers.get_content_type() != "text/plain"
                or headers.get_param("version") != "0.0.4" or headers.get_content_charset() != "utf-8"
                or headers.get("Cache-Control") != "no-store" or not body.endswith(b"\n")):
            raise AssertionError(f"{label}: invalid checkpoint metrics response")
        counter = "envoy_ext_authz_checkpoint_updates_total"
        gauge = "envoy_ext_authz_checkpoint_updates_in_flight"
        capacity = "envoy_ext_authz_checkpoint_update_limit"
        queued = "envoy_ext_authz_checkpoint_updates_queued"
        timeout = "envoy_ext_authz_checkpoint_queue_timeout_ms"
        drain = "envoy_ext_authz_checkpoint_updates_draining"
        policy = "envoy_ext_authz_checkpoint_write_policy"
        outcomes = ("applied", "current", "stale", "conflict", "revision_required", "identity_required",
                    "revision_mismatch", "identity_mismatch", "read_only", "invalid_candidate",
                    "store_error", "cancelled", "overloaded", "queue_timeout", "drain_rejected")
        if counts.keys() - set(outcomes):
            raise AssertionError(f"{label}: unknown expected outcome")
        expected = [f'{counter}{{outcome="{key}"}} {counts.get(key, 0)}' for key in outcomes]
        expected.extend([f"{gauge} 0", f'{policy}{{mode="{mode}"}} 1', f"# TYPE {counter} counter",
                         f"# TYPE {gauge} gauge", f"# TYPE {policy} gauge",
                         f"# TYPE {capacity} gauge", f"{capacity} {limit}",
                         f"# TYPE {queued} gauge", f"{queued} 0",
                         f"# TYPE {timeout} gauge", f"{timeout} {queue_ms}",
                         f"# TYPE {drain} gauge", f"{drain} {int(draining)}",
                         f"# TYPE {gauge}_peak gauge", f"{gauge}_peak {peak}"])
        lines = body.decode("ascii").splitlines()
        if (sorted(line for line in lines if not line.startswith("# HELP ")) != sorted(expected)
                or any(value in body for value in (b"alice", b"bob", b"acme", b"policy.snapshot"))
                or re.search(rb"[0-9a-f]{64}", body)):
            raise AssertionError(f"{label}: unexpected checkpoint series, counts or identifying data")
        cases.append({"case": label, "write_policy": mode, "updates": counts, "in_flight": 0,
                      "update_limit": limit, "peak_in_flight": peak, "queue_timeout_ms": queue_ms, "queued": 0,
                      "draining": draining})
        return body

    def expect_exit(argv, *, success):
        # Keep stdin open: EOF must not be the reason a bad checkpoint exits.
        with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as process:
            try:
                code = process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                raise AssertionError(f"{argv[1]} did not exit during startup")
        if (code == 0) != success:
            raise AssertionError(f"{argv[1]} returned unexpected exit status {code}")
        return code

    @contextmanager
    def instance(label, admin_port, *, strict=False, store=directory, requirement=(), write_policy=None,
                 max_updates=None, queue_ms=None):
        log = tmp / ("checkpoint-" + label + ".log")
        argv = [str(args.server), "reload-checkpoint", str(store), "19006"]
        if strict:
            argv.append("--strict-revisions")
        if write_policy is not None:
            argv.extend(["--write-policy", write_policy])
        if max_updates is not None:
            argv.extend(["--max-updates", str(max_updates)])
        if queue_ms is not None:
            argv.extend(["--queue-timeout-ms", str(queue_ms)])
        argv.extend(requirement)
        with running(argv, log, 19001, stdin=subprocess.PIPE) as service, log.open("rb") as output:
            wait_for_health(admin_port, 1)

            def update(line, expected):
                return send_reload_update(service, output, line + b"\n", expected)

            yield service, update
        wait_for_health(admin_port, 0)

    def crash(service):
        service.kill()
        if service.wait(timeout=5) != -signal.SIGKILL:
            raise AssertionError("checkpoint service did not terminate by SIGKILL")

    def check(name, status, user="alice", **details):
        headers = {"Authorization": "Bearer " + user + "-demo", "x-authenticated-user": "forged"}
        case = verify_request(upstream, name, status, headers=headers, user=user if status == 200 else None,
                              upstream_authorization=False if status == 200 else None)
        cases.append({**case, **details})

    def reject_startup(label, *requirement):
        before = active.read_bytes()
        code = expect_exit(command + list(requirement), success=False)
        if active.read_bytes() != before:
            raise AssertionError(f"{label}: failed startup modified the checkpoint")
        check(label, 503, startup_exit=code)

    gateway = envoy + [str(config_path), "--admin-address-path", str(address_path)]
    with running(gateway, tmp / "checkpoint-envoy.log", 19000):
        admin_port = int(address_path.read_text().strip().rsplit(":", 1)[1])
        wait_for_health(admin_port, 0)
        code = expect_exit(command, success=False)
        if active.exists():
            raise AssertionError("starting without a checkpoint unexpectedly created one")
        check("missing checkpoint prevents startup", 503, startup_exit=code)
        expect_exit(initialize, success=True)

        with instance("first", admin_port) as (service, update):
            response, body = fetch_admin_text("/checkpoint-readiness")
            if response.status != 200 or body != b"disabled\n":
                raise AssertionError("unexpected readiness mode on a default checkpoint")
            ack = update(b"ready-at 5", b"readiness-disabled 0")
            check("unconfigured checkpoint refuses a runtime readiness target", 403, snapshot_ack=ack)
            initial = metrics("restoring the initial snapshot records no writes", "unconditional")
            response, _ = fetch_admin_text("/metrics", "POST")
            if response.status != 405 or response.headers.get("Allow") != "GET":
                raise AssertionError("checkpoint metrics accepted a non-GET request")
            if metrics("scraping checkpoint metrics leaves counters unchanged", "unconditional") != initial:
                raise AssertionError("checkpoint metrics changed without an update")
            ack = update(b"0 acme=alice", b"current 0")
            check("initialized checkpoint has no grants", 403, snapshot_ack=ack)
            ack = update(b"1 acme=alice", b"applied 1")
            check("checkpointed grant authorizes its reader", 200, snapshot_ack=ack)
            old_grant = active.read_bytes()
            ack = update(b"2 empty", b"applied 2")
            check("checkpointed empty policy revokes its reader", 403, snapshot_ack=ack)
            metrics("each checkpoint receipt contributes one outcome", "unconditional", peak=1, applied=2, current=1)
            crash(service)

        saved = active.read_bytes()
        code = expect_exit(initialize, success=False)
        if not saved or active.read_bytes() != saved:
            raise AssertionError("reinitialization changed the persisted policy")
        active.write_bytes(old_grant)
        try:
            reject_startup("revision floor blocks a valid backup from before revocation", "--min-revision", "2")
        finally:
            active.write_bytes(saved)
        reject_startup("zero update limit prevents startup without changing the revocation", "--max-updates", "0")
        reject_startup("overflowing update limit cannot silently disable the bound", "--max-updates", "2147483648")
        reject_startup("duplicate update limits prevent ambiguous startup", "--max-updates", "1", "--max-updates", "2")
        reject_startup("zero queue timeout cannot disable the deadline", "--queue-timeout-ms", "0")
        reject_startup("overflowing queue timeout fails before serving", "--queue-timeout-ms", "2147483648")
        reject_startup("repeated queue timeout cannot override the configured value",
                       "--queue-timeout-ms", "10", "--queue-timeout-ms", "20")
        with instance("after-revocation", admin_port, strict=True, max_updates=1, queue_ms=1,
                      requirement=("--min-revision", "2")) as (service, update):
            metrics("restart restores the policy with fresh counters", "unconditional", limit=1, queue_ms=1)
            identity("restored revocation identifies its exact payload", 2, b"empty")
            cases.append({"case": "restored revocation revision before any update", "revision": read_revision("2")})
            check("revocation survives SIGKILL and refused reinitialization", 403,
                  previous_exit_signal="SIGKILL", reinit_exit=code)
            ack = update(b"1 acme=alice", b"stale 2")
            check("old grant cannot undo a restored revocation", 403, snapshot_ack=ack)
            ack = update(b"2 empty", b"current 2")
            check("byte-identical retry confirms the restored revocation", 403, snapshot_ack=ack)
            ack = update(b"2 acme=alice", b"conflict 2")
            check("strict conflict preserves the restored revocation", 403, snapshot_ack=ack,
                  revision=read_revision("2"))
            if active.read_bytes() != saved:
                raise AssertionError("revision conflict changed the committed checkpoint")
            identity("conflicting payload does not replace the reported identity", 2, b"empty")
            ack = update(b"3 acme=unknown", b"rejected 2")
            check("invalid candidate leaves restored revision unchanged", 403, snapshot_ack=ack)
            ack = update(b"if-current 02 3 acme=alice", b"rejected 2")
            check("malformed expected revision preserves revocation", 403, snapshot_ack=ack)
            metrics("SDK counts compiler errors separately from malformed input lines", "unconditional",
                    limit=1, peak=1, queue_ms=1, stale=1, current=1, conflict=1, invalid_candidate=1)
            pending = directory / "policy.pending"
            pending.mkdir()
            try:
                ack = update(b"if-current 2 3 acme=bob", b"rejected 2")
                check("failed checkpoint write keeps Bob outside the upstream", 403, "bob", snapshot_ack=ack)
                metrics("failed publication counts once and leaves no writer in flight", "unconditional",
                        limit=1, peak=1, queue_ms=1, stale=1, current=1, conflict=1, invalid_candidate=1, store_error=1)
            finally:
                pending.rmdir()
            ack = update(b"if-current 2 3 acme=bob", b"applied 3")
            metrics("retry after storage recovery adds only one success", "unconditional",
                    limit=1, peak=1, queue_ms=1, stale=1, current=1, conflict=1, invalid_candidate=1, store_error=1,
                    applied=1)
            check("recovered single-slot writer serves the newly granted subject", 200, "bob", revision=read_revision("3"))
            crash(service)

        other_store = tmp / "other-checkpoint"
        other_store.mkdir(mode=0o700)
        expect_exit([str(args.server), "checkpoint-init", str(other_store)], success=True)
        with instance("other-grant", admin_port, store=other_store) as (service, update):
            other_ack = update(b"3 acme=alice", b"applied 3")
            check("independent checkpoint grants Alice at revision three", 200, snapshot_ack=other_ack)
            other_base = identity("independent checkpoint identifies Alice's policy", 3, b"acme=alice")
            service.stdin.close()
            if service.wait(timeout=5) != 0:
                raise AssertionError("independent checkpoint failed to stop")

        reject_startup("same revision from a different replica fails exact startup",
                       "--require-identity", *other_base.decode("ascii").split())
        bob_digest = hashlib.sha256(b"acme=bob").hexdigest()
        reject_startup("correct payload at an unexpected revision fails exact startup",
                       "--require-identity", "2", bob_digest)
        with instance("after-grant", admin_port, strict=True,
                      requirement=("--require-identity", "3", bob_digest)) as (service, update):
            metrics("reopening without a bound resets the update limit and peak", "unconditional")
            base = identity("restarted replica reports the acknowledged grant payload", 3, b"acme=bob")
            cases.append({"case": "restored grant revision before any update", "revision": read_revision("3")})
            check("acknowledged reader grant survives immediate SIGKILL", 200, "bob",
                  previous_exit_signal="SIGKILL", before_crash_ack=ack)
            ack = update(b"3 acme=alice", b"conflict 3")
            check("restored grant keeps its subject and revision", 403, snapshot_ack=ack)
            check("original reader retains access after revision conflict", 200, "bob",
                  revision=read_revision("3"))
            saved_grant = active.read_bytes()
            ack = update(b"if-identity " + other_base + b" 4 acme=alice", b"identity-mismatch 3")
            check("equal revisions with different base payloads cannot transfer grants", 403, snapshot_ack=ack)
            ack = update(b"if-identity 2 " + base.split()[1] + b" 4 empty", b"identity-mismatch 3")
            check("matching digest with wrong base revision retains Bob's grant", 200, "bob", snapshot_ack=ack)
            ack = update(b"if-identity " + base[:-1] + b" 4 empty", b"rejected 3")
            check("truncated identity cannot revoke a grant", 200, "bob", snapshot_ack=ack)
            ack = update(b"if-current 2 4 acme=alice", b"base-mismatch 3")
            check("higher target from an outdated base cannot replace the restored grant", 403,
                  snapshot_ack=ack, revision=read_revision("3"))
            ack = update(b"if-current 2 3 acme=bob", b"base-mismatch 3")
            check("conditional retry checks the base before acknowledging an equal target", 200, "bob",
                  snapshot_ack=ack)
            if active.read_bytes() != saved_grant:
                raise AssertionError("failed precondition modified checkpoint bytes")
            ack = update(b"if-identity " + base + b" 4 empty", b"applied 4")
            check("revocation from the refreshed base takes effect", 403, "bob",
                  snapshot_ack=ack, revision=read_revision("4"))
            ack = update(b"if-identity " + base + b" 5 acme=bob", b"identity-mismatch 4")
            check("consumed base cannot undo the revocation", 403, "bob", snapshot_ack=ack)
            identity("verified update publishes the new identity", 4, b"empty")
            service.stdin.write(b"if-current 4 9007199254740993 acme=alice\n")
            service.stdin.flush()
            # Recover the result using only the read-only port, without consuming the write reply.
            deadline = time.monotonic() + 5
            while True:
                response, body = fetch_admin_text("/revision")
                if response.status == 200 and body == b"9007199254740993\n":
                    break
                if time.monotonic() >= deadline:
                    raise AssertionError("conditional update did not become observable")
                time.sleep(0.01)
            identity("unacknowledged write can be reconciled from its exact identity",
                     9007199254740993, b"acme=alice")
            check("reconciled grant authorizes its intended reader", 200)
            service.stdin.close()
            if service.wait(timeout=5) != 0:
                raise AssertionError("checkpoint service failed to stop on EOF")

        reject_startup("startup floor rejects the next UInt64 above the stored revision",
                       "--min-revision", "9007199254740994")
        reject_startup("exact startup distinguishes adjacent revisions at the binary64 precision boundary",
                       "--require-identity", "9007199254740992", hashlib.sha256(b"acme=alice").hexdigest())
        with instance("above-floor", admin_port, requirement=("--min-revision", "9007199254740992")) as (service, _):
            check("newer grant passes a startup floor above the safe integer range", 200,
                  revision=read_revision("9007199254740993"))
            service.stdin.close()
            if service.wait(timeout=5) != 0:
                raise AssertionError("guarded checkpoint failed to stop on EOF")
        other_active = other_store / "policy.snapshot"
        with instance("revision-writes", admin_port, store=other_store, write_policy="revision", queue_ms=50,
                      requirement=("--min-revision", "3")) as (service, update):
            metrics("queue deadline works without a concurrent update limit", "revision", queue_ms=50)
            before = other_active.read_bytes()
            ack = update(b"4 empty", b"revision-required 3")
            check("revision policy refuses a blind replacement", 200, snapshot_ack=ack)
            ack = update(b"if-current 3 3 acme=bob", b"conflict 3")
            check("revision policy rejects a conflicting retry without a strict flag", 403, "bob", snapshot_ack=ack)
            if other_active.read_bytes() != before:
                raise AssertionError("rejected revision writes changed the checkpoint")
            ack = update(b"if-current 3 4 empty", b"applied 4")
            check("versioned revocation succeeds under revision policy", 403, snapshot_ack=ack)
            ack = update(b"if-current 3 5 acme=alice", b"base-mismatch 4")
            check("stale publication cannot reverse a versioned revocation", 403, snapshot_ack=ack)
            metrics("revision mode distinguishes absent and outdated bases", "revision",
                    peak=1, queue_ms=50, revision_required=1, conflict=1, applied=1, revision_mismatch=1)
            crash(service)

        revoked = other_active.read_bytes()
        empty_digest = hashlib.sha256(b"empty").hexdigest()
        with instance("identity-writes", admin_port, store=other_store, write_policy="identity", max_updates=2, queue_ms=250,
                      requirement=("--require-identity", "4", empty_digest)) as (service, update):
            metrics("reopened replica uses its new deadline and capacity", "identity", limit=2, queue_ms=250)
            current = identity("identity writer restores the verified revocation", 4, b"empty")
            ack = update(b"5 acme=alice", b"identity-required 4")
            check("blind grant cannot undo revocation in identity mode", 403, snapshot_ack=ack)
            ack = update(b"if-current 4 5 acme=alice", b"identity-required 4")
            check("matching revision alone cannot grant access in identity mode", 403, snapshot_ack=ack)
            metrics("missing identity never occupies an update slot", "identity", limit=2, queue_ms=250,
                    identity_required=2)
            ack = update(b"if-identity " + other_base + b" 5 acme=alice", b"identity-mismatch 4")
            check("identity writer rejects the base consumed before restart", 403, snapshot_ack=ack)
            if other_active.read_bytes() != revoked:
                raise AssertionError("rejected identity writes changed the revoked policy")
            ack = update(b"if-identity " + current + b" 5 acme=bob", b"applied 5")
            check("exact base grants only the new subject", 200, "bob", snapshot_ack=ack)
            ack = update(b"if-identity " + current + b" 6 acme=alice", b"identity-mismatch 5")
            check("consumed identity cannot transfer the new grant", 403, snapshot_ack=ack)
            metrics("identity mode counts accepted and rejected writes", "identity",
                    limit=2, peak=1, queue_ms=250, identity_required=2, identity_mismatch=2, applied=1)
            crash(service)

        frozen = other_active.read_bytes()
        with instance("read-only", admin_port, store=other_store, write_policy="read-only",
                      requirement=("--require-identity", "5", bob_digest)) as (service, update):
            current = identity("read-only replica reports the restored grant", 5, b"acme=bob")
            for prefix, label in [(b"", "blind"), (b"if-current 5 ", "revision"),
                                  (b"if-identity " + current + b" ", "identity")]:
                ack = update(prefix + b"6 acme=alice", b"read-only 5")
                check(f"read-only replica refuses {label} updates", 403, snapshot_ack=ack)
            check("read-only replica continues serving the installed subject", 200, "bob",
                  revision=read_revision("5"))
            metrics("read-only mode counts every refused update once", "read_only", read_only=3)
            if other_active.read_bytes() != frozen or (other_store / "policy.pending").exists():
                raise AssertionError("read-only update staged or changed checkpoint bytes")
            service.stdin.close()
            if service.wait(timeout=5) != 0:
                raise AssertionError("read-only checkpoint failed to stop on EOF")

        with instance("drain", admin_port, store=other_store, write_policy="identity",
                      requirement=("--require-identity", "5", bob_digest)) as (service, update):
            for invalid in (b"drain-updates -1", b"drain-updates 01", b"drain-updates 2147483648",
                            b"drain-updates 0 extra"):
                update(invalid, b"rejected 5")
            metrics("malformed drain commands keep publication open", "identity")
            ack = update(b"if-identity " + current + b" 6 acme=alice", b"applied 6")
            check("publishing before drain transfers access to Alice", 200, snapshot_ack=ack)
            before = other_active.read_bytes()
            ack = update(b"drain-updates 0", b"updates-drained 6")
            check("update drain leaves authorization available", 200, snapshot_ack=ack)
            final = identity("drained replica reports the last committed identity", 6, b"acme=alice")
            for prefix, label in [(b"", "unconditional"), (b"if-current 6 ", "revision-based"),
                                  (b"if-identity " + final + b" ", "identity-based")]:
                ack = update(prefix + b"7 acme=bob", b"draining 6")
                check(f"drain blocks {label} attempts to restore Bob's access", 403, "bob", snapshot_ack=ack)
            ack = update(b"drain-updates", b"updates-drained 6")
            check("repeated drain keeps the same policy serving", 200, snapshot_ack=ack, revision=read_revision("6"))
            metrics("drain counts refused publications separately from missing bases", "identity",
                    peak=1, draining=True, applied=1, drain_rejected=3)
            if other_active.read_bytes() != before or (other_store / "policy.pending").exists():
                raise AssertionError("drained replica staged or modified a checkpoint")
            service.stdin.close()
            if service.wait(timeout=5) != 0:
                raise AssertionError("drained replica failed to stop")

        with instance("after-drain", admin_port, store=other_store, write_policy="identity",
                      requirement=("--require-identity", *final.decode("ascii").split())) as (service, update):
            metrics("verified restart opens a fresh publication handle", "identity")
            check("revocation survives the drained replica handoff", 403, "bob")
            ack = update(b"if-identity " + final + b" 7 empty", b"applied 7")
            check("new handle accepts a revocation from the drained base", 403, snapshot_ack=ack)
            service.stdin.close()
            if service.wait(timeout=5) != 0:
                raise AssertionError("replacement replica failed to stop")

        saved = active.read_bytes()
        active.write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))
        code = expect_exit(command, success=False)
        check("corrupt checkpoint prevents startup", 503, "bob", startup_exit=code)
    return cases


def check_readiness_metrics(port, mode, state, rejected=None):
    response, body = fetch_admin_text("/metrics", port=port)
    metric = "envoy_ext_authz_checkpoint_readiness"
    states = ("ready", "behind", "ahead", "digest_mismatch")
    expected = [f'{metric}{{mode="{mode}",state="{key}"}} {int(key == state)}' for key in states]
    counter = "envoy_ext_authz_checkpoint_rejected_total"
    expected_totals = [f'{counter}{{mode="{mode}",reason="{key}"}} {(rejected or {}).get(key, 0)}'
                       for key in states[1:]]
    lines = body.decode("ascii").splitlines()
    if (response.status != 200 or state not in states or lines.count(f"# TYPE {metric} gauge") != 1
            or sorted(line for line in lines if line.startswith(metric)) != sorted(expected)
            or lines.count(f"# TYPE {counter} counter") != 1
            or sorted(line for line in lines if line.startswith(counter)) != sorted(expected_totals)
            or re.search(rb"[0-9a-f]{64}|alice|acme|bob", body)):
        raise AssertionError(f"unexpected checkpoint metrics for {mode} target, expected {state}")


def verify_checkpoint_readiness(args, tmp, upstream, envoy):
    directory = tmp / "revision-gate"
    directory.mkdir(mode=0o700)
    subprocess.run([str(args.server), "checkpoint-init", str(directory)], check=True)
    config = yaml.safe_load(CONFIG.read_text())
    authz = next(c for c in config["static_resources"]["clusters"] if c["name"] == "authz")
    configure_health_probe(config, authz, {
        "grpc_health_check": {"service_name": "envoy.service.auth.v3.Authorization"},
    })
    config_path = tmp / "revision-gate.yaml"
    config_path.write_text(yaml.safe_dump(config))
    command = [str(args.server), "reload-checkpoint", str(directory), "19006"]
    cases = []

    def probe(name, installed, minimum, status, ack=None, *, exact_ready=None):
        ready = installed >= minimum if exact_ready is None else exact_ready
        suffix = "" if exact_ready is None else " exact"
        expected = f"{'ready' if ready else 'waiting'} {installed} {minimum}{suffix}\n".encode("ascii")
        response, body = fetch_admin_text("/checkpoint-readiness")
        if (response.status != 200 or body != expected or response.headers.get("Cache-Control") != "no-store"
                or response.headers.get_content_type() != "text/plain"):
            raise AssertionError(f"{name}: inconsistent revision readiness {body!r}")
        if ready:
            state = "ready"
        elif installed == minimum:
            state = "digest_mismatch"
        else:
            state = "behind" if installed < minimum else "ahead"
        check_readiness_metrics(19006, "minimum" if exact_ready is None else "exact", state)
        healthy = wait_for_health(admin_port, int(ready))
        case = verify_request(upstream, name, status, user="alice" if status == 200 else None,
                              upstream_authorization=False if status == 200 else None)
        cases.append({**case, "revision": str(installed), "minimum": str(minimum),
                      **({"exact_target": True} if exact_ready is not None else {}),
                      "healthy_authz_endpoints": healthy, **({"snapshot_ack": ack} if ack else {})})

    @contextmanager
    def revision_instance(label, options, *, exact=False):
        mode = ["--strict-revisions", "--ready-at-identity"] if exact else ["--ready-at-revision"]
        log = tmp / f"{label}.log"
        address_path = tmp / f"{label}.addr"
        gateway = envoy + [str(config_path), "--admin-address-path", str(address_path)]
        with ExitStack() as processes:
            service = processes.enter_context(running(command + mode + options, log, 19001, stdin=subprocess.PIPE))
            output = processes.enter_context(log.open("rb"))
            processes.enter_context(running(gateway, tmp / f"{label}-envoy.log", 19000))
            port = int(address_path.read_text().strip().rsplit(":", 1)[1])

            def update(line, expected):
                return send_reload_update(service, output, line + b"\n", expected)

            yield port, update
            service.stdin.close()
            if service.wait(timeout=5) != 0:
                raise AssertionError("revision-gated service did not close cleanly")

    with revision_instance("revision-gate", ["2", "--min-revision", "0"]) as (admin_port, update):
        probe("a restored checkpoint below the target stays out of rotation", 0, 2, 503)
        probe("a synchronous listener cannot acknowledge stale async cleanup", 0, 2, 503,
              update(b"wait-stale 0", b"stale-disabled 0"))
        update(b"drain-stale 0 0 0", b"stale-disabled 0")
        update(b"start-drain 0 0 0", b"stale-disabled 0")
        response, _ = fetch_admin_text("/checkpoint-readiness", "POST")
        if response.status != 405 or response.headers.get("Allow") != "GET":
            raise AssertionError("checkpoint readiness endpoint must be read-only")
        probe("a committed but outdated grant cannot admit Alice", 1, 2, 503,
              update(b"1 acme=alice", b"applied 1"))
        probe("failed candidate compilation cannot satisfy the readiness target", 1, 2, 503,
              update(b"2 acme=unknown", b"rejected 1"))
        pending = directory / "policy.pending"
        pending.mkdir()
        try:
            probe("storage failure leaves the old grant unavailable", 1, 2, 503,
                  update(b"2 empty", b"rejected 1"))
        finally:
            pending.rmdir()
        probe("committed revocation makes the replica healthy without granting access", 2, 2, 403,
              update(b"2 empty", b"applied 2"))
        probe("a newer authorized policy reaches the upstream", 3, 2, 200,
              update(b"3 acme=alice", b"applied 3"))
        probe("raising the readiness target withdraws an active grant", 3, 5, 503,
              update(b"ready-at 5", b"waiting 3"))
        probe("a delayed control message cannot lower the target", 3, 5, 503,
              update(b"ready-at 3", b"threshold-regression 3"))
        probe("a malformed target cannot change membership", 3, 5, 503,
              update(b"ready-at 05", b"rejected 3"))
        probe("a revision above the target resumes service", 6, 5, 200,
              update(b"6 acme=alice", b"applied 6"))
        probe("repeating a satisfied target keeps the grant serving", 6, 5, 200,
              update(b"ready-at 5", b"ready 6"))
        probe("draining publications preserves a ready replica", 6, 5, 200,
              update(b"drain-updates", b"updates-drained 6"))

    digest = hashlib.sha256(b"acme=alice").hexdigest()
    options = ["7", "--require-identity", "6", digest]
    with revision_instance("restored-gate", options) as (admin_port, update):
        probe("verified but superseded grant is unavailable on restart", 6, 7, 503)
        probe("restored grant cannot reactivate through an equal retry", 6, 7, 503,
              update(b"6 acme=alice", b"current 6"))
        probe("replacement becomes healthy only after committing revocation", 7, 7, 403,
              update(b"if-current 6 7 empty", b"applied 7"))

    empty = hashlib.sha256(b"empty").hexdigest()

    def target(revision, sha):
        return f"ready-identity {revision} {sha}".encode("ascii")

    options = ["7", digest, "--require-identity", "7", empty]
    with revision_instance("exact-target", options, exact=True) as (admin_port, update):
        probe("startup identity passes but a different release digest blocks readiness", 7, 7, 503,
              exact_ready=False)
        probe("a revision-only command cannot relax an exact target", 7, 7, 503,
              update(b"ready-at 7", b"readiness-mode 7"), exact_ready=False)
        probe("an installed digest cannot replace a conflicting release target", 7, 7, 503,
              update(target(7, empty), b"target-conflict 7"), exact_ready=False)
        probe("truncated release digest leaves exact readiness unchanged", 7, 7, 503,
              update(target(8, digest[:-1]), b"rejected 7"), exact_ready=False)
        probe("announcing the next release alone cannot serve it", 7, 8, 503,
              update(target(8, digest), b"waiting 7"), exact_ready=False)
        probe("committing the confirmed grant activates exact readiness", 8, 8, 200,
              update(b"8 acme=alice", b"applied 8"), exact_ready=True)
        probe("a delayed exact target cannot displace the active release", 8, 8, 200,
              update(target(7, digest), b"threshold-regression 8"), exact_ready=True)
        probe("a later revision with identical bytes needs separate confirmation", 9, 8, 503,
              update(b"9 acme=alice", b"applied 9"), exact_ready=False)
        probe("confirming the installed revision returns the replica to service", 9, 9, 200,
              update(target(9, digest), b"ready 9"), exact_ready=True)

    with revision_instance("exact-restart", ["9", empty], exact=True) as (admin_port, update):
        probe("a divergent grant at the release revision stays unavailable on restart", 9, 9, 503,
              exact_ready=False)
        probe("replaying the divergent grant cannot restore service", 9, 9, 503,
              update(b"9 acme=alice", b"current 9"), exact_ready=False)
        probe("strict revisions reject an in-place repair of a divergent grant", 9, 9, 503,
              update(b"9 empty", b"conflict 9"), exact_ready=False)
        probe("confirming a future revocation keeps the old grant unavailable", 9, 10, 503,
              update(target(10, empty), b"waiting 9"), exact_ready=False)
        probe("the confirmed revocation restores health and denies Alice", 10, 10, 403,
              update(b"10 empty", b"applied 10"), exact_ready=True)

    return cases


def authz_request_counts(admin_port):
    response, body = fetch_admin_text("/clusters?format=json", port=admin_port)
    if response.status != 200:
        raise AssertionError("cannot read per-endpoint Envoy counters")
    cluster = next(c for c in json.loads(body)["cluster_statuses"] if c["name"] == "authz")
    counts = {}
    for host in cluster["host_statuses"]:
        port = host["address"]["socket_address"]["port_value"]
        total = next(s for s in host["stats"] if s["name"] == "rq_total")
        counts[port] = int(total.get("value", 0))
    return counts


def verify_checkpoint_rollout(args, tmp, upstream, envoy):
    cases = []
    for delayed in (False, True):
        directory = tmp / ("delayed-probes" if delayed else "normal-probes")
        directory.mkdir()
        cases.extend(checkpoint_pool(args, directory, upstream, envoy, delayed=delayed))
    cases.extend(verify_pending_results(args, tmp, upstream, envoy))
    for mode in ("automatic", "manual", "grace", "background", "scoped"):
        cases.extend(verify_pending_results(args, tmp, upstream, envoy, mode=mode))
    return cases


def verify_pending_results(args, tmp, upstream, envoy, *, mode="discard"):
    directory = tmp / f"{mode}-checkpoint"
    directory.mkdir(mode=0o700)
    subprocess.run([str(args.server), "checkpoint-init", str(directory)], check=True)
    slots = 2 if mode in ("grace", "background", "scoped") else 1
    flags = []
    if mode != "discard":
        switch = "--cancel-stale-checks" if mode == "automatic" else "--manual-stale-cancellation"
        flags = [switch, "--max-in-flight", str(slots)]
    command = [str(args.server), "reload-checkpoint-async", str(directory), *flags, "19006",
               "--strict-revisions", "--ready-at-revision", "1"]
    config = yaml.safe_load(CONFIG.read_text())
    manager = config["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
    ext = next(f["typed_config"] for f in manager["http_filters"] if f["name"] == "envoy.filters.http.ext_authz")
    ext["grpc_service"]["timeout"] = "2.5s"
    path = tmp / "async-checkpoint.yaml"
    path.write_text(yaml.safe_dump(config))
    log = tmp / "async-checkpoint.log"
    cases = []
    with ExitStack() as stack:
        backend = stack.enter_context(permission_directory(hold_timeout=5))
        service = stack.enter_context(running(command, log, 19001, stdin=subprocess.PIPE))
        output = stack.enter_context(log.open("rb"))
        stack.enter_context(running(envoy + [str(path)], tmp / "async-checkpoint-envoy.log", 19000))
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=slots))

        def update(line, ack, *, interim=None):
            return send_reload_update(service, output, line.encode("ascii") + b"\n", ack.encode("ascii"),
                                      interim=interim.encode("ascii") if interim else None)

        if mode in ("background", "scoped"):
            return verify_background_drain(upstream, backend, pool, update, scoped=mode == "scoped")
        if mode == "grace":
            return verify_grace_drain(upstream, backend, pool, update)
        if mode != "discard":
            return verify_stale_cancellation(upstream, backend, pool, update, manual=mode == "manual")

        def check(label, status, discarded, *, updates=(), lookup=True, reply=(200, b"acme")):
            backend.entries["/allow/alice"] = reply
            start = len(backend.lookups)
            acks = []
            if updates:
                backend.release_alice.clear()
            try:
                pending = pool.submit(verify_request, upstream, label, status,
                                      user="alice" if status == 200 else None,
                                      upstream_authorization=False if status == 200 else None)
                if updates:
                    if not backend.alice_waiting.acquire(timeout=2):
                        raise AssertionError(f"{label}: policy did not suspend in the directory")
                    acks = [update(*pair) for pair in updates]
                    if pending.done():
                        raise AssertionError(f"{label}: check ended before the directory was released")
            finally:
                backend.release_alice.set()
            case = pending.result(timeout=4)
            if backend.lookups[start:] != (["/allow/alice"] if lookup else []) or backend.received_credentials:
                raise AssertionError(f"{label}: unexpected directory lookup or credentials")
            response, body = fetch_admin_text("/metrics")
            metric = "envoy_ext_authz_discarded_results_total"
            lines = body.decode("ascii").splitlines()
            if (response.status != 200 or lines.count(f"# TYPE {metric} counter") != 1
                    or [s for s in lines if s.startswith(metric)] != [f"{metric} {discarded}"]):
                raise AssertionError(f"{label}: incorrect discarded result count")
            cases.append({**case, "discarded_results": discarded, "updates_during_lookup": acks,
                          "directory_lookups": len(backend.lookups) - start})

        update("1 acme=alice", "applied 1")
        check("a confirmed async grant forwards only the verified identity", 200, 0)
        check("ignored and invalid writes preserve a pending grant", 200, 0, updates=[
            ("1 acme=alice", "current 1"), ("0 empty", "stale 1"), ("1 empty", "conflict 1"),
            ("2 acme=unknown", "rejected 1"), ("ready-at 1", "ready 1")])
        check("a committed revocation discards the pending directory grant", 503, 1,
              updates=[("2 empty", "applied 2")])
        check("the installed revocation bypasses the directory", 403, 1, lookup=False)
        update("3 acme=alice", "applied 3")
        check("withdrawing readiness alone invalidates the pending grant", 503, 2,
              updates=[("ready-at 4", "waiting 3")])
        check("new checks refused before admission do not count as discarded results", 503, 2, lookup=False)
        check_readiness_metrics(19006, "minimum", "behind", {"behind": 1})
        update("4 acme=alice", "applied 4")
        check("withdrawal and recovery during a lookup discard one result", 503, 3,
              updates=[("ready-at 5", "waiting 4"), ("5 acme=alice", "applied 5")])
        check("a pending directory denial also expires on replacement", 503, 4, reply=(404, b""),
              updates=[("6 acme=alice", "applied 6")])
        check("directory failure retains its own outcome during replacement", 503, 4, reply=(503, b""),
              updates=[("7 acme=alice", "applied 7")])
        check("fresh checks succeed after multiple invalidations", 200, 4)
        check_readiness_metrics(19006, "minimum", "ready", {"behind": 1})
        cases.extend(verify_stale_drain(upstream, backend, pool, update))
    return cases


def verify_stale_drain(upstream, backend, pool, update):
    cases = []
    metric = "envoy_ext_authz_stale_checks_pending"

    def observe(label, count, *, command=None, case=None):
        ack = update(*command) if command else None
        response, body = fetch_admin_text("/metrics")
        lines = body.decode("ascii").splitlines()
        if (response.status != 200 or lines.count(f"# TYPE {metric} gauge") != 1
                or [s for s in lines if s.startswith(metric)] != [f"{metric} {count}"]):
            raise AssertionError(f"{label}: inaccurate stale count")
        cases.append({"case": label, "stale_pending": count, **(case or {}),
                      **({"snapshot_ack": ack} if ack else {})})

    update("cancel-stale 7", "stale-disabled 7")
    update("drain-stale 7 0 0", "stale-disabled 7")
    update("start-drain 7 0 0", "stale-disabled 7")
    for invalid in ("wait-stale", "wait-stale -1", "wait-stale 00", "wait-stale 2147483648", "wait-stale 1 2"):
        update(invalid, "rejected 7")
    before = upstream.requests
    start = len(backend.lookups)
    backend.release_alice.clear()
    pending = pool.submit(call_gateway)
    try:
        if not backend.alice_waiting.acquire(timeout=2):
            raise AssertionError("stale drain test did not reach the directory")
        observe("an active lookup for the current policy does not delay cleanup", 0,
                command=("wait-stale 0", "stale-drained 7"))
        observe("a conflicting write leaves the pending lookup current", 0,
                command=("7 empty", "conflict 7"))
        observe("withdrawal marks an admitted lookup stale before a new policy arrives", 1,
                command=("ready-at 8", "waiting 7"))
        observe("a bounded cleanup wait can expire without cancelling the lookup", 1,
                command=("wait-stale 15", "stale-pending 7"))
        observe("publishing the replacement preserves the old cleanup count", 1,
                command=("8 other=bob", "applied 8"))
        observe("a second replacement cannot count the same lookup twice", 1,
                command=("9 other=bob", "applied 9"))
        bob = verify_request(upstream, "the current policy serves Bob during old policy cleanup", 200,
                             path="/tenants/other/orders/1", headers={"Authorization": "Bearer bob-demo"},
                             user="bob", upstream_authorization=False)
        observe(bob["case"], 1, case=bob, command=("wait-stale 0", "stale-pending 9"))
        if pending.done() or backend.lookups[start:] != ["/allow/alice", "/allow/bob"]:
            raise AssertionError("expected only the previous Alice lookup to remain pending")
    finally:
        backend.release_alice.set()
    observe("cleanup can be confirmed after the directory resumes", 0,
            command=("wait-stale 1000", "stale-drained 9"))
    response, _ = pending.result(timeout=3)
    if response.status != 503 or upstream.requests - before != 1 or backend.received_credentials:
        raise AssertionError("obsolete grant reached the upstream or leaked credentials")
    observe("the drained result never forwards Alice", 0, case={"http": response.status, "upstream_requests": 0})
    denied = verify_request(upstream, "new checks still enforce the committed revocation after cleanup", 403)
    observe(denied["case"], 0, case=denied, command=("wait-stale 0", "stale-drained 9"))
    return cases


def verify_drain_counts(cancelled, remaining):
    response, body = fetch_admin_text("/metrics")
    lines = body.decode("ascii").splitlines()
    gauge = "envoy_ext_authz_stale_checks_cancel_requested"
    if lines.count(f"# TYPE {gauge} gauge") != 1:
        raise AssertionError("missing manual cancellation gauge")
    for name, count in (("cancelled_stale_checks_total", cancelled), ("stale_checks_cancel_requested", 0),
                        ("discarded_results_total", 0), ("stale_checks_pending", remaining)):
        metric = f"envoy_ext_authz_{name}"
        if response.status != 200 or [s for s in lines if s.startswith(metric)] != [f"{metric} {count}"]:
            raise AssertionError(f"unexpected {metric} during grace drain")


def verify_background_drain(upstream, backend, pool, update, *, scoped):
    cases = []
    before = upstream.requests
    bob = {"path": "/tenants/other/orders/1", "headers": {"Authorization": "Bearer bob-demo"}}

    kind = "scoped_drain" if scoped else "background_drain"

    def record(case, **fields):
        cases.append({**case, kind: True, **fields})

    def hold():
        request = pool.submit(call_gateway)
        if not backend.alice_waiting.acquire(timeout=2):
            raise AssertionError("Alice did not reach the permission directory")
        return request

    def blocked(request, name, **fields):
        response, _ = request.result(timeout=3)
        if response.status != 503 or backend.alice_resumed.acquire(blocking=False):
            raise AssertionError("expected an unavailable policy before its directory lookup resumed")
        record({"case": name, "http": response.status, "upstream_requests": 0}, directory_held=True, **fields)

    def scoped_cleanup(old):
        started = update("start-drain 2 10000 500", "drain-started 1 2")
        later = hold()
        update("ready-at 3", "waiting 2")
        one = update("progress-drain 1", "drain-progress 1 2 1 1 0 2")
        verify_drain_counts(0, 2)
        record(verify_request(upstream, "same-revision withdrawal leaves the captured count unchanged",
                              503, **bob), controls=[started, one], listener_pending=2)
        update("3 other=bob", "applied 3")
        wrong = update("signal-drain 1 2", "base-mismatch 3")
        unknown = update("signal-drain 2 3", "drain-unknown 3")
        for bad in ("progress-drain 01", "progress-drain 1 2", "signal-drain 1", "signal-drain 01 3",
                    "signal-drain 1 03", "signal-drain 1 3 0", "signal-drain 18446744073709551616 3"):
            update(bad, "rejected 3")
        active = update("progress-drain 1", "drain-progress 1 2 1 1 0 3")
        verify_drain_counts(0, 2)
        record(verify_request(upstream, "an obsolete revision or task ID cannot release either slot",
                              503, **bob), controls=[wrong, unknown, active], listener_pending=2)
        signal = update("signal-drain 1 3", "drain-signalled 1 1 3")
        duplicate = update("signal-drain 1 3", "drain-signalled 1 0 3")
        blocked(old, "early signalling applies only to the retained snapshot", controls=[signal, duplicate])
        report = update("poll-drain 1", "drain-finished 1 1 0 0 3", interim="drain-running 1 3")
        clear = update("progress-drain 1", "drain-progress 1 2 1 0 0 3")
        verify_drain_counts(1, 1)
        if later.done() or upstream.requests != before:
            raise AssertionError("a targeted signal affected a later withdrawal or allowed a stale result")
        record(verify_request(upstream, "Bob uses one slot while the second snapshot is pending", 200,
                              user="bob", upstream_authorization=False, **bob),
               controls=[report, clear], listener_pending=1, directory_held=True)
        update("start-drain 3 0 0", "drain-started 2 3")
        update("signal-drain 1 3", "drain-unknown 3")
        update("progress-drain 1", "drain-unknown 3")
        blocked(later, "the later withdrawal has a separate cleanup report")
        historical = update("poll-drain 2", "drain-finished 2 1 1 1 3", interim="drain-running 2 3")
        current = update("progress-drain 2", "drain-progress 2 3 1 0 0 3")
        update("poll-drain 2", historical)
        verify_drain_counts(2, 0)
        record(verify_request(upstream, "live cleanup reaches zero without rewriting the original report", 403),
               controls=[historical, current], listener_pending=0)

    def background_cleanup(old):
        update("poll-drain 0", "drain-unknown 2")
        update("start-drain 1 0 0", "base-mismatch 2")
        for bad in ("start-drain 2 0", "start-drain 2 0 0 0", "start-drain 2 -1 1",
                    "poll-drain 01", "stop-drain 1 2", "stop-drain 18446744073709551616"):
            update(bad, "rejected 2")
        started = update("start-drain 2 10000 500", "drain-started 1 2")
        busy = update("start-drain 2 0 0", "drain-busy 1 2")
        update("report-drain 1", "drain-running 1 2")
        withdrawn = update("ready-at 3", "waiting 2")
        running_ack = update("poll-drain 1", "drain-running 1 2")
        record(verify_request(upstream, "readiness withdrawal takes effect during background grace", 503, **bob),
               controls=[started, busy, withdrawn, running_ack])
        stopped = update("stop-drain 1", "drain-stopped 1 2")
        update("report-drain 1", "drain-interrupted 1 2 1 1 0 2")
        update("poll-drain 1", "drain-unknown 2")
        update("progress-drain 1", "drain-unknown 2")
        update("signal-drain 1 2", "drain-unknown 2")
        update("wait-stale 0", "stale-pending 2")
        if old.done():
            raise AssertionError("stopping the grace waiter cancelled the policy")
        update("3 acme=alice,other=bob", "applied 3")
        started = update("start-drain 3 500 1000", "drain-started 2 3")
        update("stop-drain 1", "drain-unknown 3")
        later = hold()
        installed = update("4 other=bob", "applied 4")
        running_ack = update("poll-drain 2", "drain-running 2 4")
        record(verify_request(upstream, "both slots remain occupied across a concurrent revision change", 503,
                              **bob), controls=[stopped, started, installed, running_ack])
        blocked(old, "background drain cancels only the captured revision")
        report = update("poll-drain 2", "drain-finished 2 1 1 0 4", interim="drain-running 2 4")
        update("stop-drain 2", report)
        pending = update("wait-stale 0", "stale-pending 4")
        verify_drain_counts(1, 1)
        if later.done() or upstream.requests != before:
            raise AssertionError("the new withdrawal joined the earlier drain or forwarded a stale grant")
        record(verify_request(upstream, "Bob reuses the first slot while the newer stale check remains", 200,
                              user="bob", upstream_authorization=False, **bob),
               controls=[report, pending], directory_held=True)
        started = update("start-drain 4 0 0", "drain-started 3 4")
        update("poll-drain 2", "drain-unknown 4")
        blocked(later, "a separate background task releases the second slot", controls=[started])
        done = update("poll-drain 3", "drain-finished 3 1 1 1 4", interim="drain-running 3 4")
        cleanup = update("wait-stale 1000", "stale-drained 4")
        update("poll-drain 3", done)
        verify_drain_counts(2, 0)
        record(verify_request(upstream, "completing both drains preserves the latest revocation", 403),
               controls=[done, cleanup])

    update("1 acme=alice", "applied 1")
    backend.release_alice.clear()
    try:
        old = hold()
        update("2 acme=alice,other=bob", "applied 2")
        update("report-drain 1", "drain-unknown 2")
        if scoped:
            scoped_cleanup(old)
        else:
            background_cleanup(old)
        if upstream.requests != before + 1 or backend.received_credentials or backend.lookups != [
                "/allow/alice", "/allow/alice", "/allow/bob"]:
            raise AssertionError("unexpected upstream or directory traffic during background cleanup")
    finally:
        backend.release_alice.set()
    cases.extend(verify_drain_history(upstream, update, scoped=scoped))
    return cases


def verify_drain_history(upstream, update, *, scoped):
    revision, last = (3, 2) if scoped else (4, 3)
    prefix = "scoped" if scoped else "background"
    cases = []

    def check(label, controls, *, allowed=False):
        if allowed:
            result = verify_request(upstream, f"{prefix}: {label}", 200, path="/tenants/other/orders/1",
                                    headers={"Authorization": "Bearer bob-demo"}, user="bob",
                                    upstream_authorization=False)
        else:
            result = verify_request(upstream, f"{prefix}: {label}", 403)
        cases.append({**result, "drain_history": prefix, "controls": controls})

    for invalid in ("report-drain", "report-drain 01", "report-drain -1", "report-drain 1 2",
                    "report-drain 18446744073709551616"):
        update(invalid, f"rejected {revision}")
    first = "drain-report 1 2 1 0 0" if scoped else "drain-interrupted 1 2 1 1 0"
    recent = f"drain-report {last} {revision} 1 1 1"
    check("historical outcomes cannot restore a revoked grant", [
        update("report-drain 1", f"{first} {revision}"),
        update(f"report-drain {last}", f"{recent} {revision}"),
        update(f"progress-drain {last}", f"drain-progress {last} {revision} 1 0 0 {revision}")])

    current = revision + 1
    update(f"{current} other=bob", f"applied {current}")
    update(f"start-drain {current} 0 0", f"drain-started {last + 1} {current}")
    check("archived IDs are readable but cannot control a newer drain", [
        update(f"report-drain {last}", f"{recent} {current}"),
        update(f"stop-drain {last}", f"drain-unknown {current}"),
        update(f"signal-drain {last} {current}", f"drain-unknown {current}"),
        update(f"report-drain {last + 1}", f"drain-report {last + 1} {current} 0 0 0 {current}",
               interim=f"drain-running {last + 1} {current}")], allowed=True)
    if not scoped:
        # The current handle is separate from the 32 archived outcomes.
        for task_id in range(last + 2, 34):
            update(f"start-drain {current} 0 0", f"drain-started {task_id} {current}")
            update(f"report-drain {task_id}", f"drain-report {task_id} {current} 0 0 0 {current}",
                   interim=f"drain-running {task_id} {current}")
        oldest = update("report-drain 1", f"{first} {current}")
        update(f"start-drain {current} 0 0", f"drain-started 34 {current}")
        check("the 33rd archived task evicts only the oldest outcome", [
            oldest, update("report-drain 1", f"drain-unknown {current}"),
            update("report-drain 2", f"drain-report 2 3 1 1 0 {current}"),
            update("report-drain 33", f"drain-report 33 {current} 0 0 0 {current}")])
    verify_drain_counts(2, 0)
    return cases


def verify_grace_drain(upstream, backend, pool, update):
    cases = []
    bob = {"path": "/tenants/other/orders/1", "headers": {"Authorization": "Bearer bob-demo"}}
    update("1 acme=alice", "applied 1")
    update("drain-stale 1 2147483647 0", "drain-complete 0 0 0 1")

    def held_lookup(label):
        request = pool.submit(verify_request, upstream, label, 503)
        if not backend.alice_waiting.acquire(timeout=2):
            raise AssertionError("directory did not suspend the old policy")
        return request

    def record(case, **fields):
        cases.append({**case, "grace_drain": True, "max_in_flight": 2, **fields})

    backend.release_alice.clear()
    try:
        first = held_lookup("grace drain blocks the grant from revision one")
        update("2 acme=alice,other=bob", "applied 2")
        second = held_lookup("grace drain blocks the grant from revision two")
        update("3 other=bob", "applied 3")
        wrong = update("drain-stale 2 0 0", "base-mismatch 3")
        for bad in ("drain-stale", "drain-stale 3 1", "drain-stale 3 -1 0",
                    "drain-stale 3 1 2147483648", "drain-stale 3 0 0 0"):
            update(bad, "rejected 3")
        verify_drain_counts(0, 2)
        record(verify_request(upstream, "invalid drain commands leave both slots occupied", 503, **bob),
               snapshot_ack=wrong)
        ack = update("drain-stale 3 15 1000", "drain-complete 2 2 0 3")
        record(first.result(timeout=3), snapshot_ack=ack, directory_held=True)
        record(second.result(timeout=3), snapshot_ack=ack, directory_held=True)
        verify_drain_counts(2, 0)
        empty = update("drain-stale 3 0 0", "drain-complete 0 0 0 3")
        record(verify_request(upstream, "Bob uses the new policy before either old lookup resumes", 200,
                              user="bob", upstream_authorization=False, **bob),
               snapshot_ack=empty, directory_held=True)
        if backend.alice_resumed.acquire(blocking=False):
            raise AssertionError("the directory replied before capacity was recovered")
    finally:
        backend.release_alice.set()
    for _ in range(2):
        if not backend.alice_resumed.acquire(timeout=2):
            raise AssertionError("old directory lookup never resumed")
    record(verify_request(upstream, "the drained revisions cannot restore Alice's access", 403))

    update("4 acme=alice,other=bob", "applied 4")
    backend.release_alice.clear()
    try:
        pending = held_lookup("zero cleanup budget reports a pending withdrawal")
        update("ready-at 5", "waiting 4")
        ack = update("drain-stale 4 0 0", "drain-pending 1 1 1 4")
        done = update("wait-stale 1000", "stale-drained 4")
        record(pending.result(timeout=3), snapshot_ack=ack, cleanup_ack=done, directory_held=True)
        verify_drain_counts(3, 0)
        record(verify_request(upstream, "cleanup alone cannot reopen a withdrawn listener", 503, **bob))
        update("5 other=bob", "applied 5")
        record(verify_request(upstream, "Bob returns after the required policy is installed", 200,
                              user="bob", upstream_authorization=False, **bob), directory_held=True)
        if backend.alice_resumed.acquire(blocking=False):
            raise AssertionError("the withdrawn directory lookup already resumed")
    finally:
        backend.release_alice.set()
    if backend.lookups != ["/allow/alice", "/allow/alice", "/allow/bob", "/allow/alice", "/allow/bob"] or backend.received_credentials:
        raise AssertionError("unexpected directory traffic during grace drain")
    return cases


def verify_stale_cancellation(upstream, backend, pool, update, *, manual):
    cases = []
    bob = {"path": "/tenants/other/orders/1", "headers": {"Authorization": "Bearer bob-demo"}}

    def record(case, cancelled, **fields):
        response, body = fetch_admin_text("/metrics")
        lines = body.decode("ascii").splitlines()
        for suffix, value in (("cancelled_stale_checks", cancelled), ("discarded_results", 0)):
            metric = f"envoy_ext_authz_{suffix}_total"
            if (response.status != 200 or lines.count(f"# TYPE {metric} counter") != 1
                    or [s for s in lines if s.startswith(metric)] != [f"{metric} {value}"]):
                raise AssertionError(f"unexpected {metric} after {case['case']}")
        gauge = "envoy_ext_authz_stale_checks_cancel_requested"
        if (f"# TYPE {gauge} gauge" in lines) != manual:
            raise AssertionError("manual cancellation gauge disagrees with the configured mode")
        if manual:
            case = {**case, "case": "manual cancellation: " + case["case"], "manual_cancellation": True}
        cases.append({**case, "cancelled_stale_checks": cancelled, "max_in_flight": 1, **fields})

    def suspend(label, cancelled, change, *, restore=None):
        backend.release_alice.clear()
        start = len(backend.lookups)
        pending = pool.submit(verify_request, upstream, label, 503)
        try:
            if not backend.alice_waiting.acquire(timeout=2):
                raise AssertionError("Alice did not reach the directory")
            record(verify_request(upstream, f"{label}: Bob sees a full listener", 503, **bob),
                   cancelled - 1)
            if backend.lookups[start:] != ["/allow/alice"] or pending.done():
                raise AssertionError("expected one suspended lookup and no spare capacity")
            ack = update(*change)
            revision = int(ack.split()[-1])
            controls = []
            if manual:
                controls.append(update("wait-stale 15", f"stale-pending {revision}"))
                controls.append(update(f"cancel-stale {revision - 1}", f"base-mismatch {revision}"))
                for invalid in ("cancel-stale", "cancel-stale -1", "cancel-stale 02",
                                "cancel-stale 18446744073709551616", "cancel-stale 2 3"):
                    update(invalid, f"rejected {revision}")
                if pending.done() or backend.alice_resumed.acquire(blocking=False):
                    raise AssertionError("a stale or malformed command interrupted the directory check")
                controls.append(update("wait-stale 0", f"stale-pending {revision}"))
                controls.append(update(f"cancel-stale {revision}", f"cancel-requested {revision}"))
                controls.append(update("wait-stale 1000", f"stale-drained {revision}"))
                controls.append(update(f"cancel-stale {revision}", f"no-cancel {revision}"))
            # The directory is still blocked. A policy timeout must not satisfy this check.
            record(pending.result(timeout=3), cancelled, snapshot_ack=ack, directory_held=True,
                   **({"controls": controls} if manual else {}))
            update("wait-stale 0", f"stale-drained {revision}")
            if restore:
                record(verify_request(upstream, "a withdrawn listener still refuses Bob", 503, **bob),
                       cancelled)
                update(*restore)
            record(verify_request(upstream, f"{label}: Bob reuses the slot before Alice resumes", 200,
                                  user="bob", upstream_authorization=False, **bob),
                   cancelled, directory_held=True)
            if backend.lookups[start:] != ["/allow/alice", "/allow/bob"] or backend.received_credentials:
                raise AssertionError("unexpected directory traffic after cancellation")
            if backend.alice_resumed.acquire(blocking=False):
                raise AssertionError("directory resumed before capacity was reused")
        finally:
            backend.release_alice.set()
        if not backend.alice_resumed.acquire(timeout=2):
            raise AssertionError("directory did not resume")

    update("1 acme=alice,other=bob", "applied 1")
    update("cancel-stale 1", "no-cancel 1" if manual else "stale-disabled 1")
    if not manual:
        update("drain-stale 1 0 0", "stale-disabled 1")
        update("start-drain 1 0 0", "stale-disabled 1")
    suspend("installed revocation cancels Alice", 1, ("2 other=bob", "applied 2"))
    record(verify_request(upstream, "revoked Alice cannot reuse the released slot to read orders", 403), 1)
    update("3 acme=alice,other=bob", "applied 3")
    suspend("readiness withdrawal cancels Alice", 2, ("ready-at 4", "waiting 3"),
            restore=("4 acme=alice,other=bob", "applied 4"))
    record(verify_request(upstream, "a fresh directory lookup works after cancellation", 200,
                          user="alice", upstream_authorization=False), 2)
    check_readiness_metrics(19006, "minimum", "ready", {"behind": 1})
    return cases


def checkpoint_pool(args, tmp, upstream, envoy, *, delayed):
    ports = (19201, 19202)
    queries = (19206, 19207)
    config = yaml.safe_load(CONFIG.read_text())
    authz = next(c for c in config["static_resources"]["clusters"] if c["name"] == "authz")
    endpoints = authz["load_assignment"]["endpoints"][0]["lb_endpoints"]
    endpoints.append(copy.deepcopy(endpoints[0]))
    for endpoint, port in zip(endpoints, ports):
        endpoint["endpoint"]["address"]["socket_address"]["port_value"] = port
    configure_health_probe(config, authz, {
        "grpc_health_check": {"service_name": "envoy.service.auth.v3.Authorization"},
    })
    if delayed:
        # Keep the initial healthy endpoints in rotation until this test finishes.
        authz["health_checks"][0].update(interval="120s", no_traffic_interval="120s")
    path = tmp / "rollout.yaml"
    path.write_text(yaml.safe_dump(config))
    address = tmp / "rollout.addr"
    grant = hashlib.sha256(b"acme=alice").hexdigest()
    revoke = hashlib.sha256(b"empty").hexdigest()
    cases = []
    with ExitStack() as stack:
        def start(i, revision, digest):
            directory = tmp / f"replica-{i}"
            if not directory.exists():
                directory.mkdir(mode=0o700)
                subprocess.run([str(args.server), "checkpoint-init", str(directory)], check=True)
            command = [str(args.server), "reload-checkpoint", str(directory), str(queries[i]),
                       "--grpc-port", str(ports[i]), "--strict-revisions", "--ready-at-identity",
                       str(revision), digest]
            log = tmp / f"replica-{i}-{revision}.log"
            server = stack.enter_context(running(command, log, ports[i], stdin=subprocess.PIPE))
            return server, stack.enter_context(log.open("rb"))

        replicas = [start(i, 1, grant) for i in range(2)]

        def update(index, line, expected):
            return send_reload_update(*replicas[index], (line + "\n").encode("ascii"), expected.encode("ascii"))

        if delayed:
            for i in range(2):
                update(i, "1 acme=alice", "applied 1")
        gateway = envoy + [str(path), "--admin-address-path", str(address)]
        stack.enter_context(running(gateway, tmp / "rollout-envoy.log", 19000))
        admin_port = int(address.read_text().strip().rsplit(":", 1)[1])

        if delayed:
            wait_for_health(admin_port, 2)
            return verify_between_probes(admin_port, upstream, ports, queries, update, revoke)

        def probe(label, left, right, status, ack=None):
            states = [left, right]
            for query, state in zip(queries, states):
                if state != "offline":
                    check_readiness_metrics(query, "exact", state)
            healthy = wait_for_health(admin_port, states.count("ready"))
            before = authz_request_counts(admin_port)
            arrived = upstream.requests
            for _ in range(8):
                verify_request(upstream, label, status, headers={**HEADERS, "x-authenticated-user": "bob"},
                               user="alice" if status == 200 else None,
                               upstream_authorization=False if status == 200 else None)
            after = authz_request_counts(admin_port)
            checks = [after[p] - before[p] for p in ports]
            if (sum(checks) != (8 if healthy else 0)
                    or any((n > 0) != (s == "ready") for n, s in zip(checks, states))):
                raise AssertionError(f"{label}: unexpected gRPC routing {checks} for {states}")
            cases.append({"case": label, "replica_states": states, "authorization_checks": checks,
                          "healthy_authz_endpoints": healthy, "requests": 8, "http": status,
                          "upstream_requests": upstream.requests - arrived, **({"snapshot_ack": ack} if ack else {})})

        probe("neither restored replica has the announced release", "behind", "behind", 503)
        probe("the first committed grant carries all traffic", "ready", "behind", 200,
              update(0, "1 acme=alice", "applied 1"))
        probe("a divergent peer at the same revision receives no checks", "ready", "digest_mismatch", 200,
              update(1, "1 empty", "applied 1"))
        probe("an unconfirmed repair stays outside the pool", "ready", "ahead", 200,
              update(1, "2 acme=alice", "applied 2"))
        probe("both confirmed replicas handle verified identities", "ready", "ready", 200,
              update(1, f"ready-identity 2 {grant}", "ready 2"))
        peer = replicas[1][0]
        peer.stdin.close()
        if peer.wait(timeout=5) != 0:
            raise AssertionError("replica failed to release its checkpoint")
        probe("the surviving grant handles all checks while its peer is offline", "ready", "offline", 200)
        replicas[1] = start(1, 2, grant)
        probe("the restarted peer rejoins with its confirmed checkpoint", "ready", "ready", 200)
        probe("withdrawing the first grant transfers all checks to its peer", "behind", "ready", 200,
              update(0, f"ready-identity 3 {revoke}", "waiting 1"))
        # Withdraw every old grant before serving a stricter policy.
        probe("the revocation barrier stops both old grants", "behind", "behind", 503,
              update(1, f"ready-identity 3 {revoke}", "waiting 2"))
        probe("a grant at the revocation revision cannot reopen traffic", "digest_mismatch", "behind", 503,
              update(0, "3 acme=alice", "applied 3"))
        probe("only the confirmed revocation handles requests", "digest_mismatch", "ready", 403,
              update(1, "3 empty", "applied 3"))
        probe("a conflicting target cannot return a divergent grant to service", "digest_mismatch", "ready", 403,
              update(0, f"ready-identity 3 {grant}", "target-conflict 3"))
        probe("the healthy replica enforces revocation during repair", "behind", "ready", 403,
              update(0, f"ready-identity 4 {revoke}", "waiting 3"))
        probe("both replicas enforce revocation after repair", "ready", "ready", 403,
              update(0, "4 empty", "applied 4"))
        probe("an unconfirmed successor leaves the repaired replica serving", "ready", "ahead", 403,
              update(1, "4 empty", "applied 4"))
        probe("both replicas converge on the same confirmed revocation", "ready", "ready", 403,
              update(1, f"ready-identity 4 {revoke}", "ready 4"))
    return cases


def verify_between_probes(admin_port, upstream, ports, queries, update, revoke):
    cases = []
    totals = [{}, {}]
    size = 24

    def health_checks():
        response, body = fetch_admin_text("/stats?format=json&filter=cluster.authz", port=admin_port)
        stats = {s["name"]: s.get("value", 0) for s in json.loads(body)["stats"] if "name" in s}
        if response.status != 200 or stats["cluster.authz.membership_healthy"] != 2:
            raise AssertionError("expected Envoy to retain both healthy hosts between probes")
        return stats["cluster.authz.health_check.attempt"]

    def request(_):
        response, body = call_gateway(headers={**HEADERS, "x-authenticated-user": "bob"})
        if response.status == 200 and json.loads(body) != ["alice"]:
            raise AssertionError("unexpected upstream identity between probes")
        return response.status

    baseline = health_checks()

    def burst(label, left, right, *, ready_status=403):
        states = [left, right]
        before = authz_request_counts(admin_port)
        arrived = upstream.requests
        credentials = upstream.requests_with_authorization
        with ThreadPoolExecutor(max_workers=4) as pool:
            statuses = list(pool.map(request, range(size)))
        after = authz_request_counts(admin_port)
        checks = [after[p] - before[p] for p in ports]
        if health_checks() != baseline or sum(checks) != size or min(checks) < 1:
            raise AssertionError(f"{label}: invalid probe window or routing counts {checks}")
        refused = 0
        for i, (state, count) in enumerate(zip(states, checks)):
            if state != "ready":
                refused += count
                totals[i][state] = totals[i].get(state, 0) + count
            check_readiness_metrics(queries[i], "exact", state, totals[i])
        forwarded = size - refused if ready_status == 200 else 0
        if (statuses.count(503) != refused or statuses.count(ready_status) != size - refused
                or upstream.requests - arrived != forwarded or upstream.requests_with_authorization != credentials):
            raise AssertionError(f"{label}: unexpected responses {statuses} or upstream traffic")
        cases.append({"case": label, "replica_states": states, "authorization_checks": checks,
                      "healthy_authz_endpoints": 2, "probe_interval_seconds": 120, "additional_probes": 0,
                      "requests": size, "workers": 4, "http_counts": {str(n): statuses.count(n) for n in (200, 403, 503)},
                      "rejected_totals": [dict(t) for t in totals], "upstream_requests": upstream.requests - arrived})

    burst("both grants serve before the next health probe", "ready", "ready", ready_status=200)
    for i in range(2):
        update(i, f"ready-identity 2 {revoke}", "waiting 1")
    burst("both old grants refuse new checks before Envoy notices withdrawal", "behind", "behind")
    update(0, "2 acme=alice", "applied 2")
    update(1, "3 acme=alice", "applied 3")
    burst("two unready grants report distinct refusal reasons between probes", "digest_mismatch", "ahead")
    update(0, f"ready-identity 4 {revoke}", "waiting 2")
    update(1, f"ready-identity 4 {revoke}", "waiting 3")
    burst("retargeting attributes new refusals without rewriting prior counts", "behind", "behind")
    update(0, "4 empty", "applied 4")
    burst("policy denials and admission refusals coexist before the next probe", "ready", "behind")
    update(1, "4 empty", "applied 4")
    burst("both revocations deny access without increasing refusal counters", "ready", "ready")
    return cases


def fetch_admin_text(path, method="GET", port=19006):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request(method, path)
        response = conn.getresponse()
        return response, response.read()
    finally:
        conn.close()


def verify_metrics(args, tmp, upstream, envoy):
    counter = "envoy_ext_authz_checks_total"
    gauge = "envoy_ext_authz_checks_in_flight"
    outcomes = ("allowed", "unauthenticated", "forbidden", "invalid_request", "request_too_large",
                "invalid_decision", "policy_unavailable", "cancelled")
    series = {f'{counter}{{outcome="{outcome}"}}': outcome for outcome in outcomes}
    series[gauge] = "in_flight"
    series[gauge + "_peak"] = "peak_in_flight"
    marker = "metrics-probe-4ec7"
    host = "metrics-client.example.test"
    common = {"Host": host, "x-request-reference": marker, "x-authenticated-user": "metrics-forged-user"}

    def scrape():
        response, body = fetch_admin_text("/metrics")
        headers = response.headers
        if (response.status != 200 or len(headers.get_all("Content-Type", [])) != 1
                or headers.get_content_type() != "text/plain" or headers.get_param("version") != "0.0.4"
                or headers.get_content_charset() != "utf-8"):
            raise AssertionError("metrics: expected HTTP 200 and Prometheus text format 0.0.4 in UTF-8")
        text = body.decode("utf-8")
        if any(value in text for value in (marker, host, common["x-authenticated-user"], "alice", "bob",
                                           ORDER, "/maintenance")):
            raise AssertionError("metrics exposed identifying request data")
        lines = text.splitlines()
        if (not text.endswith("\n") or f"# TYPE {counter} counter" not in lines
                or f"# TYPE {gauge} gauge" not in lines or f"# TYPE {gauge}_peak gauge" not in lines):
            raise AssertionError("metrics: missing counter/gauge type or final newline")
        values = {}
        for line in lines:
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 2 or parts[0] not in series or not re.fullmatch(r"[0-9]+", parts[1]):
                raise AssertionError("metrics: unexpected series, labels or value")
            name = series[parts[0]]
            if name in values:
                raise AssertionError("metrics: duplicate series")
            values[name] = int(parts[1])
        if set(values) != set(series.values()) or values["in_flight"] != 0:
            raise AssertionError("metrics: incomplete series or checks still in flight")
        return values

    cases = []
    with running([str(args.server), "metrics"], tmp / "metrics-authz.log", 19001):
        with running(envoy + [str(CONFIG)], tmp / "metrics-envoy.log", 19000):
            previous = scrape()
            for outcome, status, path, auth in [
                ("allowed", 200, ORDER, HEADERS),
                ("unauthenticated", 401, ORDER, {}),
                ("forbidden", 403, ORDER, {"Authorization": "Bearer bob-demo"}),
                ("policy_unavailable", 503, "/maintenance", HEADERS),
            ]:
                case = verify_request(upstream, "metrics count " + outcome, status, path=path,
                                      headers={**auth, **common}, user="alice" if status == 200 else None,
                                      upstream_authorization=False if status == 200 else None)
                current = scrape()
                if current != {**previous, outcome: previous[outcome] + 1, "peak_in_flight": 1}:
                    raise AssertionError(f"metrics: unexpected counter changes for {outcome}")
                cases.append({**case, "outcome": outcome, "counter_before": previous[outcome],
                              "counter_after": current[outcome], "checks_in_flight": current["in_flight"]})
                previous = current

            before = upstream.requests
            response, _ = fetch_admin_text("/unknown")
            if response.status != 404:
                raise AssertionError(f"metrics: unknown path returned {response.status}")
            method_response, _ = fetch_admin_text("/metrics", "POST")
            if method_response.status != 405 or method_response.headers.get_all("Allow", []) != ["GET"]:
                raise AssertionError("metrics: POST must return HTTP 405 with Allow: GET")
            after = scrape()
            if after != previous or scrape() != after or upstream.requests != before:
                raise AssertionError("metrics HTTP traffic changed counters or reached the upstream")
            counts = {outcome: after[outcome] for outcome in outcomes}
            cases.append({"case": "metrics scrapes and rejected HTTP requests leave authorization counts unchanged",
                          "http": 200, "unknown_path_http": response.status, "method_http": method_response.status,
                          "counters": counts,
                          "checks_in_flight": after["in_flight"], "upstream_requests": upstream.requests - before})
    return cases


def verify_credentials(args, tmp, envoy):
    credential_headers = ("authorization", "cookie", "x-api-key", "x-orders-token")
    marker = "public-order-reference-16"
    headers = {**HEADERS, "Cookie": "fixture_session=demo; fixture_theme=sample",
               "X-Api-Key": "alice-demo", "X-Orders-Token": "fixture-token",
               "x-authenticated-user": "forged", "X-Order-Reference": marker}
    observations = []
    cases = []

    class CredentialUpstream(Upstream):
        def do_GET(self):
            counts = {name: len(self.headers.get_all(name, [])) for name in credential_headers}
            observations.append((counts, self.headers.get_all("x-order-reference", []),
                                 len(self.headers.get_all("api-key", []))))
            super().do_GET()

    with business_upstream(0, CredentialUpstream) as upstream:
        config = yaml.safe_load(CONFIG.read_text())
        cluster = next(c for c in config["static_resources"]["clusters"] if c["name"] == "upstream")
        endpoint = cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]
        endpoint["address"]["socket_address"]["port_value"] = upstream.server_port
        config_path = tmp / "credential-headers.yaml"
        config_path.write_text(yaml.safe_dump(config))

        def allowed(name, request_headers, count, references, *, api_keys=None):
            before = len(observations)
            case = verify_request(upstream, name, 200, headers=request_headers,
                                  user="alice", upstream_authorization=bool(count))
            if len(observations) != before + 1:
                raise AssertionError(f"{name}: missing upstream header observation")
            observed, public_references, observed_keys = observations[-1]
            if api_keys is not None:
                if observed_keys != api_keys:
                    raise AssertionError(f"{name}: upstream api-key count {observed_keys}")
                case["upstream_api_key_count"] = observed_keys
            if observed != dict.fromkeys(credential_headers, count):
                raise AssertionError(f"{name}: unexpected credential header counts {observed}")
            if public_references != references:
                raise AssertionError(f"{name}: unexpected public order reference")
            cases.append({**case, "upstream_credential_header_counts": observed,
                          "upstream_order_references": public_references})

        for mode in ("simple", "credentials", "session", "api-key", "paired-credentials"):
            with ExitStack() as processes:
                processes.enter_context(running([str(args.server), mode], tmp / f"headers-{mode}.log", 19001))
                processes.enter_context(running(envoy + [str(config_path)], tmp / f"headers-envoy-{mode}.log", 19000))
                if mode == "paired-credentials":
                    pair = {**HEADERS, "Api-Key": "alice-demo", "X-Order-Reference": marker}
                    allowed("matching credential pair is consumed", pair, 0, [marker], api_keys=0)
                    for label, supplied, status in [
                        ("missing bearer", {"Api-Key": "alice-demo"}, 401),
                        ("missing api-key", HEADERS, 401),
                        ("different subjects", {**pair, "Api-Key": "bob-demo"}, 401),
                        ("subject without order access", {"Authorization": "Bearer bob-demo",
                                                         "Api-Key": "bob-demo"}, 403),
                    ]:
                        cases.append(verify_request(upstream, "credential pair rejects " + label,
                                                    status, headers=supplied))
                    continue
                if mode == "simple":
                    allowed("simple control forwards all four credential headers", headers, 1, [marker])
                    allowed("unconfigured service forwards api-key", {**headers, "Api-Key": "fixture-key"},
                            1, [marker], api_keys=1)
                    continue
                if mode == "api-key":
                    allowed("api-key alone authenticates and is consumed", {"Api-Key": "alice-demo"},
                            0, [], api_keys=0)
                    allowed("api-key policy removes both key headers and retains order reference",
                            {**headers, "X-Api-Key": "bob-demo", "Api-Key": "alice-demo"}, 0, [marker], api_keys=0)
                    cases.append(verify_request(upstream, "x-api-key cannot replace selected api-key", 401,
                                                headers=headers))
                    cases.append(verify_request(upstream, "api-key subject still needs order access", 403,
                                                headers={**headers, "Api-Key": "bob-demo"}))
                    continue
                if mode == "session":
                    allowed("session cookie authenticates and credentials are consumed", {
                        **HEADERS, "Cookie": "theme=light; orders_session=alice-session",
                        "x-authenticated-user": "other", "X-Order-Reference": marker,
                    }, 0, [marker])
                    for label, cookie, status in (
                        ("missing session", None, 401),
                        ("empty session", "orders_session=", 401),
                        ("ambiguous session", "orders_session=alice-session; orders_session=bob-session", 401),
                        ("malformed cookie pair", "orders_session=alice-session; theme", 401),
                        ("different cookie name case", "Orders_Session=alice-session", 401),
                        ("literal quoted session", 'orders_session="alice-session"', 401),
                        ("session without order permission", "orders_session=bob-session", 403),
                    ):
                        fields = dict(HEADERS)
                        if cookie is not None:
                            fields["Cookie"] = cookie
                        cases.append(verify_request(upstream, label, status, headers=fields))
                    continue
                allowed("API key policy removes all four credentials and retains order reference", headers, 0, [marker])
                allowed("API key alone authenticates and is consumed", {"X-Api-Key": "alice-demo"}, 0, [])
                allowed("x-api-key policy also removes unselected api-key", {**headers, "Api-Key": "bob-demo"},
                        0, [marker], api_keys=0)
                cases.extend([
                    verify_request(upstream, "other credentials cannot replace a missing API key", 401,
                                   headers={k: v for k, v in headers.items() if k != "X-Api-Key"}),
                    verify_request(upstream, "unknown API key is rejected despite valid bearer", 401,
                                   headers={**headers, "X-Api-Key": "unknown-demo"}),
                    verify_request(upstream, "API key subject cannot borrow bearer permissions", 403,
                                   headers={**headers, "X-Api-Key": "bob-demo"}),
                ])
    return cases


def verify_problem_details(args, tmp, upstream, envoy):
    media = "application/problem+json"
    details = {
        401: ("Unauthorized", "Provide an order access token."),
        403: ("Forbidden", "This account cannot read the requested order."),
    }
    probe_path = "/tenants/problem-path-probe/orders/1?ref=problem-query-probe"
    incoming = {"x-problem-client": "problem-input-probe", "x-authenticated-user": "problem-identity-probe"}
    cases = []

    def unique_members(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise AssertionError("duplicate JSON member in problem details")
        return obj

    def check(name, status, *, path=ORDER, auth=None, method="GET", formatted=False, no_store=False):
        def inspect(response, body):
            types = response.headers.get_all("Content-Type", [])
            caches = response.headers.get_all("Cache-Control", [])
            result = {"client_body_bytes": len(body)}
            lengths = response.headers.get_all("Content-Length", [])
            if method == "GET" and lengths:
                if len(lengths) != 1 or not re.fullmatch(r"[0-9]+", lengths[0]) or int(lengths[0]) != len(body):
                    raise AssertionError(f"{name}: Content-Length differs from response bytes")
                result["content_length"] = int(lengths[0])
            if formatted:
                if types != [media] or caches != ["no-store"]:
                    raise AssertionError(f"{name}: incorrect Content-Type or Cache-Control")
                result.update(content_type=types[0], cache_control=caches[0])
                wire_headers = "\n".join(f"{k}: {v}" for k, v in response.getheaders()).encode("latin-1")
                returned = (body + b"\n" + wire_headers).lower()
                markers = (path, "problem-path-probe", "problem-query-probe", "x-problem-client",
                           *incoming.values(), "problem-token-probe", "bob-demo")
                if any(value.lower().encode("ascii") in returned for value in markers):
                    raise AssertionError(f"{name}: request data reflected in denial")
                if method == "HEAD":
                    if body:
                        raise AssertionError(f"{name}: bytes followed the HEAD response headers")
                    result["wire_body_bytes"] = len(body)
                else:
                    title, detail = details[status]
                    expected = {"type": "about:blank", "title": title, "status": status, "detail": detail}
                    problem = json.loads(body.decode("utf-8"), object_pairs_hook=unique_members)
                    if problem != expected or type(problem["status"]) is not int:
                        raise AssertionError(f"{name}: incorrect problem members or types")
                    result["problem"] = problem
            else:
                if any(media in t.lower() for t in types) or caches != (["no-store"] if no_store else []):
                    raise AssertionError(f"{name}: unexpected problem response headers")
                if status in (401, 403) and body:
                    raise AssertionError(f"{name}: expected an empty denial body")
                if no_store:
                    result["cache_control"] = caches[0]
                if status == 503:
                    try:
                        parsed = json.loads(body)
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        parsed = None
                    if isinstance(parsed, dict) and parsed.keys() & {"type", "title", "status", "detail"}:
                        raise AssertionError(f"{name}: unexpected problem body on service error")
                result["problem_content_type"] = False
            return result

        cases.append(verify_request(
            upstream, name, status, method=method, path=path, headers={**incoming, **(auth or {})},
            user="alice" if status == 200 else None, upstream_authorization=False if status == 200 else None,
            challenges=['Bearer realm="orders"'] if status == 401 else [], inspect_response=inspect))

    for mode in ("bearer", "bearer-no-store", "problems"):
        with ExitStack() as processes:
            processes.enter_context(running([str(args.server), mode], tmp / f"denial-{mode}.log", 19001))
            processes.enter_context(running(envoy + [str(CONFIG)], tmp / f"denial-envoy-{mode}.log", 19000))
            if mode == "bearer":
                check("legacy bearer denial keeps empty response body", 401)
                continue
            if mode == "bearer-no-store":
                check("plain 401 combines no-store and bearer challenge", 401, no_store=True)
                check("plain 403 carries no-store", 403, auth={"Authorization": "Bearer bob-demo"}, no_store=True)
                check("HEAD denial carries no-store", 401, method="HEAD", no_store=True)
                check("denial cache setting preserves upstream response", 200, auth=HEADERS)
                check("denial cache setting preserves gateway service error", 503, path="/maintenance", auth=HEADERS)
                continue
            check("unauthorized problem composes with bearer challenge", 401, path=probe_path,
                  auth={"Authorization": "Bearer problem-token-probe"}, formatted=True)
            check("forbidden problem omits bearer challenge", 403, path=probe_path,
                  auth={"Authorization": "Bearer bob-demo"}, formatted=True)
            check("HEAD denial returns problem headers without a client body", 401, method="HEAD", formatted=True)
            check("problem configuration preserves allowed order response", 200, auth=HEADERS)
            check("unavailable policy has no SDK problem response", 503, path="/maintenance", auth=HEADERS)
    return cases


def verify_trace_context(args, tmp, upstream, envoy):
    trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    parent_id = "00f067aa0ba902b7"
    trace = f"00-{trace_id}-{parent_id}"
    log = tmp / "trace-authz.log"
    cases = []
    with running([str(args.server), "trace"], log, 19001), running(
        envoy + [str(CONFIG)], tmp / "trace-envoy.log", 19000
    ):
        for name, auth, parent, status in (
            ("sampled trace on allowed order", HEADERS, trace + "-01", 200),
            ("trace does not grant another reader access", {"Authorization": "Bearer bob-demo"}, trace + "-fe", 403),
            ("malformed trace leaves allowed order available", HEADERS, "invalid-trace-probe", 200),
            ("missing trace leaves allowed order available", HEADERS, None, 200),
            ("valid trace does not authenticate the caller", {}, trace + "-ff", 401),
        ):
            headers = dict(auth)
            if parent is not None:
                headers["traceparent"] = parent
            cases.append(verify_request(upstream, name, status, headers=headers,
                                        user="alice" if status == 200 else None,
                                        upstream_authorization=False if status == 200 else None))
        expected = [f"trace_id={trace_id} parent_id={parent_id} sampled={bit}"
                    for bit in ("true", "false", "true")]
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            output = log.read_text()
            lines = [line for line in output.splitlines() if line.startswith("trace_id=")]
            if len(lines) >= len(expected):
                break
            time.sleep(0.02)
        if lines != expected or any(marker in output for marker in ("invalid-trace-probe", "alice-demo", "bob-demo")):
            raise AssertionError("unexpected trace log records")
        cases.append({"case": "validated trace log records", "records": len(lines),
                      "sampled": [True, False, True]})
    return cases


def benchmark(count, workers, expected_identity):
    def batch(size):
        samples = []
        errors = 0
        conn = http.client.HTTPConnection("127.0.0.1", 19000, timeout=5)
        try:
            for _ in range(size):
                start = time.perf_counter_ns()
                try:
                    response, body = call(conn)
                    if response.status != 200 or json.loads(body) != expected_identity:
                        errors += 1
                except (OSError, http.client.HTTPException, ValueError):
                    errors += 1
                    conn.close()
                samples.append((time.perf_counter_ns() - start) // 1000)
        finally:
            conn.close()
        return samples, errors

    with ThreadPoolExecutor(max_workers=workers) as pool:
        warmup = list(pool.map(batch, [8] * workers))
        if any(errors for _, errors in warmup):
            raise AssertionError("benchmark warmup returned errors")
        start = time.perf_counter()
        groups = list(pool.map(batch, [count // workers + (i < count % workers)
                                      for i in range(workers)]))
        elapsed = time.perf_counter() - start
    raw = [sample for samples, _ in groups for sample in samples]
    ordered = sorted(raw)
    errors = sum(n for _, n in groups)
    return {
        "requests": count, "concurrency": workers, "errors": errors,
        "elapsed_seconds": elapsed, "warmup_requests": 8 * workers,
        "error_rate": errors / count, "requests_per_second": round(count / elapsed, 2),
        "p95_ms": ordered[math.ceil(count * 0.95) - 1] / 1000,
        "p99_ms": ordered[math.ceil(count * 0.99) - 1] / 1000,
        "latencies_us": raw,
    }


def envoy_command(args):
    envoy = [args.envoy, "--disable-hot-restart", "--concurrency", "2", "-l", "warn", "-c"]
    if os.sep in envoy[0]:
        envoy[0] = str(Path(envoy[0]).resolve())
    return envoy


def baseline_config(tmp):
    config = yaml.safe_load(CONFIG.read_text())
    manager = http_manager(config)
    manager["http_filters"] = [f for f in manager["http_filters"]
                               if f["name"] != "envoy.filters.http.ext_authz"]
    baseline = tmp / "baseline.yaml"
    baseline.write_text(yaml.safe_dump(config))
    return baseline


def benchmark_rounds(args, tmp):
    envoy = envoy_command(args)
    baseline = baseline_config(tmp)
    results = {}
    with running([str(args.server), "tenant"], tmp / "tenant.log", 19001):
        for index in range(args.benchmark_rounds):
            order = ("enabled", "disabled") if index % 2 == 0 else ("disabled", "enabled")
            for mode in order:
                name = f"round_{index + 1}_{mode}"
                config = CONFIG if mode == "enabled" else baseline
                identity = ["alice"] if mode == "enabled" else []
                with running(envoy + [str(config)], tmp / f"{name}.log", 19000):
                    results[name] = benchmark(args.samples, args.concurrency, identity)
    return results


def verify(args, tmp, upstream):
    envoy = envoy_command(args)
    cases = []
    measurements = {}
    cases.extend(verify_tenant(args, tmp, upstream, measurements))
    for mode in ("simple", "async", "route", "bearer"):
        log = tmp / (mode + "-envoy.log")
        command = [str(args.server), mode] + (["--metrics"] if mode == "async" else [])
        with running(command, tmp / (mode + "-authz.log"), 19001) as authz:
            if mode == "route":
                cases.extend(verify_route(upstream, envoy, tmp))
                continue
            with running(envoy + [str(CONFIG)], log, 19000):
                if mode == "bearer":
                    challenge = ['Bearer realm="orders"']
                    cases.extend([
                        verify_request(upstream, "bearer challenge for missing credential", 401,
                                       headers={}, challenges=challenge),
                        verify_request(upstream, "bearer challenge for invalid credential", 401,
                                       headers={"Authorization": "Bearer invalid-demo"}, challenges=challenge),
                        verify_request(upstream, "bearer forbidden without challenge", 403,
                                       headers={"Authorization": "Bearer bob-demo"}, challenges=[]),
                        verify_request(upstream, "bearer consumes credential and forwards identity", 200,
                                       headers={**HEADERS, "x-authenticated-user": "other"}, user="alice",
                                       challenges=[], upstream_authorization=False),
                    ])
                    for name, value, status in (
                        ("mixed-case bearer scheme with extra spaces", "bEaReR   alice-demo", 200),
                        ("lowercase bearer for another reader", "bearer bob-demo", 403),
                        ("token verification preserves case", "Bearer ALICE-demo", 401),
                        ("unrecognized padded bearer token", "Bearer abc+/==", 401),
                        ("internal token whitespace", "Bearer alice demo", 401),
                        ("unsupported authentication scheme", "Basic alice-demo", 401),
                    ):
                        cases.append(verify_request(
                            upstream, name, status, headers={"Authorization": value},
                            challenges=challenge if status == 401 else [],
                            user="alice" if status == 200 else None,
                            upstream_authorization=False if status == 200 else None,
                        ))
                    authz.terminate()
                    authz.wait(4)
                    cases.append(verify_request(upstream, "bearer service failure without challenge",
                                                503, challenges=[]))
                    continue
                if mode == "async":
                    cases.extend(verify_async(upstream))
                    continue
                cases.extend([
                    verify_request(upstream, "simple allow", 200, user="alice", upstream_authorization=True),
                    verify_request(upstream, "simple other tenant", 403, path="/tenants/other/orders/1"),
                    verify_request(upstream, "simple missing credential", 401, headers={}, challenges=[]),
                    verify_request(upstream, "simple authoritative identity", 200,
                                   headers={**HEADERS, "x-authenticated-user": "other"}, user="alice"),
                ])
    cases.extend(verify_readiness(args, tmp, upstream, envoy))
    cases.extend(verify_shared_capacity(args, tmp, upstream, envoy))
    directory = tmp / "mtls"
    directory.mkdir(mode=0o700)
    issue_test_certificates(directory)
    cases.extend(verify_mtls(args, tmp, upstream, envoy, directory))
    cases.extend(verify_gateway_identity(args, tmp, upstream, envoy, directory))
    cases.extend(verify_source_principal(args, tmp, upstream, envoy, directory))
    jwt_directory = tmp / "jwt"
    jwt_directory.mkdir(mode=0o700)
    key = create_jwt_key(jwt_directory)
    valid = {"iss": "https://issuer.example.test", "aud": "orders-api", "exp": int(time.time()) + 600,
             "sub": "alice", "tenant": "acme"}
    cases.extend(verify_jwt(args, jwt_directory, upstream, envoy, key, valid))
    cases.extend(verify_oauth_scopes(args, jwt_directory, upstream, envoy, key, valid))
    cases.extend(verify_jwt_roles(args, jwt_directory, upstream, envoy, key, valid))
    cases.extend(verify_reload(args, tmp, upstream, envoy))
    cases.extend(verify_versioned_reload(args, tmp, upstream, envoy))
    cases.extend(verify_checkpoint(args, tmp, upstream, envoy))
    cases.extend(verify_checkpoint_readiness(args, tmp, upstream, envoy))
    cases.extend(verify_checkpoint_rollout(args, tmp, upstream, envoy))
    cases.extend(verify_metrics(args, tmp, upstream, envoy))
    cases.extend(verify_credentials(args, tmp, envoy))
    cases.extend(verify_problem_details(args, tmp, upstream, envoy))
    cases.extend(verify_trace_context(args, tmp, upstream, envoy))
    cases.extend(verify_jwt_booleans(args, jwt_directory, upstream, envoy, key, valid))
    cases.extend(verify_recent_auth(args, jwt_directory, upstream, envoy, key, valid))
    cases.extend(verify_recent_mfa(args, jwt_directory, upstream, envoy, key, valid))
    if args.samples:
        baseline = baseline_config(tmp)
        with running(envoy + [str(baseline)], tmp / "baseline.log", 19000):
            measurements["disabled"] = benchmark(args.samples, args.concurrency, [])
    return cases, measurements


def build_environment(envoy):
    version_output = subprocess.check_output([envoy, "--version"], text=True)
    build = re.search(r"\bversion:\s*(\S+)\s*$", version_output)
    if build is None:
        raise ValueError("Envoy did not report a build version")
    tools = json.loads(subprocess.check_output(
        ["moon", "version", "--all", "--json", "--no-path"], text=True
    ))["items"]
    versions = []
    for tool in tools:
        name, version = tool["name"], tool["version"]
        versions.append(version if version.startswith(name + " ") else f"{name} {version}")
    release = platform.release()
    kernel = re.match(r"\d+(?:\.\d+)*", release)
    system = platform.system() + (" " + kernel.group() if kernel else "")
    environment = [system, platform.machine()]
    if "microsoft-standard-wsl2" in release.lower():
        environment.append("WSL2")
    libc, version = platform.libc_ver()
    if libc:
        environment.append(f"{libc} {version}".strip())
    return {
        "envoy": "envoy version: " + build.group(1),
        "openssl": subprocess.check_output(["openssl", "version"], text=True).strip(),
        "curl": subprocess.check_output(["curl", "--version"], text=True).splitlines()[0].split(" (")[0],
        "platform": ", ".join(environment), "cpu_count": os.cpu_count(), "moon": "\n".join(versions),
    }


def verify_tenant(args, tmp, upstream, measurements):
    """Check the decision, upstream observation and corresponding Envoy access log."""
    log = tmp / "tenant-envoy.log"
    cases = []

    def check(name, status, **kwargs):
        def inspect(response, body):
            if status not in (401, 403):
                return {}
            if response.headers.get_all("Cache-Control", []) != ["no-store"] or body:
                raise AssertionError(f"{name}: expected an empty, non-cacheable denial")
            return {"cache_control": "no-store"}

        case = verify_request(
            upstream, name, status, **kwargs, inspect_response=inspect,
            challenges=['Bearer realm="orders"'] if status == 401 else [],
            upstream_authorization=False if status == 200 else None,
        )
        cases.append(case)

    with running([str(args.server), "tenant"], tmp / "tenant.log", 19001) as authz:
        with running(envoy_command(args) + [str(CONFIG)], log, 19000):
            other = "/tenants/other/orders/1"
            forged = {"x-authenticated-user": "bob"}
            check("Alice reads Acme order", 200, user="alice")
            check("Alice cannot read other tenant", 403, path=other)
            check("Bob reads own tenant", 200, path=other, headers={"Authorization": "Bearer bob-demo"}, user="bob")
            check("missing credential", 401, headers={})
            check("caller identity alone is not a credential", 401, path=other, headers=forged)
            check("Alice cannot impersonate Bob across tenants", 403, path=other, headers={**HEADERS, **forged})
            check("verified identity replaces caller header", 200, headers={**HEADERS, **forged}, user="alice")
            check("duplicate caller identities replaced once", 200,
                  headers={**HEADERS, **forged, "X-Authenticated-User": "other"}, user="alice")
            check("ambiguous tenant query denied", 403, path=ORDER + "?tenant=other")
            check("conflicting bearer credentials rejected", 401,
                  headers={**HEADERS, "authorization": "Bearer bob-demo"})
            authz.send_signal(signal.SIGSTOP)
            try:
                check("policy service deadline", 503)
            finally:
                authz.send_signal(signal.SIGCONT)
            check("resumed policy consumes credentials", 200, user="alice")
            if args.samples:
                measurements["enabled"] = benchmark(args.samples, args.concurrency, ["alice"])
            authz.terminate()
            authz.wait(timeout=5)
            check("authorization service offline", 503)

    # Only the sequential checks can return non-200. Envoy workers may flush
    # separate access log buffers in different orders on shutdown.
    failures = Counter(
        (int(status), detail) for status, detail in
        re.findall(r"^gateway (\d{3}) (\S+)", log.read_text(errors="replace"), re.M)
        if status != "200"
    )
    for case in cases:
        status = case["http"]
        if status != 200:
            detail = "ext_authz_error" if status == 503 else "ext_authz_denied"
            failures[status, detail] -= 1
            case["gateway_detail"] = detail
    if any(failures.values()):
        raise AssertionError(f"Envoy denial/error counts differ from observed responses: {failures}")
    return cases


def showcase(args, tmp, upstream):
    """Exercise the three deployment scenarios without running the stress suites."""
    cases = [{**case, "scenario": "tenant"} for case in verify_tenant(args, tmp, upstream, {})]
    envoy = envoy_command(args)
    directory = tmp / "mtls"
    directory.mkdir(mode=0o700)
    issue_test_certificates(directory)
    cases.extend({**case, "scenario": "workload"}
                 for case in verify_source_principal(args, tmp, upstream, envoy, directory))
    for mode in ("discard", "scoped"):
        cases.extend({**case, "scenario": "revocation"}
                     for case in verify_pending_results(args, tmp, upstream, envoy, mode=mode))
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--envoy", default="envoy")
    parser.add_argument("--server", type=Path, default=Path("_build/native/release/build/examples/server/server.exe"))
    parser.add_argument("--samples", type=int, default=0)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--benchmark-rounds", type=int, default=0,
                        help="run only paired benchmark rounds, alternating which mode runs first")
    parser.add_argument("--capacity-rounds", type=int, default=0,
                        help="run only multi-replica saturation and recovery checks this many times")
    parser.add_argument("--rollout-rounds", type=int, default=0,
                        help="repeat checkpoint rollouts and asynchronous revocation checks")
    parser.add_argument("--output", type=Path)
    demos = parser.add_mutually_exclusive_group()
    demos.add_argument("--showcase", action="store_true",
                       help="run tenant, workload certificate and in-flight revocation scenarios")
    demos.add_argument("--demo", action="store_true",
                        help="exercise tenant isolation, identity forwarding and outage handling only")
    args = parser.parse_args()
    if (args.demo or args.showcase) and (args.samples or args.capacity_rounds or args.benchmark_rounds or args.rollout_rounds):
        parser.error("demo modes run separately from rollout, capacity and benchmark checks")
    if args.rollout_rounds < 0 or (args.rollout_rounds and (args.samples or args.benchmark_rounds or args.capacity_rounds)):
        parser.error("rollout rounds must be nonnegative and run separately")
    if args.samples < 0 or args.concurrency < 1:
        parser.error("samples must be nonnegative and concurrency positive")
    if args.capacity_rounds < 0 or (args.capacity_rounds and (args.samples or args.benchmark_rounds)):
        parser.error("capacity rounds must be nonnegative and run separately from benchmarks")
    if args.benchmark_rounds < 0 or (args.benchmark_rounds and args.samples < args.concurrency):
        parser.error("paired benchmarking needs positive rounds and at least one sample per worker")
    args.server = args.server.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="ext-authz-") as tmp:
        with business_upstream(19002, Upstream) as upstream:
            if args.showcase:
                cases, measurements = showcase(args, Path(tmp), upstream), {}
            elif args.demo:
                cases, measurements = verify_tenant(args, Path(tmp), upstream, {}), {}
            elif args.capacity_rounds or args.rollout_rounds:
                run_round = verify_checkpoint_rollout if args.rollout_rounds else verify_shared_capacity
                cases, measurements = [], {}
                for n in range(1, (args.capacity_rounds or args.rollout_rounds) + 1):
                    directory = Path(tmp) / str(n)
                    directory.mkdir()
                    results = run_round(args, directory, upstream, envoy_command(args))
                    cases.extend({**case, "round": n} for case in results)
            elif args.benchmark_rounds:
                cases, measurements = [], benchmark_rounds(args, Path(tmp))
            else:
                cases, measurements = verify(args, Path(tmp), upstream)
    report = {
        **build_environment(args.envoy),
        "module_version": re.search(r'^version = "([^"]+)"', (CONFIG.parents[1] / "moon.mod").read_text(), re.M)[1],
        "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "server_sha256": hashlib.sha256(args.server.read_bytes()).hexdigest(),
        "config_sha256": hashlib.sha256(CONFIG.read_bytes()).hexdigest(),
        "gateway_identity_config_sha256": hashlib.sha256(IDENTITY_CONFIG.read_bytes()).hexdigest(),
        "client_principal_tls_config_sha256": hashlib.sha256(CLIENT_TLS.read_bytes()).hexdigest(),
        "jwt_authn_config_sha256": hashlib.sha256(JWT_FILTER.read_bytes()).hexdigest(),
        "oauth_scopes_config_sha256": hashlib.sha256(OAUTH_SCOPES.read_bytes()).hexdigest(),
        "reproduce": f"moon build --target native --release examples/server && python3 verification/run.py --samples {args.samples} --concurrency {args.concurrency}",
        "cases": cases, "benchmark": measurements,
    }
    if args.demo or args.showcase:
        option = "--demo" if args.demo else "--showcase"
        report["reproduce"] = f"moon build --target native --release examples/server && python3 verification/run.py {option}"
    if args.benchmark_rounds:
        report["reproduce"] += f" --benchmark-rounds {args.benchmark_rounds}"
    if args.capacity_rounds:
        report["reproduce"] += f" --capacity-rounds {args.capacity_rounds}"
    if args.rollout_rounds:
        report["reproduce"] += f" --rollout-rounds {args.rollout_rounds}"
    if args.output:
        args.output.write_text(json.dumps(report, ensure_ascii=False) + "\n")
    for case in cases:
        print(case)
    for mode, result in measurements.items():
        print(mode, {k: v for k, v in result.items() if k != "latencies_us"})
    if any(result["errors"] for result in measurements.values()):
        raise SystemExit("benchmark returned errors")
    if args.showcase:
        counts = Counter(case["scenario"] for case in cases)
        print("Passed " + ", ".join(f"{count} {name}" for name, count in counts.items()) + " checks")
    elif cases:
        print(f"Passed {len(cases)} checks")


if __name__ == "__main__":
    main()

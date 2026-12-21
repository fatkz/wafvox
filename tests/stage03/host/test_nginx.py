import json
import os
import ssl
import sys
import time
import unittest
import urllib.error
import urllib.request

import lib

sys.path.insert(0, str(lib.ROOT / "tests" / "stage01" / "host"))

import stack

ROOT = lib.ROOT
AUTHORITY = ROOT / ".local" / "pki" / "ca.crt"


def port():
    return int(os.environ.get("NGINX_PORT") or stack.settings().get("NGINX_PORT") or 9444)


def call(method, path, body=None, headers=None):
    context = ssl.create_default_context(cafile=str(AUTHORITY))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request(f"https://localhost:{port()}{path}", data=body, method=method, headers=headers or {})
    try:
        with opener.open(request, timeout=20) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def probe(command):
    proc = lib.compose("run", "--rm", "-T", "tester", "go", "run", "./tests/cmd/probe", command, timeout=300)
    if proc.returncode != 0:
        raise RuntimeError("origin counter could not be read " + proc.stderr[-300:])
    return json.loads(proc.stdout[proc.stdout.find("{") :])


def container(service):
    found = [c for c in stack.containers() if stack.service_of(c) == service]
    if len(found) != 1:
        raise RuntimeError(service + " container not found")
    return found[0]


class Nginx(unittest.TestCase):
    def test_configuration_passes_nginx_check(self):
        proc = lib.compose("exec", "-T", "nginx", "nginx", "-t")
        text = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, text[-400:])
        self.assertIn("syntax is ok", text)
        self.assertIn("test is successful", text)
        version = lib.compose("exec", "-T", "nginx", "nginx", "-v")
        pinned = lib.versions()["NGINX_IMAGE"].split(":")[1].split("-")[0]
        self.assertIn("nginx/" + pinned, version.stdout + version.stderr)

    def test_running_configuration_matches_repository(self):
        for name in ("nginx.conf", "conf.d/waf.conf"):
            proc = lib.compose("exec", "-T", "nginx", "cat", "/etc/nginx/" + name)
            self.assertEqual(proc.returncode, 0, proc.stderr[-200:])
            self.assertEqual(proc.stdout, (ROOT / "deploy" / "nginx" / name).read_text(encoding="utf-8"), name)

    def test_front_has_no_route_to_origin_or_data(self):
        nginx = container("nginx")
        attached = {name.split("_", 1)[1] for name in nginx["NetworkSettings"]["Networks"]}
        self.assertEqual(attached, {"edge", "mesh", "cdn"})
        for target in ("shop 8443", "shop 9443", "postgres 5432", "redis 6379"):
            proc = lib.compose("exec", "-T", "nginx", "sh", "-c", "nc -z -w 2 " + target)
            self.assertNotEqual(proc.returncode, 0, target + " is reachable from the front")
        reachable = lib.compose("exec", "-T", "nginx", "sh", "-c", "nc -z -w 2 agent 8444")
        self.assertEqual(reachable.returncode, 0, "agent pool is unreachable")

    def test_front_port_is_bound_to_loopback_only(self):
        bindings = container("nginx")["HostConfig"]["PortBindings"]
        self.assertEqual(list(bindings), ["8443/tcp"])
        self.assertEqual([item["HostIp"] for item in bindings["8443/tcp"]], ["127.0.0.1"])
        self.assertFalse(container("agent2")["HostConfig"].get("PortBindings"))

    def test_front_runs_unprivileged_and_read_only(self):
        nginx = container("nginx")
        self.assertEqual(nginx["Config"]["User"], "101:101")
        self.assertTrue(nginx["HostConfig"]["ReadonlyRootfs"])
        self.assertEqual(nginx["HostConfig"]["CapDrop"], ["ALL"])
        self.assertIn("/tmp", nginx["HostConfig"]["Tmpfs"])
        self.assertIn("size=64m", nginx["HostConfig"]["Tmpfs"]["/tmp"])

    def test_reload_keeps_serving(self):
        status, _, _ = call("GET", "/search?q=pen")
        self.assertEqual(status, 200)
        proc = lib.compose("exec", "-T", "nginx", "nginx", "-s", "reload")
        self.assertEqual(proc.returncode, 0, proc.stderr[-300:])
        for _ in range(20):
            status, _, _ = call("GET", "/search?q=pen")
            self.assertEqual(status, 200)

    def test_without_agents_requests_get_503_and_origin_is_untouched(self):
        order = json.dumps({"sku": "ABC-1234", "quantity": 2}).encode()
        status, _, _ = call("POST", "/orders", order, {"Content-Type": "application/json"})
        self.assertEqual(status, 201)
        probe("reset")
        stopped = lib.compose("stop", "agent", "agent2")
        self.assertEqual(stopped.returncode, 0, stopped.stderr[-300:])
        try:
            for method, path, body in (("POST", "/orders", order), ("GET", "/search?q=pen", None), ("POST", "/contact", b"name=a&email=a%40b.co&message=m")):
                status, headers, payload = call(method, path, body, {"Content-Type": "application/json"} if body == order else {"Content-Type": "application/x-www-form-urlencoded"} if body else {})
                self.assertEqual(status, 503, f"{method} {path}")
                self.assertEqual(json.loads(payload), {"error": "unavailable"})
                self.assertEqual(headers.get("Cache-Control"), "no-store")
                self.assertIn("Retry-After", headers)
            self.assertEqual(probe("counter")["total"], 0)
        finally:
            started = lib.compose("up", "-d", "--wait", "agent", "agent2")
        self.assertEqual(started.returncode, 0, started.stderr[-300:])
        deadline = time.time() + 30
        status = 0
        while time.time() < deadline and status != 201:
            status, _, _ = call("POST", "/orders", order, {"Content-Type": "application/json"})
            time.sleep(0.5)
        self.assertEqual(status, 201)

    def test_access_log_carries_request_id_but_no_query_or_cookie(self):
        marker = "secret-search-term-4471"
        status, headers, _ = call("GET", "/search?q=" + marker, None, {"Cookie": "session=cookie-value-9911"})
        self.assertEqual(status, 200)
        request_id = headers.get("X-Request-Id", "")
        self.assertRegex(request_id, r"^req_[0-9A-Z]{26}$")
        time.sleep(0.5)
        logs = lib.compose("logs", "--no-color", "--no-log-prefix", "--tail", "200", "nginx")
        text = logs.stdout + logs.stderr
        self.assertIn("request_id=" + request_id, text)
        self.assertNotIn(marker, text)
        self.assertNotIn("cookie-value-9911", text)

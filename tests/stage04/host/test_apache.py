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
REQUIRED = ("proxy_module", "proxy_http_module", "proxy_balancer_module", "remoteip_module", "ssl_module", "http2_module", "reqtimeout_module", "headers_module")
FORBIDDEN = ("status_module", "info_module", "autoindex_module", "cgi_module", "cgid_module", "userdir_module", "dav_module", "proxy_connect_module", "proxy_ftp_module", "proxy_ajp_module")


def port():
    return int(os.environ.get("APACHE_PORT") or stack.settings().get("APACHE_PORT") or 9445)


def call(method, path, body=None, headers=None):
    context = ssl.create_default_context(cafile=str(AUTHORITY))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request(f"https://localhost:{port()}{path}", data=body, method=method, headers=headers or {})
    try:
        with opener.open(request, timeout=20) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()
    except (OSError, urllib.error.URLError):
        return 0, {}, b""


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


def settle():
    deadline = time.time() + 45
    streak = 0
    while streak < 6:
        if time.time() > deadline:
            raise RuntimeError("apache front did not reach a stable state")
        status, _, _ = call("GET", "/search?q=ready")
        if status == 200:
            streak += 1
        else:
            streak = 0
            time.sleep(0.25)


class Apache(unittest.TestCase):
    def test_configuration_passes_httpd_check_and_version_is_pinned(self):
        proc = lib.compose("exec", "-T", "apache", "httpd", "-t")
        text = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, text[-400:])
        self.assertIn("Syntax OK", text)
        version = lib.compose("exec", "-T", "apache", "httpd", "-v")
        pinned = lib.versions()["HTTPD_IMAGE"].split(":")[1].split("-")[0]
        self.assertIn("Apache/" + pinned, version.stdout + version.stderr)

    def test_only_needed_modules_are_loaded(self):
        proc = lib.compose("exec", "-T", "apache", "httpd", "-M")
        text = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, text[-300:])
        for module in REQUIRED:
            self.assertIn(module, text, module + " is not loaded")
        for module in FORBIDDEN:
            self.assertNotIn(module, text, module + " is loaded")
        self.assertIn("mpm_event_module", text)

    def test_running_configuration_matches_repository(self):
        proc = lib.compose("exec", "-T", "apache", "cat", "/usr/local/apache2/conf/httpd.conf")
        self.assertEqual(proc.returncode, 0, proc.stderr[-200:])
        self.assertEqual(proc.stdout, (ROOT / "deploy" / "apache" / "httpd.conf").read_text(encoding="utf-8"))

    def test_front_has_no_route_to_origin_or_data(self):
        apache = container("apache")
        attached = {name.split("_", 1)[1] for name in apache["NetworkSettings"]["Networks"]}
        self.assertEqual(attached, {"edge", "mesh", "cdn"})
        for target in ("shop 8443", "shop 9443", "postgres 5432", "redis 6379"):
            proc = lib.compose("exec", "-T", "apache", "sh", "-c", "nc -z -w 2 " + target)
            self.assertNotEqual(proc.returncode, 0, target + " is reachable from the front")
        reachable = lib.compose("exec", "-T", "apache", "sh", "-c", "nc -z -w 2 agent 8444")
        self.assertEqual(reachable.returncode, 0, "agent pool is unreachable")

    def test_front_port_is_bound_to_loopback_only(self):
        bindings = container("apache")["HostConfig"]["PortBindings"]
        self.assertEqual(list(bindings), ["8443/tcp"])
        self.assertEqual([item["HostIp"] for item in bindings["8443/tcp"]], ["127.0.0.1"])

    def test_front_runs_unprivileged_and_read_only(self):
        apache = container("apache")
        self.assertEqual(apache["Config"]["User"], "82:82")
        self.assertTrue(apache["HostConfig"]["ReadonlyRootfs"])
        self.assertEqual(apache["HostConfig"]["CapDrop"], ["ALL"])
        self.assertIn("size=64m", apache["HostConfig"]["Tmpfs"]["/tmp"])

    def test_graceful_reload_keeps_serving(self):
        settle()
        proc = lib.compose("exec", "-T", "apache", "httpd", "-k", "graceful")
        self.assertEqual(proc.returncode, 0, (proc.stdout + proc.stderr)[-300:])
        for _ in range(20):
            status, _, _ = call("GET", "/search?q=pen")
            self.assertEqual(status, 200)

    def test_http2_is_negotiated(self):
        settle()
        proc = lib.compose("run", "--rm", "-T", "tester", "go", "run", "./tests/cmd/probe", "proto", "https://apache:8443/search?q=pen", timeout=300)
        self.assertEqual(proc.returncode, 0, proc.stderr[-300:])
        self.assertEqual(json.loads(proc.stdout[proc.stdout.find("{") :]), {"proto": "HTTP/2.0", "status": 200})

    def test_without_agents_requests_get_503_and_origin_is_untouched(self):
        settle()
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
                self.assertEqual(payload, b'{"error":"unavailable"}')
                self.assertEqual(headers.get("Cache-Control"), "no-store")
                self.assertIn("Retry-After", headers)
                self.assertTrue(headers.get("Content-Type", "").startswith("application/json"), headers.get("Content-Type"))
            self.assertEqual(probe("counter")["total"], 0)
        finally:
            started = lib.compose("up", "-d", "--wait", "agent", "agent2")
        self.assertEqual(started.returncode, 0, started.stderr[-300:])
        deadline = time.time() + 45
        status = 0
        while time.time() < deadline and status != 201:
            status, _, _ = call("POST", "/orders", order, {"Content-Type": "application/json"})
            time.sleep(0.5)
        self.assertEqual(status, 201)

    def spread(self, front):
        deadline = time.time() + 40
        seen = {}
        while time.time() < deadline:
            proc = lib.compose("run", "--rm", "-T", "tester", "go", "run", "./tests/cmd/probe", "spread", front + "/search?q=pen", timeout=300)
            self.assertEqual(proc.returncode, 0, proc.stderr[-300:])
            seen = json.loads(proc.stdout[proc.stdout.find("{") :])
            if all(delta > 0 for delta in seen["deltas"]) and seen["statuses"] == {"200": 60}:
                break
            time.sleep(1)
        self.assertEqual(seen["statuses"], {"200": 60}, front)
        self.assertTrue(all(delta > 0 for delta in seen["deltas"]), f"{front} does not spread across two agents: {seen}")

    def test_agent_recreation_and_swapped_start_keep_pool_addresses(self):
        settle()

        def pool():
            found = {}
            for service in ("agent", "agent2"):
                networks = container(service)["NetworkSettings"]["Networks"]
                found[service] = [item["IPAddress"] for name, item in networks.items() if name.endswith("_mesh")]
            return found

        before = pool()
        self.assertEqual(before, {"agent": ["172.31.251.11"], "agent2": ["172.31.251.12"]})
        for service in ("nginx", "apache"):
            shared = set(container(service)["NetworkSettings"]["Networks"]) & set(container("agent")["NetworkSettings"]["Networks"])
            self.assertEqual({name.split("_", 1)[1] for name in shared}, {"mesh"}, service)
        recreated = lib.compose("up", "-d", "--force-recreate", "--no-deps", "--wait", "agent2", timeout=300)
        self.assertEqual(recreated.returncode, 0, recreated.stderr[-300:])
        self.assertEqual(pool(), before)
        for front in ("https://nginx:8443", "https://apache:8443"):
            self.spread(front)
        stopped = lib.compose("stop", "agent", "agent2")
        self.assertEqual(stopped.returncode, 0, stopped.stderr[-300:])
        for service in ("agent2", "agent"):
            started = lib.compose("up", "-d", "--no-deps", "--wait", service, timeout=300)
            self.assertEqual(started.returncode, 0, started.stderr[-300:])
        self.assertEqual(pool(), before)
        for front in ("https://nginx:8443", "https://apache:8443"):
            self.spread(front)

    def test_access_log_carries_request_id_but_no_query_or_cookie(self):
        settle()
        marker = "secret-search-term-5582"
        status, headers, _ = call("GET", "/search?q=" + marker, None, {"Cookie": "session=cookie-value-7733"})
        self.assertEqual(status, 200)
        request_id = headers.get("X-Request-Id", "")
        self.assertRegex(request_id, r"^req_[0-9A-Z]{26}$")
        time.sleep(0.5)
        logs = lib.compose("logs", "--no-color", "--no-log-prefix", "--tail", "200", "apache")
        text = logs.stdout + logs.stderr
        self.assertIn("request_id=" + request_id, text)
        self.assertNotIn(marker, text)
        self.assertNotIn("cookie-value-7733", text)

    def test_documentation_covers_install_check_reload_and_rollback(self):
        path = ROOT / "deploy" / "apache" / "README.md"
        self.assertTrue(path.is_file(), "deploy/apache/README.md is missing")
        text = path.read_text(encoding="utf-8")
        for needle in ("httpd -t", "graceful", "Rollback", "mod_remoteip", "MaxRequestWorkers", "make integration-apache"):
            self.assertIn(needle, text)

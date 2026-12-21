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
ORDER = json.dumps({"sku": "ABC-1234", "quantity": 2}).encode()
JSON = {"Content-Type": "application/json"}


def port(name, fallback):
    return int(os.environ.get(name) or stack.settings().get(name) or fallback)


def call(base_port, method, path, body=None, headers=None):
    context = ssl.create_default_context(cafile=str(AUTHORITY))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request(f"https://localhost:{base_port}{path}", data=body, method=method, headers=headers or {})
    try:
        with opener.open(request, timeout=20) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()
    except (OSError, urllib.error.URLError):
        return 0, {}, b""


def adapter(method, path, body=None, headers=None):
    return call(port("ADAPTER_PORT", 9446), method, path, body, headers)


def inline(method, path, body=None, headers=None):
    return call(port("GATEWAY_PORT", 9443), method, path, body, headers)


def probe(*command):
    proc = lib.compose("run", "--rm", "-T", "tester", "go", "run", "./tests/cmd/probe", *command, timeout=300)
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR test probe did not run " + proc.stderr[-300:])
    return json.loads(proc.stdout[proc.stdout.find("{") :])


def container(service):
    found = [c for c in stack.containers() if stack.service_of(c) == service]
    if len(found) != 1:
        raise RuntimeError("INFRA-ERROR " + service + " container not found")
    return found[0]


def settle(expect=201):
    deadline = time.time() + 60
    status = 0
    while time.time() < deadline:
        status, _, _ = adapter("POST", "/orders", ORDER, JSON)
        if status == expect:
            return status
        time.sleep(0.5)
    return status


class DecisionService(unittest.TestCase):
    def test_decision_port_is_not_published_and_adapter_is_loopback_only(self):
        for service in ("agent", "agent2"):
            bindings = container(service)["HostConfig"].get("PortBindings") or {}
            self.assertNotIn("8445/tcp", bindings, service)
            self.assertNotIn("9444/tcp", bindings, service)
        bindings = container("adapter")["HostConfig"]["PortBindings"]
        self.assertEqual(list(bindings), ["8443/tcp"])
        self.assertEqual([item["HostIp"] for item in bindings["8443/tcp"]], ["127.0.0.1"])

    def test_adapter_runs_unprivileged_and_read_only(self):
        item = container("adapter")
        self.assertEqual(item["Config"]["User"], "65532")
        self.assertTrue(item["HostConfig"]["ReadonlyRootfs"])
        self.assertEqual(item["HostConfig"]["CapDrop"], ["ALL"])
        attached = {name.split("_", 1)[1] for name in item["NetworkSettings"]["Networks"]}
        self.assertEqual(attached, {"edge", "mesh", "origin"})

    def test_decision_outage_follows_route_failure_policy(self):
        self.assertEqual(settle(), 201)
        probe("reset")
        stopped = lib.compose("stop", "agent", "agent2")
        self.assertEqual(stopped.returncode, 0, stopped.stderr[-300:])
        try:
            status, headers, payload = adapter("POST", "/orders", ORDER, JSON)
            self.assertEqual(status, 503)
            self.assertIn("Retry-After", headers)
            self.assertEqual(json.loads(payload).get("error"), "unavailable")
            status, _, _ = adapter("POST", "/feedback", json.dumps({"rating": 5}).encode(), JSON)
            self.assertEqual(status, 503)
            self.assertEqual(probe("counter")["total"], 0)
            status, headers, payload = adapter("GET", "/search?q=pen")
            self.assertEqual(status, 200, payload[-200:])
            self.assertEqual(headers.get("X-Waf-Degraded"), "1")
            status, headers, _ = adapter("GET", "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
            self.assertEqual(status, 400)
            status, _, _ = adapter("GET", "/catalog.json")
            self.assertEqual(status, 503)
            counter = probe("counter")
            self.assertEqual(counter["total"], 1)
            self.assertEqual(counter["routes"].get("GET /search"), 1)
        finally:
            started = lib.compose("up", "-d", "--wait", "agent", "agent2")
        self.assertEqual(started.returncode, 0, started.stderr[-300:])
        self.assertEqual(settle(), 201)
        status, headers, _ = adapter("GET", "/search?q=pen")
        self.assertEqual(status, 200)
        self.assertNotIn("X-Waf-Degraded", headers)

    def test_state_store_outage_closes_decision_api_but_not_inline_gateway(self):
        self.assertEqual(settle(), 201)
        probe("reset")
        stopped = lib.compose("stop", "redis")
        self.assertEqual(stopped.returncode, 0, stopped.stderr[-300:])
        try:
            status, headers, _ = adapter("POST", "/orders", ORDER, JSON)
            self.assertEqual(status, 503)
            self.assertIn("Retry-After", headers)
            self.assertEqual(probe("counter")["total"], 0)
            status, _, _ = inline("POST", "/orders", ORDER, JSON)
            self.assertEqual(status, 201)
            status, _, _ = inline("GET", "/search?q=pen&page=0")
            self.assertEqual(status, 400)
            self.assertEqual(probe("counter")["total"], 1)
        finally:
            started = lib.compose("up", "-d", "--wait", "redis")
        self.assertEqual(started.returncode, 0, started.stderr[-300:])
        self.assertEqual(settle(), 201)

    def test_queued_outcome_survives_state_store_restart(self):
        self.assertEqual(settle(), 201)
        sent = probe("outcome")
        self.assertEqual(sent["status"], "accepted")
        before = probe("queued", sent["request_id"])["items"]
        self.assertEqual(len(before), 1)
        killed = lib.sh(["docker", "kill", "--signal", "KILL", container("redis")["Id"]], timeout=60)
        self.assertEqual(killed.returncode, 0, killed.stderr[-300:])
        started = lib.compose("up", "-d", "--wait", "redis")
        self.assertEqual(started.returncode, 0, started.stderr[-300:])
        self.assertEqual(settle(), 201)
        after = probe("queued", sent["request_id"])["items"]
        self.assertEqual(after, before)
        self.assertEqual(after[0]["event_id"], sent["event_id"])
        self.assertEqual(after[0]["receipt_id"], sent["receipt_id"])
        self.assertEqual(after[0]["class"], "waf_block")

    def test_documentation_covers_contract_and_adapter(self):
        expected = {
            "docs/decision-api.md": ("/v1/decide", "/v1/check-response", "/v1/outcomes", "request_id", "120", "409", "64 KiB", "tester-decider", "would_action"),
            "docs/management-api.md": ("/v1/actions/{id}", "/revoke", "operation_id", "AGENT_API_MANAGERS"),
            "docs/adapter.md": ("ADAPTER_DECISION_URLS", "ADAPTER_ROUTES", "on_failure", "minimal", "X-Waf-Degraded", "check_response", "coverage"),
        }
        for name, needles in expected.items():
            path = ROOT / name
            self.assertTrue(path.is_file(), name + " is missing")
            text = path.read_text(encoding="utf-8")
            for needle in needles:
                self.assertIn(needle, text, f"{name} does not mention {needle}")

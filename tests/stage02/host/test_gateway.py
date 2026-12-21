import json
import os
import pathlib
import ssl
import sys
import unittest
import urllib.error
import urllib.request

import lib

sys.path.insert(0, str(lib.ROOT / "tests" / "stage01" / "host"))

import stack

ROOT = lib.ROOT
AUTHORITY = ROOT / ".local" / "pki" / "ca.crt"
REPORT = ROOT / "reports" / "tmp" / "stage02-short.json"


def gateway_port():
    return int(os.environ.get("GATEWAY_PORT") or stack.settings().get("GATEWAY_PORT") or 9443)


def fetch(path):
    context = ssl.create_default_context(cafile=str(AUTHORITY))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    try:
        with opener.open(f"https://localhost:{gateway_port()}{path}", timeout=10) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


class Gateway(unittest.TestCase):
    def test_gateway_port_is_bound_to_loopback_only(self):
        agent = [c for c in stack.containers() if stack.service_of(c) == "agent"]
        self.assertEqual(len(agent), 1)
        bindings = agent[0]["HostConfig"]["PortBindings"]
        self.assertEqual(list(bindings), ["8443/tcp"])
        self.assertEqual([item["HostIp"] for item in bindings["8443/tcp"]], ["127.0.0.1"])

    def test_published_gateway_allows_and_blocks(self):
        status, headers, body = fetch("/search?q=C%2B%2B+caf%C3%A9&page=2")
        self.assertEqual(status, 200, body[:200])
        self.assertEqual(json.loads(body)["query"], "C++ caf\u00e9")
        self.assertRegex(headers.get("X-Request-Id", ""), r"^req_[0-9A-Z]{26}$")
        status, _, body = fetch("/search?q=book&page=0")
        self.assertEqual(status, 400, body[:200])
        self.assertEqual(json.loads(body)["code"], "PAGE_RANGE")
        status, _, body = fetch("/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
        self.assertEqual(status, 403, body[:200])

    def test_agent_is_healthy(self):
        proc = lib.compose("ps", "-a", "--format", "json")
        rows = [json.loads(line) for line in proc.stdout.splitlines() if line.startswith("{")]
        state = {row["Service"]: (row["State"], row.get("Health", "")) for row in rows}
        self.assertEqual(state.get("agent"), ("running", "healthy"))

    def test_policy_check_accepts_only_verified_bundle_in_scope(self):
        accepted = lib.compose("run", "--rm", "-T", "--no-deps", "agent", "check")
        self.assertEqual(accepted.returncode, 0, accepted.stdout[-400:] + accepted.stderr[-400:])
        self.assertIn("rev-1", accepted.stdout)
        self.assertIn("search-v1", accepted.stdout)
        foreign = lib.compose("run", "--rm", "-T", "--no-deps", "-e", "AGENT_SITE=blog", "agent", "check")
        self.assertNotEqual(foreign.returncode, 0)
        self.assertIn("does not belong to this agent's scope", foreign.stdout + foreign.stderr)
        missing = lib.compose("run", "--rm", "-T", "--no-deps", "-e", "AGENT_BOOTSTRAP_BUNDLE=/run/secrets/waf/policy/signing.pub", "agent", "check")
        self.assertNotEqual(missing.returncode, 0)
        unready = lib.compose("run", "--rm", "-T", "--no-deps", "-e", "AGENT_SITE=blog", "agent", "serve")
        self.assertNotEqual(unready.returncode, 0)
        self.assertIn("does not belong to this agent's scope", unready.stdout + unready.stderr)

    def test_short_measurement_completes_without_drops(self):
        proc = lib.compose("run", "--rm", "-T", "tester", "go", "run", "./cmd/loadgen", "-profile", "stage02-short", timeout=600)
        self.assertEqual(proc.returncode, 0, proc.stdout[-600:] + proc.stderr[-600:])
        start = proc.stdout.find("{")
        self.assertGreaterEqual(start, 0, proc.stdout[-300:])
        report = json.loads(proc.stdout[start:])
        self.assertEqual(report.get("profile"), "stage02-short")
        self.assertEqual(report.get("status"), "PASS", json.dumps(report.get("failures", []), ensure_ascii=False))
        runs = {run["name"]: run for run in report.get("runs", [])}
        self.assertEqual(set(runs), {"origin-direct", "agent-inline"})
        for name, run in runs.items():
            self.assertGreaterEqual(run["planned"], 500, name)
            self.assertEqual(run["completed"], run["planned"], name)
            self.assertEqual(run["dropped"], 0, name)
            self.assertEqual(run["errors"], 0, name)
            self.assertEqual(run["unexpected_status"], 0, name)
            for key in ("p50_ms", "p95_ms", "p99_ms"):
                self.assertGreater(run["latency"][key], 0, name)
        agent = report.get("agent", {})
        for metric in ("engine", "overhead"):
            self.assertGreaterEqual(agent[metric]["count"], runs["agent-inline"]["completed"], metric)
            self.assertGreater(agent[metric]["p99_ms"], 0, metric)
            self.assertLess(agent[metric]["p99_ms"], 250, metric)
        self.assertIn("environment", report)
        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

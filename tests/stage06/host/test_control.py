import json
import sys
import time
import unittest

import lib

sys.path.insert(0, str(lib.ROOT / "tests" / "stage01" / "host"))

import stack

ROOT = lib.ROOT


def probe(*command):
    proc = lib.compose("run", "--rm", "-T", "tester", "go", "run", "./tests/cmd/probe", *command, timeout=300)
    if proc.returncode != 0:
        raise AssertionError("test probe failed: " + (proc.stdout + proc.stderr)[-400:])
    return json.loads(proc.stdout[proc.stdout.find("{") :])


def container(service):
    found = [c for c in stack.containers() if stack.service_of(c) == service]
    if len(found) != 1:
        raise RuntimeError("INFRA-ERROR " + service + " container not found")
    return found[0]


class ControlPlane(unittest.TestCase):
    def test_only_panel_port_is_published(self):
        bindings = container("control")["HostConfig"]["PortBindings"]
        self.assertEqual(list(bindings), ["8443/tcp"])
        self.assertEqual([item["HostIp"] for item in bindings["8443/tcp"]], ["127.0.0.1"])
        attached = {name.split("_", 1)[1] for name in container("control")["NetworkSettings"]["Networks"]}
        simulators = {"model", "hooks"}
        self.assertEqual(attached - simulators, {"edge", "data", "ctl", "panel"})
        internal = {net["Name"].split("_", 1)[1]: net["Internal"] for net in stack.networks()}
        for name in attached & simulators:
            self.assertTrue(internal[name], name + " must be an internal test network")

    def test_agents_reach_control_only_over_private_network(self):
        for service in ("agent", "agent2"):
            attached = {name.split("_", 1)[1] for name in container(service)["NetworkSettings"]["Networks"]}
            self.assertIn("ctl", attached, service)
            self.assertNotIn("data", attached, service)
        nets = {net["Name"]: net for net in stack.networks()}
        ctl = [net for name, net in nets.items() if name.endswith("_ctl")]
        self.assertEqual(len(ctl), 1)
        self.assertTrue(ctl[0]["Internal"])

    def test_setup_link_is_refused_once_an_administrator_exists(self):
        probe("tenant-code")
        proc = lib.compose("run", "--rm", "-T", "--no-deps", "control", "setup-link", timeout=120)
        text = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, text[-300:])
        self.assertIn("the first administrator is already set up", text)
        self.assertNotIn("token=", text)
        self.assertNotIn("set_", text)

    def test_agent_profile_enrolls_with_single_use_code_and_reports(self):
        tenant = probe("tenant-code")
        volume = "wafdemo_test_agent_" + str(int(time.time()))
        name = "edge-" + str(int(time.time()))
        base = ["run", "--rm", "-T", "--no-deps", "-v", volume + ":/var/lib/waf-agent", "-e", "AGENT_NAME=" + name, "-e", "AGENT_DEMO_ENROLL=0"]
        try:
            first = lib.compose(*base, "-e", "AGENT_ENROLL_CODE=" + tenant["code"], "agent", "enroll", timeout=180)
            text = first.stdout + first.stderr
            self.assertEqual(first.returncode, 0, text[-400:])
            self.assertIn("agent enrolled", text)
            self.assertNotIn(tenant["code"], text)
            self.assertNotIn("PRIVATE KEY", text)
            again = lib.compose(*base, "-e", "AGENT_ENROLL_CODE=" + tenant["code"], "agent", "enroll", timeout=180)
            self.assertEqual(again.returncode, 0, (again.stdout + again.stderr)[-300:])
            self.assertIn("agent already enrolled", again.stdout + again.stderr)
            other = "wafdemo_test_agent2_" + str(int(time.time()))
            try:
                reuse = lib.compose("run", "--rm", "-T", "--no-deps", "-v", other + ":/var/lib/waf-agent", "-e", "AGENT_NAME=second", "-e", "AGENT_DEMO_ENROLL=0", "-e", "AGENT_ENROLL_CODE=" + tenant["code"], "agent", "enroll", timeout=180)
                self.assertNotEqual(reuse.returncode, 0, "a used enrollment code enrolled a second agent")
                self.assertIn("rejected", reuse.stdout + reuse.stderr)
            finally:
                lib.sh(["docker", "volume", "rm", "-f", other], timeout=60)
            agents = probe("agent-names", tenant["email"])["agents"]
            self.assertEqual([agent["name"] for agent in agents], [name])
            self.assertEqual(agents[0]["status"], "active")
        finally:
            lib.sh(["docker", "volume", "rm", "-f", volume], timeout=60)

    def test_staff_command_requires_known_account_and_valid_role(self):
        missing = lib.compose("run", "--rm", "-T", "--no-deps", "control", "staff", "missing-account@example.com", "support", timeout=120)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("no active account", missing.stdout + missing.stderr)
        tenant = probe("tenant-code")
        bad = lib.compose("run", "--rm", "-T", "--no-deps", "control", "staff", tenant["email"], "owner", timeout=120)
        self.assertNotEqual(bad.returncode, 0)
        ok = lib.compose("run", "--rm", "-T", "--no-deps", "control", "staff", tenant["email"], "support", timeout=120)
        self.assertEqual(ok.returncode, 0, (ok.stdout + ok.stderr)[-300:])
        self.assertIn("platform staff member assigned", ok.stdout + ok.stderr)

    def test_documentation_covers_accounts_roles_and_enrollment(self):
        expected = {
            "docs/accounts.md": ("__Host-waf_admin", "X-CSRF-Token", "security_analyst", "read_only", "REAUTH_REQUIRED", "setup-link", "TOTP", "row-level security"),
            "docs/agent-enrollment.md": ("AGENT_ENROLL_CODE", "AGENT_CONTROL_URL", "agent enroll", "15 minutes", "/agent/v1/heartbeat", "revoke"),
            "docs/management-api.md": ("/api/v1/orgs/{org}/members", "/api/v1/orgs/{org}/events", "/api/v1/orgs/{org}/exports", "/api/v1/orgs/{org}/api-keys", "wafk_"),
        }
        for name, needles in expected.items():
            path = ROOT / name
            self.assertTrue(path.is_file(), name + " is missing")
            text = path.read_text(encoding="utf-8")
            for needle in needles:
                self.assertIn(needle, text, f"{name} does not mention {needle}")

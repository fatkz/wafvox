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


def environment(service):
    return dict(pair.split("=", 1) for pair in container(service)["Config"]["Env"] or [])


def healthy(*services):
    started = lib.compose("up", "-d", "--wait", *services, timeout=300)
    if started.returncode != 0:
        raise RuntimeError("INFRA-ERROR service could not be started " + started.stderr[-300:])


class SessionKey(unittest.TestCase):
    def test_session_key_is_readable_only_by_agents(self):
        records = stack.audit()
        keys = [item for item in records if item["path"].endswith("session/hmac.key")]
        self.assertEqual([item["path"] for item in keys], ["agent/session/hmac.key"])
        self.assertEqual((keys[0]["uid"], keys[0]["gid"], keys[0]["mode"]), (65532, 65532, "0400"))
        masters = [item for item in records if item["path"] == "_master/agent_session_key"]
        self.assertEqual(len(masters), 1)
        self.assertEqual(masters[0]["mode"], "0400")
        self.assertEqual(masters[0]["sha256"], keys[0]["sha256"])

    def test_agents_share_one_key_and_never_carry_it_in_environment(self):
        digest = [item["sha256"] for item in stack.audit() if item["path"] == "agent/session/hmac.key"][0]
        for service in ("agent", "agent2", "labagent"):
            mounts = [m for m in container(service)["Mounts"] if m["Destination"] == "/run/secrets/waf"]
            self.assertEqual(len(mounts), 1, service)
            self.assertFalse(mounts[0]["RW"], service)
            for key, value in environment(service).items():
                self.assertNotIn("SESSION", key, service)
                self.assertNotEqual(stack_digest(value), digest, service + " " + key)


def stack_digest(text):
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Automation(unittest.TestCase):
    def test_address_automation_is_off_unless_explicitly_enabled(self):
        for service in ("agent", "agent2"):
            env = environment(service)
            self.assertNotIn("AGENT_AUTOMATION", env, service)
            self.assertNotIn("AGENT_ENFORCE_TARGETS", env, service)
            self.assertNotIn("AGENT_PROTECTED_IPS", env, service)
        lab = environment("labagent")
        self.assertEqual((lab.get("AGENT_AUTOMATION"), lab.get("AGENT_ENFORCE_TARGETS"), lab.get("AGENT_PROTECTED_IPS")), ("1", "sim-waf", "none"))


class Durability(unittest.TestCase):
    def test_restriction_survives_store_crash_and_agent_restart_with_same_end_time(self):
        healthy("redis", "agent", "agent2")
        before = probe("restrict")
        self.assertEqual((before["status"], before["origin"], before["state"]), (403, "active_restriction", "active"))
        self.assertTrue(before["restriction_id"].startswith("rst_"))
        time.sleep(2.5)
        killed = lib.sh(["docker", "kill", "--signal", "KILL", container("redis")["Id"]], timeout=60)
        self.assertEqual(killed.returncode, 0, killed.stderr[-300:])
        try:
            during = probe("restricted", before["cookie"])
        finally:
            healthy("redis")
        self.assertEqual((during["status"], during["origin"], during["restriction_id"], during["listed"]), (403, "active_restriction", before["restriction_id"], False))
        restarted = lib.compose("restart", "agent", "agent2", timeout=300)
        self.assertEqual(restarted.returncode, 0, restarted.stderr[-300:])
        healthy("agent", "agent2")
        after = probe("restricted", before["cookie"])
        self.assertEqual((after["status"], after["origin"], after["state"]), (403, "active_restriction", "active"))
        self.assertEqual(after["restriction_id"], before["restriction_id"])
        self.assertEqual(after["expires_at"], before["expires_at"])


class Documentation(unittest.TestCase):
    def test_guide_covers_sessions_counters_and_restrictions(self):
        text = (ROOT / "docs" / "sessions-and-enforcement.md").read_text(encoding="utf-8")
        for phrase in ["__Host-wafsid", "192-bit", "30 minutes", "24 hours", "SameSite=Lax", "HMAC", "60 seconds", "120 seconds", "10 minutes", "ACTIVE_RESTRICTION", "ORIGIN_NOT_SECURITY", "DUPLICATE_DECISION", "AGENT_AUTOMATION", "AGENT_PROTECTED_IPS", "/internal/v1/enforcement/restrictions", "independent evidence", "threshold-scenarios.json"]:
            self.assertIn(phrase, text)


if __name__ == "__main__":
    unittest.main()

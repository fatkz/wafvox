import json
import sys
import unittest

import lib

sys.path.insert(0, str(lib.ROOT / "tests" / "stage01" / "host"))

import stack

ROOT = lib.ROOT
TABLES = ("ai_settings", "ai_health", "ai_samples", "ai_budget", "ai_reservations", "ai_recommendations", "ai_connections", "audit_log")


def provider_key():
    proc = lib.compose("exec", "-T", "aisim", "cat", "/run/secrets/waf/aisim/api_key")
    key = proc.stdout.strip()
    if proc.returncode != 0 or len(key) < 24:
        raise RuntimeError("INFRA-ERROR simulator key could not be read " + proc.stderr[-300:])
    return key


def markers():
    return json.loads((ROOT / "tests/stage11/testdata/markers.json").read_text(encoding="utf-8"))


def simulator_state():
    proc = lib.compose("exec", "-T", "aisim", "curl", "-sS", "--fail", "--max-time", "20", "--cacert", "/run/secrets/waf/aisim/ca.crt", "https://aisim/__sim/ai/state?last=500")
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR simulator state could not be read " + proc.stderr[-300:])
    return json.loads(proc.stdout)


class ProviderSecrets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = provider_key()
        cls.marks = markers()

    def test_no_log_carries_the_provider_key(self):
        checked = 0
        for container in stack.containers():
            name = stack.service_of(container)
            proc = lib.sh(["docker", "logs", container["Id"]])
            self.assertNotIn(self.key, proc.stdout + proc.stderr, name)
            checked += 1
        self.assertGreaterEqual(checked, 13)

    def test_only_the_control_plane_and_test_helpers_can_read_the_key(self):
        holders, product = set(), set()
        for container in stack.containers():
            name = stack.service_of(container)
            text = json.dumps(container["Config"].get("Env") or []) + json.dumps(container["Config"].get("Cmd") or [])
            self.assertNotIn(self.key, text, name)
            for mount in container["HostConfig"].get("Mounts") or []:
                if mount.get("Target") != "/run/secrets/waf":
                    continue
                subpath = (mount.get("VolumeOptions") or {}).get("Subpath", "")
                self.assertTrue(subpath, name + " mounts the whole secrets volume")
                product.add(name)
                if subpath in ("control", "tester"):
                    holders.add(name)
        self.assertGreaterEqual(len(product), 10)
        self.assertIn("control", holders)
        self.assertIn("aisim", holders)
        self.assertEqual(holders - {"control", "aisim", "wafsim", "tester", "browser"}, set())
        proc = lib.compose("exec", "-T", "aisim", "sh", "-c", "grep -rl -- \"$1\" /run/secrets/waf | sort", "find", self.key)
        self.assertEqual(proc.stdout.split(), ["/run/secrets/waf/aisim/api_key"], proc.stderr[-200:])

    def test_synthetic_private_values_are_in_no_log(self):
        private = {name: value for name, value in self.marks.items()}
        for container in stack.containers():
            name = stack.service_of(container)
            if name in ("shop",):
                continue
            proc = lib.sh(["docker", "logs", container["Id"]])
            text = proc.stdout + proc.stderr
            for label, value in private.items():
                self.assertNotIn(value, text, name + " " + label)

    def test_provider_never_saw_private_values_or_the_key_outside_the_header(self):
        state = simulator_state()
        self.assertEqual(state["key_leaks"], 0)
        for call in state["requests"]:
            self.assertFalse(call["key_in_body"], call["seq"])
            for label, value in self.marks.items():
                self.assertNotIn(value, call["body"], label)
                for header, text in call["headers"].items():
                    self.assertNotIn(value, text, label + " " + header)

    def test_control_database_holds_neither_the_key_nor_private_values(self):
        rows = 0
        for table in TABLES:
            proc = stack.psql("SELECT row_to_json(t)::text FROM waf." + table + " t")
            self.assertEqual(proc.returncode, 0, table + " " + proc.stderr[-300:])
            self.assertNotIn(self.key, proc.stdout, table)
            for label, value in self.marks.items():
                self.assertNotIn(value, proc.stdout, table + " " + label)
            rows += len(proc.stdout.splitlines())
        self.assertGreater(rows, 10)

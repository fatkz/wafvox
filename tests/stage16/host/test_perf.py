import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import lib

ROOT = lib.ROOT
PROFILES = ROOT / "tools" / "perf" / "profiles"

sys.path.insert(0, str(ROOT / "tools" / "perf"))

import unpack


def profiles():
    return {path.stem: json.loads(path.read_text(encoding="utf-8")) for path in sorted(PROFILES.glob("*.json"))}


def service(compose, name):
    match = re.search(r"^  " + re.escape(name) + r":[^\n]*\n(.*?)(?=^  [a-z0-9_]+:[^\n]*\n|^[a-z]+:\n|\Z)", compose, re.S | re.M)
    if not match:
        raise AssertionError("service " + name + " is not defined")
    return match.group(1)


class Unpack(unittest.TestCase):
    def call(self, root, bundle):
        out, err = io.StringIO(), io.StringIO()
        saved = sys.stdin
        sys.stdin = io.StringIO(bundle)
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = unpack.main(["unpack.py", str(root)])
        finally:
            sys.stdin = saved
        return code, out.getvalue(), err.getvalue()

    def test_bundle_becomes_a_result_directory(self):
        with tempfile.TemporaryDirectory() as root:
            bundle = {"directory": "short-20261218T100000Z", "files": {"manifest.json": "{}\n", "summary.md": "# run\n"}}
            code, out, _ = self.call(root, json.dumps(bundle))
            self.assertEqual(code, 0)
            target = Path(root) / "short-20261218T100000Z"
            self.assertEqual(out.strip(), str(target))
            self.assertEqual(sorted(p.name for p in target.iterdir()), ["manifest.json", "summary.md"])
            self.assertEqual((target / "summary.md").read_text(encoding="utf-8"), "# run\n")

    def test_names_outside_the_directory_are_refused(self):
        bad = [
            {"directory": "../outside", "files": {"a.json": "{}"}},
            {"directory": "run", "files": {"../a.json": "{}"}},
            {"directory": "run", "files": {"sub/a.json": "{}"}},
            {"directory": "run", "files": {".hidden": "{}"}},
            {"directory": "", "files": {"a.json": "{}"}},
            {"directory": "run", "files": {}},
            {"directory": "run", "files": {"a.json": 5}},
            ["run"],
        ]
        with tempfile.TemporaryDirectory() as root:
            inner = Path(root) / "inner"
            inner.mkdir()
            for bundle in bad:
                code, out, err = self.call(inner, json.dumps(bundle))
                self.assertEqual(code, 1, bundle)
                self.assertEqual(out, "")
                self.assertIn("could not be unpacked", err)
            code, _, _ = self.call(inner, "not json")
            self.assertEqual(code, 1)
            self.assertEqual(list(inner.iterdir()), [])
            self.assertEqual([p.name for p in Path(root).iterdir()], ["inner"])


class StackFacts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        cls.test = (ROOT / "deploy" / "compose" / "test.yml").read_text(encoding="utf-8")
        cls.nginx = (ROOT / "deploy" / "nginx" / "conf.d" / "waf.conf").read_text(encoding="utf-8")
        cls.apache = (ROOT / "deploy" / "apache" / "httpd.conf").read_text(encoding="utf-8")
        cls.profiles = profiles()

    def test_entries_reach_only_the_agent_pool(self):
        self.assertEqual(set(re.findall(r"proxy_pass\s+(\S+);", self.nginx)), {"https://waf_agents"})
        self.assertEqual(set(re.findall(r"^\s*server\s+([a-z0-9]+):\d+", self.nginx, re.M)), {"agent", "agent2"})
        for text in (self.nginx, self.apache):
            self.assertNotIn("shop:8443", text)
            self.assertNotIn("adapter:", text)
        for name in ("nginx", "apache"):
            networks = re.search(r"\n    networks:\n(.*?)\n    [a-z_]+:\n", service(self.compose, name), re.S).group(1)
            self.assertNotIn("origin", networks)
            for kind in ("shop", "adapter"):
                profile = self.profiles["search-" + name + "-" + kind]
                self.assertFalse(profile["stack"]["runnable"])
                self.assertTrue(profile["stack"]["needs"])

    def test_tester_reaches_every_runnable_target(self):
        tester = service(self.test, "tester")
        shop = service(self.compose, "shop")
        self.assertIn("SHOP_ALLOWED_CLIENTS: agent,adapter,tester", shop)
        addresses = dict(re.findall(r"^      ([A-Z_]+_URLS?): (https://\S+)$", tester, re.M))
        expected = {"NGINX_URL": "nginx", "APACHE_URL": "apache", "ADAPTER_URL": "adapter", "SHOP_URL": "shop"}
        for profile in self.profiles.values():
            target = profile["target"]
            if not profile["stack"]["runnable"]:
                continue
            self.assertIn(target["url_env"], expected, profile["id"])
            self.assertEqual(expected[target["url_env"]], target["service"], profile["id"])
            self.assertEqual(addresses[target["url_env"]], "https://" + target["service"] + ":8443", profile["id"])
        self.assertEqual(addresses["AGENT_ADMIN_URLS"], "https://agent:9444,https://agent2:9444")
        self.assertEqual(addresses["SHOP_HOOKS_URL"], "https://shop:9443")
        for network in ("edge", "origin"):
            self.assertRegex(tester, r"\n      - " + network + r"\n")

    def test_adapter_metrics_stay_inside_its_container(self):
        adapter = service(self.compose, "adapter")
        self.assertNotIn("ADAPTER_METRICS_LISTEN", adapter)
        source = (ROOT / "cmd" / "adapter" / "main.go").read_text(encoding="utf-8")
        self.assertIn('env("ADAPTER_METRICS_LISTEN", "127.0.0.1:9100")', source)
        for name in ("search-adapter-direct", "search-adapter-direct-refusals"):
            self.assertNotIn("agent_overhead", self.profiles[name]["requires"])

    def test_json_ceiling_of_the_starter_policy(self):
        starter = json.loads((ROOT / "internal" / "starter" / "starter.json").read_text(encoding="utf-8"))
        limits = {route["id"]: route["body"]["max_bytes"] for route in starter["routes"] if route.get("body", {}).get("kind") == "json"}
        self.assertEqual(limits["orders-create-v1"], 4096)
        for name, profile in self.profiles.items():
            if profile["workload"]["class"] not in ("json", "mixed") or not profile["stack"]["runnable"]:
                continue
            self.assertLessEqual(profile["workload"]["body_bytes"][1], 4096, name)
        for name in ("json-nginx-inline-large", "json-apache-inline-large"):
            self.assertFalse(self.profiles[name]["stack"]["runnable"])
            self.assertIn("4,096", self.profiles[name]["stack"]["basis"])

    def test_demo_agents_cannot_restrict_the_generator_address(self):
        for name in ("agent", "agent2"):
            for text in (service(self.compose, name), self.test.split("  labagent:")[0]):
                self.assertNotIn("AGENT_AUTOMATION", text)


class Orchestration(unittest.TestCase):
    def test_short_script_stays_inside_the_stack(self):
        script = (ROOT / "tools" / "perf" / "short.sh").read_text(encoding="utf-8")
        calls = re.findall(r"compose\.sh\" (run [^\n]*)", script)
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertIn(" tester go run ./tools/perf ", call)
        self.assertNotIn("allow-high-volume", script)
        self.assertNotIn("docker ", script)
        self.assertNotRegex(script, r"-e \"?[A-Z_]*(PASSWORD|SECRET|TOKEN|PRIVATE_KEY|API_KEY)")
        self.assertIn("reports/performance", script)


class Documentation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / "docs" / "performance.md").read_text(encoding="utf-8")
        cls.profiles = profiles()

    def test_every_profile_is_listed_with_its_state(self):
        for name, profile in self.profiles.items():
            row = re.search(r"^\| `" + re.escape(name) + r"` \|.*$", self.text, re.M)
            self.assertIsNotNone(row, name)
            if profile["tier"] == "long" or not profile["stack"]["runnable"]:
                self.assertIn("NOT_RUN", row.group(0), name)
            else:
                self.assertIn("runnable", row.group(0), name)

    def test_long_profiles_are_never_described_as_measured(self):
        for rate in ("8,450", "16,900", "25,000", "50,000", "100,000", "200,000"):
            self.assertIn(rate, self.text)
        self.assertIn("target capacity not verified", self.text)
        self.assertNotRegex(self.text, r"(?i)(handles|sustains|carries|supports) (8,450|16,900|25,000|50,000|100,000|200,000)")

    def test_states_and_commands_are_explained(self):
        for word in ("PASS", "FAIL", "NOT_RUN", "tools/perf/short.sh", "go run ./tools/perf check", "go run ./tools/perf plan", "dropped", "tuning split", "check split", "29,956", "Clopper-Pearson", "Wilson", "process_cpu_seconds_total"):
            self.assertIn(word, self.text, word)


if __name__ == "__main__":
    unittest.main()

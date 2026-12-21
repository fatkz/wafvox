import json
import os
import re
import shutil
import unittest
from pathlib import Path

import lib

ROOT = lib.ROOT
CONTROL = Path("deploy") / "compose" / "control.yml"
AGENT = Path("deploy") / "compose" / "agent.yml"
REQUIRED = {
    "CONTROL_PUBLIC_URL": "https://control.example.com",
    "PANEL_PUBLIC_URL": "https://panel.example.com",
    "WAF_TENANT": "acme",
    "WAF_ENVIRONMENT": "production",
    "WAF_SITE": "shop",
    "ORIGIN_URL": "https://origin.example.com",
}
EXPECTED = {
    CONTROL: {"setup", "postgres", "redis", "migrate", "control", "worker", "web"},
    AGENT: {"agent", "agent2", "nginx"},
}
DEMO_AIDS = {"shop", "tester", "browser", "aisim", "hooksim", "labagent", "adapter", "apache"}
FORBIDDEN_NAME = re.compile(r"DEMO|TEST_HOOKS|HOOKS_URL|HOOKS_LISTEN|HOOKSIM|SETUP_WITH_TEST|ATTEMPT_SCALE|^SHOP_|ALLOW_PRIVATE|ALERT_WEBHOOK_ALLOW")
CREDENTIAL_NAME = re.compile(r"PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY")
STORES = ("postgres", "redis")
_CACHE = {}


def profile_environment():
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CONTROL_", "AGENT_", "WORKER_", "WAF_", "COMPOSE_"))}
    env.pop("PUBLISH_ADDRESS", None)
    env.update(REQUIRED)
    return env


def render(*files, env=None):
    key = (files, env is None)
    if key in _CACHE and env is None:
        return _CACHE[key]
    if shutil.which("docker") is None:
        raise RuntimeError("INFRA-ERROR docker executable not found, the profile files cannot be rendered")
    argv = ["docker", "compose", "--project-directory", str(ROOT), "--env-file", str(lib.VERSIONS)]
    for item in files:
        argv += ["-f", str(ROOT / item)]
    argv += ["--profile", "setup", "config", "--format", "json"]
    done = lib.sh(argv, timeout=120, env=profile_environment() if env is None else env)
    if env is None:
        if done.returncode != 0:
            raise AssertionError("docker compose config failed for " + ", ".join(str(f) for f in files) + ": " + (done.stderr or "")[-2000:])
        _CACHE[key] = json.loads(done.stdout)
        return _CACHE[key]
    return done


def environment_of(service):
    value = service.get("environment") or {}
    if isinstance(value, list):
        return dict(item.split("=", 1) if "=" in item else (item, "") for item in value)
    return {k: "" if v is None else str(v) for k, v in value.items()}


def every_service():
    for path in (CONTROL, AGENT):
        for name, service in render(path)["services"].items():
            yield path, name, service


class ProfileFiles(unittest.TestCase):
    def test_each_file_renders_alone_with_its_services(self):
        for path, names in EXPECTED.items():
            with self.subTest(file=str(path)):
                self.assertEqual(set(render(path)["services"]), names)

    def test_both_files_render_as_one_project(self):
        merged = render(CONTROL, AGENT)
        self.assertEqual(set(merged["services"]), EXPECTED[CONTROL] | EXPECTED[AGENT])
        self.assertEqual(render(CONTROL)["name"], render(AGENT)["name"])

    def test_missing_required_setting_is_refused(self):
        for path, name in ((CONTROL, "CONTROL_PUBLIC_URL"), (AGENT, "ORIGIN_URL")):
            with self.subTest(file=str(path)):
                env = profile_environment()
                del env[name]
                done = render(path, env=env)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn(name, done.stderr)

    def test_no_demo_or_test_hook_setting(self):
        for path, name, service in every_service():
            with self.subTest(file=str(path), service=name):
                found = sorted(k for k in environment_of(service) if FORBIDDEN_NAME.search(k))
                self.assertEqual(found, [])
        for path in (CONTROL, AGENT):
            with self.subTest(file=str(path)):
                self.assertEqual(set(render(path)["services"]) & DEMO_AIDS, set())
                text = (ROOT / path).read_text(encoding="utf-8")
                self.assertIsNone(re.search(r"DEMO|TEST_HOOKS|SETUP_WITH_TEST|test\.yml|example\.com", text))

    def test_agents_run_in_managed_mode_with_a_join_token_file(self):
        services = render(AGENT)["services"]
        for name in ("agent", "agent2"):
            with self.subTest(service=name):
                env = environment_of(services[name])
                self.assertEqual(env["AGENT_BOOTSTRAP"], "off")
                self.assertEqual(env["AGENT_ORIGIN_URL"], REQUIRED["ORIGIN_URL"])
                self.assertTrue(env["AGENT_JOIN_TOKEN_FILE"].startswith("/run/join/"))
                targets = {v.get("target") for v in services[name].get("volumes", [])}
                self.assertIn("/run/join", targets)
        states = {v["source"] for n in ("agent", "agent2") for v in services[n]["volumes"] if v.get("target") == "/var/lib/waf-agent"}
        self.assertEqual(len(states), 2)

    def test_stores_publish_no_port_and_sit_on_internal_networks(self):
        document = render(CONTROL)
        for name in STORES:
            with self.subTest(service=name):
                service = document["services"][name]
                self.assertFalse(service.get("ports"))
                self.assertNotEqual(service.get("network_mode"), "host")
                for network in service["networks"]:
                    self.assertIs(document["networks"][network].get("internal"), True)
        for path, name, service in every_service():
            for port in service.get("ports") or []:
                with self.subTest(file=str(path), service=name):
                    self.assertNotIn(str(port.get("target")), ("5432", "6379"))
                    self.assertEqual(port.get("host_ip"), "127.0.0.1")

    def test_every_service_has_cpu_and_memory_limits(self):
        for path, name, service in every_service():
            with self.subTest(file=str(path), service=name):
                limits = ((service.get("deploy") or {}).get("resources") or {}).get("limits") or {}
                self.assertGreater(float(limits.get("cpus", 0)), 0)
                self.assertGreater(int(limits.get("memory", 0)), 0)

    def test_credentials_are_files_not_environment_values(self):
        for path, name, service in every_service():
            with self.subTest(file=str(path), service=name):
                for key, value in environment_of(service).items():
                    if CREDENTIAL_NAME.search(key):
                        self.assertTrue(key.endswith("_FILE"), key)
                        self.assertTrue(value.startswith("/run/"), key)
                if name != "setup":
                    mounts = [v for v in service.get("volumes", []) if v.get("source") == "secrets"]
                    self.assertEqual(len(mounts), 1)
                    self.assertIs(mounts[0].get("read_only"), True)
                    self.assertTrue((mounts[0].get("volume") or {}).get("subpath"))

    def test_long_running_services_are_hardened(self):
        for path, name, service in every_service():
            if name == "setup":
                continue
            with self.subTest(file=str(path), service=name):
                self.assertFalse(service.get("privileged"))
                if name not in STORES:
                    self.assertIs(service.get("read_only"), True)
                    self.assertEqual(service.get("cap_drop"), ["ALL"])
                    self.assertIn("no-new-privileges:true", service.get("security_opt", []))
                if name != "migrate":
                    self.assertEqual(service.get("restart"), "unless-stopped")


if __name__ == "__main__":
    unittest.main()

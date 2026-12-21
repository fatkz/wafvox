import json
import os
import re
import unittest

import lib

ROOT = lib.ROOT
PROVIDER_PACKAGES = ("wafcore/internal/ai/celeris", "wafcore/internal/ai/jev", "wafcore/internal/ai/compat", "wafcore/internal/control/review")
DATA_PATH = ("./cmd/agent", "./cmd/worker", "./cmd/adapter", "./cmd/shop")


def config(*files, env=None):
    argv = ["docker", "compose", "--project-directory", str(ROOT), "--env-file", str(ROOT / "deploy" / "versions.env"), "--env-file", str(ROOT / ".env.example")]
    for name in files:
        argv += ["-f", str(ROOT / name)]
    merged = {key: value for key, value in os.environ.items() if not key.startswith("CELERIS") and not key.startswith("CONTROL_AI")}
    merged.update(env or {})
    proc = lib.sh(argv + ["config", "--format", "json"], env=merged)
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR compose configuration could not be rendered " + proc.stderr[-400:])
    return json.loads(proc.stdout)


class Defaults(unittest.TestCase):
    def test_production_compose_has_no_simulator_and_spends_nothing_by_default(self):
        services = config("docker-compose.yml")["services"]
        self.assertNotIn("aisim", services)
        control = services["control"]["environment"]
        self.assertEqual(control.get("CONTROL_AI_MONTHLY_CAP_USD"), "0")
        self.assertNotIn("SSL_CERT_FILE", control)
        self.assertNotIn("CELERIS_KEY_FILE", control)
        text = json.dumps(services)
        self.assertNotIn("inference.celeris.ai", text)

    def test_the_provider_key_travels_only_through_setup_into_a_file(self):
        marker = "operator-key-" + "x" * 20
        services = config("docker-compose.yml", env={"CELERIS_API_KEY": marker, "COMPOSE_PROFILES": "setup"})["services"]
        holders = [name for name, service in services.items() if marker in json.dumps(service)]
        self.assertEqual(holders, ["setup"])
        for name, service in services.items():
            if name == "setup":
                continue
            for key in service.get("environment") or {}:
                self.assertNotRegex(key, r"(PASSWORD|SECRET|TOKEN|PRIVATE_KEY|API_KEY)$", name)
                self.assertFalse(key.startswith("TYPESAFE"), name + " " + key)
        setup = (ROOT / "cmd/setup/main.go").read_text(encoding="utf-8")
        self.assertIn('entry{"celeris_api_key"', setup)
        control = (ROOT / "cmd/control/ai.go").read_text(encoding="utf-8")
        self.assertNotIn('getenv("CELERIS_API_KEY")', control)

    def test_development_stack_never_hands_an_operator_key_to_any_container(self):
        marker = "operator-key-" + "y" * 20
        services = config("docker-compose.yml", "deploy/compose/test.yml", env={"CELERIS_API_KEY": marker, "COMPOSE_PROFILES": "setup"})["services"]
        self.assertNotIn(marker, json.dumps(services))
        self.assertEqual(services["setup"]["environment"]["CELERIS_API_KEY"], "")
        control = services["control"]["environment"]
        self.assertNotIn("CELERIS_API_KEY", control)
        self.assertEqual(control["CELERIS_KEY_FILE"], "/run/secrets/waf/test/celeris_api_key")
        simulator = services["aisim"]
        self.assertEqual(list(simulator["networks"]), ["model"])
        self.assertIn("inference.celeris.ai", simulator["networks"]["model"]["aliases"])
        self.assertFalse(simulator.get("ports"))
        members = sorted(name for name, service in services.items() if "model" in (service.get("networks") or {}))
        self.assertEqual([name for name in members if name != "tester"], ["aisim", "control"])

    def test_env_example_ships_safe_values(self):
        text = (ROOT / ".env.example").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^CELERIS_API_KEY=$")
        self.assertRegex(text, r"(?m)^CONTROL_AI_MONTHLY_CAP_USD=0$")


class Boundaries(unittest.TestCase):
    def test_data_path_binaries_do_not_link_a_provider_client(self):
        proc = lib.sh(lib.tool_argv("gotools", "go", "list", "-deps", *DATA_PATH), timeout=600)
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        linked = set(proc.stdout.split())
        self.assertIn("wafcore/internal/gateway", linked)
        for package in PROVIDER_PACKAGES:
            self.assertNotIn(package, linked)
        self.assertFalse([name for name in linked if name.startswith("wafcore/internal/control/")])

    def test_only_the_control_plane_and_the_benchmark_link_provider_clients(self):
        proc = lib.sh(lib.tool_argv("gotools", "go", "list", "-f", "{{.ImportPath}} {{join .Deps \",\"}}", "./cmd/..."), timeout=600)
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        users = {}
        for line in proc.stdout.splitlines():
            name, _, deps = line.partition(" ")
            for package in ("wafcore/internal/ai/celeris", "wafcore/internal/ai/jev", "wafcore/internal/ai/compat"):
                if package in deps.split(","):
                    users.setdefault(package, []).append(name)
        self.assertEqual(sorted(users.get("wafcore/internal/ai/celeris", [])), ["wafcore/cmd/aieval", "wafcore/cmd/control"])
        self.assertEqual(sorted(users.get("wafcore/internal/ai/jev", [])), ["wafcore/cmd/aieval"])
        self.assertEqual(sorted(users.get("wafcore/internal/ai/compat", [])), ["wafcore/cmd/control"])

    def test_provider_address_is_fixed_in_code_and_not_configurable(self):
        for folder in ("internal/ai/celeris", "internal/ai/jev", "cmd/control", "internal/control/review"):
            for path in sorted((ROOT / folder).glob("*.go")):
                if path.name.endswith("_test.go"):
                    continue
                text = path.read_text(encoding="utf-8")
                self.assertIsNone(re.search(r"Getenv\(\"[A-Z_]*(BASE_URL|ENDPOINT|API_URL|HOST)\"\)", text), str(path))
        self.assertIn("inference.celeris.ai", (ROOT / "internal/ai/celeris/transport.go").read_text(encoding="utf-8") + (ROOT / "internal/ai/celeris/client.go").read_text(encoding="utf-8"))


class Configuration(unittest.TestCase):
    def test_prices_and_quotas_are_dated_configuration(self):
        settings = json.loads((ROOT / "internal/ai/celeris/settings.json").read_text(encoding="utf-8"))
        self.assertRegex(settings["checked_at"], r"^\d{4}-\d{2}-\d{2}$")
        decision = settings["models"]["celeris-1.1-decision"]
        draft = settings["models"]["celeris-1"]
        self.assertEqual((decision["input_usd_per_mtok"], decision["output_usd_per_mtok"], decision["requests_per_minute"]), ("0.004", "0", 1500))
        self.assertEqual((draft["input_usd_per_mtok"], draft["cached_input_usd_per_mtok"], draft["output_usd_per_mtok"]), ("0.20", "0.02", "0.70"))

    def test_documents_tell_the_operator_what_leaves_and_how_to_start(self):
        guide = (ROOT / "docs/celeris-integration.md").read_text(encoding="utf-8")
        for link in ("https://console.celeris.ai/", "https://console.celeris.ai/settings/billing", "https://docs.celeris.ai/quickstart", "https://celeris.ai/privacy"):
            self.assertIn(link, guide)
        review = (ROOT / "docs/ai-review.md").read_text(encoding="utf-8")
        for needle in ("CONTROL_AI_MONTHLY_CAP_USD", "CELERIS_API_KEY", "external-calls-accepted", "self-declared", "90 days", "review", "purpose", "32 bytes"):
            self.assertIn(needle, review)
        self.assertNotRegex(review.lower(), r"guarantees? zero retention")


class Portability(unittest.TestCase):
    def test_no_tracked_file_points_into_a_workstation(self):
        import scan

        found = []
        for name in scan.repository_files(ROOT):
            path = ROOT / name
            if path.suffix.lower() in scan.BINARY_SUFFIXES or name.startswith(("quality/", "tests/fixtures/")):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for number, line in enumerate(text.splitlines(), 1):
                if re.search(r"/(Users|home)/[A-Za-z0-9._-]+/(Desktop|Documents|Downloads|src|code|work)/", line):
                    found.append(f"{name}:{number}")
        self.assertEqual(found, [])

    def test_benchmark_tool_keeps_its_ledger_inside_the_working_directory(self):
        text = (ROOT / "cmd/aieval/main.go").read_text(encoding="utf-8")
        self.assertIn('defaultLedgerPath = ".local/ai/spend.json"', text)

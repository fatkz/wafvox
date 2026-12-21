import json
import os
import re
import unittest

import lib

ROOT = lib.ROOT
DATA_PATH = ("./cmd/agent", "./cmd/worker", "./cmd/adapter", "./cmd/shop")
TABLE = re.compile(r"CREATE TABLE (?:IF NOT EXISTS )?waf\.([a-z_]+)")


def config(*files):
    argv = ["docker", "compose", "--project-directory", str(ROOT), "--env-file", str(ROOT / "deploy" / "versions.env"), "--env-file", str(ROOT / ".env.example")]
    for name in files:
        argv += ["-f", str(ROOT / name)]
    merged = {key: value for key, value in os.environ.items() if not key.startswith("CONTROL_")}
    proc = lib.sh(argv + ["config", "--format", "json"], env=merged)
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR compose configuration could not be rendered " + proc.stderr[-400:])
    return json.loads(proc.stdout)


class Defaults(unittest.TestCase):
    def test_production_compose_has_no_receiver_simulator_and_allows_no_private_receiver(self):
        services = config("docker-compose.yml")["services"]
        self.assertNotIn("hooksim", services)
        control = services["control"]["environment"]
        self.assertNotIn("CONTROL_ALERT_WEBHOOK_ALLOW", control)
        for name in ("CONTROL_SIGNAL_LAG", "CONTROL_SIGNAL_GAP_AFTER", "CONTROL_USAGE_SETTLE", "CONTROL_ALERT_INTERVAL", "CONTROL_ALERT_POLL"):
            self.assertNotIn(name, control)
        self.assertNotIn("AGENT_TEST_HOOKS", json.dumps(services))

    def test_development_stack_reaches_the_receiver_only_over_its_own_closed_network(self):
        rendered = config("docker-compose.yml", "deploy/compose/test.yml")
        services, networks = rendered["services"], rendered["networks"]
        self.assertTrue(networks["hooks"].get("internal"))
        self.assertEqual(sorted(services["hooksim"]["networks"]), ["hooks"])
        members = {name for name, service in services.items() if "hooks" in (service.get("networks") or {})}
        self.assertLessEqual({"control", "hooksim"}, members)
        self.assertLessEqual(members, {"control", "hooksim", "tester"})
        self.assertEqual(services["control"]["environment"]["CONTROL_ALERT_WEBHOOK_ALLOW"], "hooksim:8443")
        self.assertNotIn("ports", services["hooksim"])


class Boundaries(unittest.TestCase):
    def test_data_path_binaries_count_locally_and_link_no_ledger(self):
        proc = lib.sh(lib.tool_argv("gotools", "go", "list", "-deps", *DATA_PATH), timeout=600)
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        linked = set(proc.stdout.split())
        self.assertIn("wafcore/internal/usage", linked)
        self.assertIn("wafcore/internal/usagewire", linked)
        self.assertFalse(sorted(name for name in linked if name.startswith("wafcore/internal/control/")))

    def test_agent_and_ledger_share_one_wire_contract(self):
        proc = lib.sh(lib.tool_argv("gotools", "go", "list", "-f", "{{.ImportPath}} {{join .Imports \",\"}}", "./internal/usage", "./internal/control/usage", "./internal/agentlink"), timeout=600)
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        imports = {line.split(" ")[0]: line.partition(" ")[2].split(",") for line in proc.stdout.splitlines()}
        for package in ("wafcore/internal/usage", "wafcore/internal/control/usage", "wafcore/internal/agentlink"):
            self.assertIn("wafcore/internal/usagewire", imports[package], package)
        self.assertNotIn("wafcore/internal/usage", imports["wafcore/internal/control/usage"])

    def test_request_path_does_not_wait_for_the_ledger(self):
        text = (ROOT / "internal" / "gateway" / "gateway.go").read_text(encoding="utf-8")
        self.assertIn("Usage", text)
        for forbidden in ("agentlink", "net/http/httptrace", "SendUsage", "SendEvents"):
            self.assertNotIn(forbidden, text)
        meter = "".join(path.read_text(encoding="utf-8") for path in sorted((ROOT / "internal" / "usage").glob("*.go")) if not path.name.endswith("_test.go"))
        self.assertNotIn("net/http", meter)
        self.assertNotIn("database/sql", meter)


class Schema(unittest.TestCase):
    def test_every_usage_and_alert_table_is_closed_per_organisation(self):
        seen = 0
        for name in ("0009_usage.sql", "0010_alerts.sql"):
            text = (ROOT / "migrations" / name).read_text(encoding="utf-8")
            for table in TABLE.findall(text):
                seen += 1
                self.assertIn("ALTER TABLE waf." + table + " ENABLE ROW LEVEL SECURITY;", text, table)
                self.assertIn("CREATE POLICY tenant ON waf." + table + " TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());", text, table)
                self.assertNotRegex(text, r"GRANT [A-Z, ]*\bTRUNCATE\b[A-Z, ]* ON [a-z_., ]*waf\." + table + r"\b", table)
        self.assertGreaterEqual(seen, 16)
        self.assertNotIn("BYPASSRLS", text)

    def test_ledger_tables_hold_counts_and_no_request_content(self):
        text = (ROOT / "migrations" / "0009_usage.sql").read_text(encoding="utf-8")
        columns = re.findall(r"^\s+([a-z_]+)\s+(?:text|inet|cidr|bytea|jsonb|json)\b", text, re.MULTILINE)
        self.assertGreaterEqual(len(columns), 8)
        for column in columns:
            for word in ("ip", "address", "path", "query", "header", "body", "agent_name", "user_agent", "cookie", "url", "uri"):
                self.assertNotIn(word, column.split("_"), column)


class Documents(unittest.TestCase):
    def test_documents_explain_reconciliation_alerts_and_their_limits(self):
        text = (ROOT / "docs" / "usage-and-alerts.md").read_text(encoding="utf-8")
        for phrase in ("/usage/reconcile", "X-Waf-Signature", "Idempotency-Key", "CONTROL_ALERT_WEBHOOK_ALLOW", "AGENT_USAGE_SPOOL_BYTES", "open gap", "cool-down", "never contains"):
            self.assertIn(phrase, text, phrase)
        decisions = (ROOT / "docs" / "decisions.md").read_text(encoding="utf-8")
        for number in ("K-072", "K-073", "K-074"):
            self.assertIn(number, decisions)
        architecture = (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
        self.assertIn("usage ledger", architecture)

import json
import os
import re
import unittest

import lib

ROOT = lib.ROOT
PAYMENT_WORDS = re.compile(r"(stripe\.com|api\.stripe|paddle\.com|paddle sandbox|iyzico|braintree|\binvoice|checkout session|credit card|subscription plan|payment provider)", re.IGNORECASE)
ROUTE = re.compile(r'HandleFunc\("(?:GET|POST|PUT|PATCH|DELETE) [^"]*"')
COMMERCIAL_ROUTE = re.compile(r"/(limits|quota|quotas|plans?|subscriptions?|billing|invoices|checkout|pricing)\b")
SOURCE_ROOTS = ("cmd", "internal", "migrations")


def config(*files):
    argv = ["docker", "compose", "--project-directory", str(ROOT), "--env-file", str(ROOT / "deploy" / "versions.env"), "--env-file", str(ROOT / ".env.example")]
    for name in files:
        argv += ["-f", str(ROOT / name)]
    merged = {key: value for key, value in os.environ.items() if not key.startswith("CONTROL_")}
    proc = lib.sh(argv + ["config", "--format", "json"], env=merged)
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR compose configuration could not be rendered " + proc.stderr[-400:])
    return json.loads(proc.stdout)


def sources():
    for root in SOURCE_ROOTS:
        for path in sorted((ROOT / root).rglob("*")):
            if path.is_file() and path.suffix in (".go", ".sql") and not path.name.endswith("_test.go"):
                yield path


class NoCommercialLayer(unittest.TestCase):
    def test_product_code_has_no_payment_plan_or_quota_logic(self):
        seen = 0
        for path in sources():
            seen += 1
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(PAYMENT_WORDS.search(text), str(path.relative_to(ROOT)))
            self.assertIsNone(re.search(r"(?<![A-Z_])LIMIT_REACHED|PLAN_REQUIRED|UPGRADE_REQUIRED|SUBSCRIPTION_", text), str(path.relative_to(ROOT)))
            self.assertNotIn("CONTROL_LIMIT", text, str(path.relative_to(ROOT)))
        self.assertGreater(seen, 200)
        self.assertFalse((ROOT / "internal" / "control" / "limits").exists())
        self.assertFalse((ROOT / "internal" / "control" / "billing").exists())

    def test_no_route_for_plans_limits_quotas_or_payments_is_registered(self):
        routes = []
        for path in sorted((ROOT / "internal").rglob("*.go")) + sorted((ROOT / "cmd").rglob("*.go")):
            if path.name.endswith("_test.go"):
                continue
            routes += ROUTE.findall(path.read_text(encoding="utf-8"))
        self.assertGreater(len(routes), 80)
        for route in routes:
            self.assertIsNone(COMMERCIAL_ROUTE.search(route), route)

    def test_billing_role_is_gone_from_roles_schema_and_staff_command(self):
        roles = (ROOT / "internal" / "control" / "core" / "roles.go").read_text(encoding="utf-8")
        self.assertNotIn("billing", roles.lower())
        migration = (ROOT / "migrations" / "0012_roles.sql").read_text(encoding="utf-8")
        for table, role in (("memberships", "read_only"), ("invitations", "read_only"), ("platform_staff", "support")):
            self.assertRegex(migration, r"UPDATE waf\." + table + r"\s+SET role = '" + role + r"'\s+WHERE role = 'billing'")
        constraints = re.findall(r"CHECK \(role IN \(([^)]*)\)\)", migration)
        self.assertEqual(len(constraints), 3)
        for constraint in constraints:
            self.assertNotIn("billing", constraint)
        self.assertNotIn("CREATE TABLE", migration)
        staff = (ROOT / "cmd" / "control" / "app.go").read_text(encoding="utf-8")
        self.assertNotIn('"billing"', staff)

    def test_licence_and_documents_say_that_nothing_is_sold_or_capped(self):
        licence = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("Apache License", licence)
        self.assertIn("Version 2.0", licence)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("no paid plans, subscriptions or usage limits", readme)
        decisions = (ROOT / "docs" / "decisions.md").read_text(encoding="utf-8")
        for number in ("K-059", "K-079"):
            self.assertIn(number, decisions)
        self.assertFalse((ROOT / "docs" / "usage-limits.md").exists())
        accounts = (ROOT / "docs" / "accounts.md").read_text(encoding="utf-8")
        self.assertIn("no billing role", accounts)


class Defaults(unittest.TestCase):
    def test_no_compose_file_configures_plans_or_limits(self):
        for files in (("docker-compose.yml",), ("docker-compose.yml", "deploy/compose/test.yml")):
            rendered = config(*files)
            self.assertFalse(rendered.get("configs"), files)
            text = json.dumps(rendered["services"]["control"])
            for word in ("LIMIT_PROFILES", "BILLING", "PADDLE", "STRIPE", "PLAN_"):
                self.assertNotIn(word, text, files)

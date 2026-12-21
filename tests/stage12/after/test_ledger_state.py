import json
import re
import sys
import unittest

import lib

sys.path.insert(0, str(lib.ROOT / "tests" / "stage01" / "host"))

import stack

USAGE_TABLES = ("usage_settings", "usage_load", "usage_streams", "usage_minutes", "usage_site_minutes", "usage_site_days", "usage_route_minutes", "usage_gaps", "usage_epoch_changes", "usage_conflicts")
ALERT_TABLES = ("alert_state", "alert_rules", "alert_endpoints", "alerts", "alert_deliveries", "event_disputes")
ADDRESS = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MAILBOX = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}")
ROUTE = re.compile(r"^[A-Za-z0-9_.:\-]{1,100}$")


def count(statement):
    proc = stack.psql(statement)
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR database could not be read " + proc.stderr[-300:])
    return proc.stdout.strip()


def receiver_state():
    proc = lib.compose("exec", "-T", "hooksim", "curl", "-sS", "--fail", "--max-time", "20", "--cacert", "/run/secrets/waf/ca.crt", "https://hooksim:8443/__sim/hook/state?last=500")
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR receiver state could not be read " + proc.stderr[-300:])
    return json.loads(proc.stdout)


class Deletion(unittest.TestCase):
    def test_deleted_organisations_keep_no_usage_or_alert_rows(self):
        deleted = int(count("SELECT count(*) FROM waf.organizations WHERE status = 'deleted'"))
        self.assertGreaterEqual(deleted, 1)
        for table in USAGE_TABLES + ALERT_TABLES:
            left = count("SELECT count(*) FROM waf." + table + " t JOIN waf.organizations o ON o.id = t.org_id WHERE o.status = 'deleted'")
            self.assertEqual(left, "0", table)

    def test_living_organisations_still_have_their_ledger(self):
        self.assertGreater(int(count("SELECT count(*) FROM waf.usage_minutes")), 20)
        self.assertGreater(int(count("SELECT count(*) FROM waf.alerts")), 2)


class Privacy(unittest.TestCase):
    def test_ledger_rows_name_policy_routes_only(self):
        routes = count("SELECT DISTINCT route_id FROM waf.usage_route_minutes").splitlines()
        self.assertGreater(len(routes), 1)
        for route in routes:
            self.assertRegex(route, ROUTE)
            self.assertNotIn("?", route)
            self.assertNotIn("/", route)

    def test_endpoint_secrets_are_sealed_and_in_no_log(self):
        rows = count("SELECT row_to_json(t)::text FROM waf.alert_endpoints t")
        self.assertNotIn("whsec_", rows)
        self.assertNotIn("/hook", rows)
        for container in stack.containers():
            proc = lib.sh(["docker", "logs", container["Id"]])
            self.assertNotIn("whsec_", proc.stdout + proc.stderr, stack.service_of(container))

    def test_delivered_notices_carry_no_address_and_no_mailbox(self):
        state = receiver_state()
        self.assertGreater(len(state["deliveries"]), 0)
        for record in state["deliveries"]:
            body = record.get("body") or ""
            self.assertIsNone(ADDRESS.search(body), body[:200])
            self.assertIsNone(MAILBOX.search(body), body[:200])
            self.assertNotIn("whsec_", body)
            self.assertNotIn("password", body.lower())

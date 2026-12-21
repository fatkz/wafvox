import sys
import unittest

import lib

sys.path.insert(0, str(lib.ROOT / "tests" / "stage01" / "host"))

import stack


def run(statement):
    return stack.psql(statement)


def scalar(statement):
    proc = run(statement)
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR database could not be read " + proc.stderr[-300:])
    return proc.stdout.strip()


class Roles(unittest.TestCase):
    def test_no_account_holds_the_removed_role(self):
        self.assertGreater(int(scalar("SELECT count(*) FROM waf.memberships")), 10)
        for table in ("memberships", "invitations", "platform_staff"):
            self.assertEqual(scalar("SELECT count(*) FROM waf." + table + " WHERE role = 'billing'"), "0", table)

    def test_schema_refuses_the_removed_role(self):
        for table in ("memberships", "invitations", "platform_staff"):
            self.assertGreater(int(scalar("SELECT count(*) FROM waf." + table)), 0, table)
            proc = run("BEGIN; UPDATE waf." + table + " SET role = 'billing'; ROLLBACK;")
            self.assertNotEqual(proc.returncode, 0, table)
            self.assertIn("check constraint", proc.stderr, table)
            self.assertEqual(scalar("SELECT count(*) FROM waf." + table + " WHERE role = 'billing'"), "0", table)

    def test_no_table_or_function_for_plans_limits_or_payments_exists(self):
        tables = scalar("SELECT string_agg(tablename, ',') FROM pg_tables WHERE schemaname = 'waf'")
        for name in tables.split(","):
            for word in ("limit", "quota", "plan", "subscription", "invoice", "billing", "payment"):
                self.assertNotIn(word, name, name)
        functions = scalar("SELECT coalesce(string_agg(proname, ','), '') FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'waf' AND (proname LIKE '%limit%' OR proname LIKE '%quota%' OR proname LIKE '%billing%' OR proname LIKE '%subscription%')")
        self.assertEqual(functions, "")

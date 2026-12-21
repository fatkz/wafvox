import sys
import unittest

import lib

sys.path.insert(0, str(lib.ROOT / "tests" / "stage01" / "host"))

import stack

ROOT = lib.ROOT
TABLES = ["policy_canary_agents", "policy_drafts", "policy_rollout", "policy_tests", "policy_versions"]


def rows(statement):
    proc = stack.psql(statement)
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR query did not run " + proc.stderr[-300:])
    return [line.split("|") for line in proc.stdout.strip().splitlines() if line]


def agent(*args, env=()):
    command = ["run", "--rm", "-T", "--no-deps", "-e", "AGENT_DEMO_ENROLL=0", "-e", "AGENT_CONTROL_URL="]
    for pair in env:
        command += ["-e", pair]
    proc = lib.compose(*command, "agent", *args, timeout=180)
    return proc.returncode, proc.stdout + proc.stderr


class PolicyStorage(unittest.TestCase):
    def test_policy_tables_enforce_tenant_isolation_in_the_database(self):
        found = rows("SELECT c.relname, c.relrowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'waf' AND c.relname LIKE 'policy\\_%' AND c.relkind = 'r' ORDER BY 1")
        self.assertEqual([name for name, _ in found], TABLES)
        self.assertEqual({flag for _, flag in found}, {"t"})
        policies = rows("SELECT tablename, qual, with_check FROM pg_policies WHERE schemaname = 'waf' AND tablename LIKE 'policy\\_%' ORDER BY 1")
        self.assertEqual([name for name, _, _ in policies], TABLES)
        for name, qual, check in policies:
            self.assertIn("current_org()", qual, name)
            self.assertIn("current_org()", check, name)

    def test_application_role_can_never_delete_or_own_published_versions(self):
        grants = rows("SELECT has_table_privilege('waf_app', 'waf.policy_versions', 'DELETE'), has_table_privilege('waf_app', 'waf.policy_versions', 'TRUNCATE'), has_table_privilege('waf_app', 'waf.policy_versions', 'INSERT'), (SELECT rolbypassrls FROM pg_roles WHERE rolname = 'waf_app'), (SELECT tableowner = 'waf_app' FROM pg_tables WHERE schemaname = 'waf' AND tablename = 'policy_versions')")
        self.assertEqual(grants, [["f", "f", "t", "f", "f"]])

    def test_versions_keep_one_serial_per_site(self):
        indexes = rows("SELECT indexdef FROM pg_indexes WHERE schemaname = 'waf' AND tablename = 'policy_versions'")
        self.assertTrue(any("UNIQUE" in item[0] and "(site_id, serial)" in item[0] for item in indexes), indexes)


class ManagedAgent(unittest.TestCase):
    def test_managed_agent_starts_without_a_bootstrap_package(self):
        code, text = agent("check", env=("AGENT_BOOTSTRAP=off",))
        self.assertEqual(code, 0, text[-300:])
        self.assertIn("policy will be fetched from the control plane", text)

    def test_managed_agent_refuses_to_start_without_a_local_origin(self):
        code, text = agent("serve", env=("AGENT_BOOTSTRAP=off",))
        self.assertEqual(code, 1, text[-300:])
        self.assertIn("AGENT_ORIGIN_URL", text)
        code, text = agent("serve", env=("AGENT_BOOTSTRAP=off", "AGENT_ORIGIN_URL=http://shop:8443"))
        self.assertEqual(code, 1, text[-300:])
        self.assertIn("AGENT_ORIGIN_URL", text)

    def test_lab_agent_exists_only_in_the_test_overlay(self):
        base = lib.sh(["docker", "compose", "--project-directory", str(ROOT), "--env-file", str(ROOT / "deploy" / "versions.env"), "--env-file", str(ROOT / ".env.example"), "-f", str(ROOT / "docker-compose.yml"), "config", "--services"])
        self.assertEqual(base.returncode, 0, base.stderr[-300:])
        self.assertNotIn("labagent", base.stdout.split())
        full = lib.compose("config", "--services")
        self.assertIn("labagent", full.stdout.split())
        hooks = [c for c in stack.containers() if any(pair == "AGENT_TEST_HOOKS=1" for pair in c["Config"]["Env"] or [])]
        self.assertEqual([stack.service_of(c) for c in hooks], ["labagent"])


class Documentation(unittest.TestCase):
    def test_policy_guide_covers_the_whole_pipeline(self):
        text = (ROOT / "docs" / "policy.md").read_text(encoding="utf-8")
        for phrase in ["Draft", "Preview", "Observation", "Approval", "Gradual rollout", "Rollback", "OpenAPI", "Plain-language draft assistant", "SIGNATURE_INVALID", "/products/{id}"]:
            self.assertIn(phrase, text)


if __name__ == "__main__":
    unittest.main()

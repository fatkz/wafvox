import hashlib
import json
import re
import unittest

import lib
import stack

ROOT = lib.ROOT
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
OWNERS = {"postgres": (70, 70), "redis": (999, 1000), "control": (65532, 65532), "shop": (65532, 65532), "migrate": (65532, 65532), "agent": (65532, 65532), "nginx": (101, 101), "apache": (82, 82), "adapter": (65532, 65532), "worker": (65532, 65532), "web": (65532, 65532), "tester": (0, 0), "_master": (0, 0), "public": (0, 0)}


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def secret_digests():
    return {item["sha256"] for item in stack.audit() if not item["dir"] and not item["path"].endswith(".crt")}


class Install(unittest.TestCase):
    def test_second_setup_keeps_secrets_and_identity(self):
        before = stack.audit()
        first = stack.psql("SELECT install_id FROM waf.installation")
        self.assertEqual(first.returncode, 0, first.stderr[-400:])
        self.assertRegex(first.stdout.strip(), UUID)
        authority = (ROOT / ".local" / "pki" / "ca.crt").read_bytes()
        again = lib.sh(["sh", "scripts/stack.sh", "up"], timeout=1200)
        self.assertEqual(again.returncode, 0, (again.stdout[-1500:] + again.stderr[-1500:]))
        self.assertEqual(stack.audit(), before)
        second = stack.psql("SELECT install_id FROM waf.installation")
        self.assertEqual(second.stdout.strip(), first.stdout.strip())
        self.assertEqual((ROOT / ".local" / "pki" / "ca.crt").read_bytes(), authority)
        versions = stack.psql("SELECT count(*), count(DISTINCT version) FROM waf.schema_migrations")
        self.assertEqual(versions.returncode, 0, versions.stderr[-400:])
        total, distinct = versions.stdout.strip().split("|")
        self.assertEqual(total, distinct)
        self.assertGreaterEqual(int(total), 1)

    def test_tampered_migration_record_stops_migration(self):
        original = stack.psql("SELECT checksum FROM waf.schema_migrations WHERE version = 1").stdout.strip()
        self.assertRegex(original, r"^[a-f0-9]{64}$")
        changed = stack.psql("UPDATE waf.schema_migrations SET checksum = repeat('0', 64) WHERE version = 1")
        self.assertEqual(changed.returncode, 0, changed.stderr[-400:])
        try:
            refused = lib.compose("--profile", "setup", "run", "--rm", "-T", "migrate")
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("applied migration has been modified", refused.stdout + refused.stderr)
        finally:
            restored = stack.psql("UPDATE waf.schema_migrations SET checksum = '" + original + "' WHERE version = 1")
        self.assertEqual(restored.returncode, 0, restored.stderr[-400:])
        accepted = lib.compose("--profile", "setup", "run", "--rm", "-T", "migrate")
        self.assertEqual(accepted.returncode, 0, accepted.stdout[-400:] + accepted.stderr[-400:])
        self.assertIn("applied in this run 0", accepted.stdout)

    def test_secret_files_are_restricted_to_their_service(self):
        records = stack.audit()
        self.assertGreater(len(records), 20)
        for item in records:
            path = item["path"]
            top = path.split("/")[0]
            if path == ".":
                self.assertEqual(item["mode"], "0711")
                continue
            self.assertIn(top, OWNERS, path)
            self.assertEqual((item["uid"], item["gid"]), OWNERS[top], path)
            if top == "public":
                self.assertEqual(item["mode"], "0555" if item["dir"] else "0444", path)
            elif item["dir"]:
                self.assertEqual(item["mode"], "0700" if top == "_master" else "0500", path)
            else:
                self.assertEqual(item["mode"], "0400", path)
        public = [item["path"] for item in records if item["path"].startswith("public/")]
        self.assertEqual(public, ["public/ca.crt"])

    def test_container_environments_carry_no_secret_values(self):
        secrets = secret_digests()
        self.assertGreater(len(secrets), 8)
        for container in stack.containers():
            name = stack.service_of(container)
            for pair in container["Config"]["Env"] or []:
                key, _, value = pair.partition("=")
                self.assertNotIn(digest(value), secrets, name + " " + key)
                self.assertNotRegex(key, r"(PASSWORD|SECRET|TOKEN|PRIVATE_KEY|API_KEY)$", name)
            arguments = (container["Config"].get("Cmd") or []) + (container["Config"].get("Entrypoint") or []) + (container.get("Args") or [])
            for value in arguments:
                self.assertNotIn(digest(value), secrets, name)

    def test_service_logs_carry_no_key_material(self):
        secrets = secret_digests()
        proc = lib.compose("logs", "--no-color", "--no-log-prefix")
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        text = proc.stdout + proc.stderr
        self.assertGreater(len(text), 100)
        self.assertNotIn("PRIVATE KEY", text)
        for token in set(re.split(r"[\s\"'=:,;|<>()\[\]{}]+", text)):
            if len(token) >= 20:
                self.assertNotIn(digest(token), secrets)

    def test_all_services_are_healthy(self):
        proc = lib.compose("ps", "-a", "--format", "json")
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        rows = [json.loads(line) for line in proc.stdout.splitlines() if line.startswith("{")]
        state = {row["Service"]: (row["State"], row.get("Health", "")) for row in rows}
        for service in ("postgres", "redis", "control", "shop"):
            self.assertEqual(state.get(service), ("running", "healthy"), service)

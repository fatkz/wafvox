import hashlib
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import lib

sys.path.insert(0, str(lib.ROOT / "tests" / "stage01" / "host"))

import stack

ROOT = lib.ROOT
EXPECTED = {"postgres.dump.enc", "valkey.rdb.enc", "volume-secrets.tar.enc", "volume-agentstate.tar.enc", "volume-agentstate2.tar.enc", "volume-workervault.tar.enc", "secrets.audit.enc"}


def healthy():
    states = {}
    for container in stack.containers():
        health = (container["State"].get("Health") or {}).get("Status", container["State"]["Status"])
        states[stack.service_of(container)] = health
    return states


class RealBackup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("gpg") is None:
            raise RuntimeError("INFRA-ERROR gpg is required for the backup drill")
        cls.work = Path(tempfile.mkdtemp(prefix="waf-backup-drill."))
        cls.passphrase = cls.work / "passphrase"
        cls.passphrase.write_text(secrets.token_urlsafe(32) + "\n", encoding="utf-8")
        cls.passphrase.chmod(0o600)
        cls.before = healthy()
        env = dict(os.environ, BACKUP_PASSPHRASE_FILE=str(cls.passphrase))
        cls.proc = subprocess.run(["sh", str(ROOT / "scripts" / "backup.sh"), "--output", str(cls.work / "out")], cwd=ROOT, env=env, capture_output=True, text=True, timeout=900)
        found = sorted((cls.work / "out").glob("*")) if (cls.work / "out").is_dir() else []
        cls.backup = found[0] if len(found) == 1 else None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work, ignore_errors=True)

    def test_backup_of_the_running_stack_completes_without_stopping_anything(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stdout[-600:] + self.proc.stderr[-600:])
        self.assertIsNotNone(self.backup)
        self.assertFalse(list((self.work / "out").glob("*.partial")))
        after = healthy()
        for service, state in self.before.items():
            self.assertEqual(after.get(service), state, service)

    def test_manifest_lists_every_part_with_matching_checksums(self):
        self.assertIsNotNone(self.backup, self.proc.stderr[-400:])
        lines = (self.backup / "MANIFEST").read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[0], "format 1")
        self.assertIn("encryption gpg", lines)
        migrations = [line for line in lines if line.startswith("note migrations ")]
        self.assertEqual(len(migrations), 1)
        self.assertGreaterEqual(int(migrations[0].split()[-1]), 12)
        listed = {}
        for line in lines:
            if line.startswith("file "):
                _, digest, size, name = line.split(" ", 3)
                listed[name] = (digest, int(size))
        self.assertEqual(set(listed), EXPECTED)
        self.assertEqual({path.name for path in self.backup.iterdir()}, EXPECTED | {"MANIFEST"})
        for name, (digest, size) in listed.items():
            data = (self.backup / name).read_bytes()
            self.assertEqual(len(data), size, name)
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest, name)
            self.assertGreater(size, 64, name)

    def test_no_part_is_readable_without_the_key_and_every_part_opens_with_it(self):
        self.assertIsNotNone(self.backup, self.proc.stderr[-400:])
        for name in sorted(EXPECTED):
            data = (self.backup / name).read_bytes()
            for marker in (b"PGDMP", b"REDIS0", b"BEGIN PRIVATE KEY", b"BEGIN CERTIFICATE", b"ustar"):
                self.assertNotIn(marker, data, name)
            self.assertEqual(oct((self.backup / name).stat().st_mode & 0o077), "0o0", name)
        home = self.work / "gnupg"
        home.mkdir(mode=0o700)
        opened = subprocess.run(["gpg", "--homedir", str(home), "--batch", "--quiet", "--no-tty", "--pinentry-mode", "loopback", "--passphrase-file", str(self.passphrase), "--decrypt", str(self.backup / "postgres.dump.enc")], capture_output=True, timeout=300)
        subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], capture_output=True, timeout=60)
        self.assertEqual(opened.returncode, 0, opened.stderr[-300:])
        self.assertTrue(opened.stdout.startswith(b"PGDMP"))
        wrong = self.work / "wrong"
        wrong.write_text("not the passphrase\n", encoding="utf-8")
        wrong.chmod(0o600)
        refused = subprocess.run(["gpg", "--homedir", str(home), "--batch", "--quiet", "--no-tty", "--pinentry-mode", "loopback", "--passphrase-file", str(wrong), "--decrypt", str(self.backup / "postgres.dump.enc")], capture_output=True, timeout=300)
        subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], capture_output=True, timeout=60)
        self.assertNotEqual(refused.returncode, 0)
        self.assertFalse(refused.stdout.startswith(b"PGDMP"))

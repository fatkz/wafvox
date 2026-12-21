import re
import tempfile
import unittest
from pathlib import Path

import lib
import scan

ROOT = lib.ROOT


def write(folder, rel, text):
    path = Path(folder) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return rel


class Secrets(unittest.TestCase):
    def test_scanner_detects_synthetic_secrets(self):
        with tempfile.TemporaryDirectory() as folder:
            files = [
                write(folder, "a.txt", "-----BEGIN " + "RSA PRIVATE KEY-----\n"),
                write(folder, "b.yml", "key: " + "AKIA" + "ABCDEFGHIJKLMNOP" + "\n"),
                write(folder, "c.go", 'const apiToken = "' + "q7Zx2LmP9vKc4TbN8wRy" + "5HdJ3sFg" + '"\n'),
                write(folder, "d.txt", "Authorization: " + "Bearer " + "abcDEF123456ghiJKL789012mnoPQR" + "\n"),
                write(folder, "conf/.env", "X=1\n"),
                write(folder, "tls/server.key", "x\n"),
            ]
            kinds = {(rel, kind) for rel, _, kind in scan.secret_findings(folder, files)}
        self.assertIn(("a.txt", "private-key"), kinds)
        self.assertIn(("b.yml", "aws-access-key"), kinds)
        self.assertIn(("c.go", "assigned-secret-value"), kinds)
        self.assertIn(("d.txt", "bearer"), kinds)
        self.assertIn(("conf/.env", "forbidden-file-name"), kinds)
        self.assertIn(("tls/server.key", "forbidden-file-name"), kinds)

    def test_scanner_accepts_references_and_placeholders(self):
        with tempfile.TemporaryDirectory() as folder:
            files = [
                write(folder, "a.json", '{"secret_ref": "agent://secret/custom-waf-demo", "Authorization": "Bearer [REDACTED]"}\n'),
                write(folder, "b.example", "CELERIS_API_KEY=\nSESSION_SECRET=\n"),
                write(folder, "c.go", 'session_ref := "' + "e5" * 32 + '"\n'),
            ]
            self.assertEqual(scan.secret_findings(folder, files), [])

    def test_repository_contains_no_secrets(self):
        findings = scan.secret_findings(ROOT, scan.repository_files(ROOT))
        self.assertEqual(findings, [])

    def test_env_example_keeps_secret_values_empty(self):
        text = (ROOT / ".env.example").read_text(encoding="utf-8")
        seen = 0
        for line in text.splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            seen += 1
            if re.search(r"(KEY|SECRET|TOKEN|PASSWORD|PASS)$", key.strip()):
                self.assertEqual(value.strip(), "", key)
        self.assertGreater(seen, 0)

    def test_local_state_is_ignored_by_git(self):
        for rel in (".gate-local/pass-00.json", ".local/secrets/session.key", "web/node_modules/x/index.js"):
            proc = lib.sh(["git", "check-ignore", "-q", rel])
            self.assertEqual(proc.returncode, 0, rel)

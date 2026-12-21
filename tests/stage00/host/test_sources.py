import hashlib
import sys
import unittest

import lib
import scan

ROOT = lib.ROOT
SPECIFICATION_BLOCKS = {
    "api/decision-v1.yaml": "c8e411a876ae7a9ed5323161fd8ff9addacdee5d8128115d9be8e791ec3ba76b",
    "connectors/providers.json": "305e0895dab43be4408f307f7c3c8f6ca66b5a5fc8f9855cab0485df81801fa1",
    "examples/custom-waf.json": "e72ef6b63cb334a96ecb28c7ba485466e100beb05bf5c626a4d020ff41db4c76",
    "examples/http-preview.json": "871c38b6bf1792959f3bb7159d0c3bd4e1d62234bb9b04a501e24468f265926f",
    "examples/restriction.json": "0b6b33a527f6faff22b08870352df201901c2939574676fa66971727d6af676e",
    "quality/README.md": "fc59e6cbf47bead054306e85762ad04029d938d5a14cacbd8ec7dcc93f8598f8",
    "quality/gate.py": "b25c0676f610b870549c2b434f8cdbc60eb0c4e760415be5f7650c6eef944b70",
    "quality/preview.py": "b46d8425704e0a16067e8adaf03d91132bf902ccee68a83b1d7e3e0565bcc7e3",
    "quality/selftest.py": "8a814d498411d378f4dfa1d1e155165d61730922f7298ea255c2766c5edb7bed",
    "quality/stages.json": "65c6b671953b7b3b53149540e0c4ddb26a41db8b3c103df627c67889fa21d8de",
    "quality/test_preview.py": "295f224b520cb382aa83c655019acd66daaf3b0900e6c4d526fc25fd7ab9fc32",
    "tests/fixtures/threshold-scenarios.json": "5c302d34e6821808dca4186c287fdbbac65fc06521c87262f38c769c4f74228a",
}
OWNER_CHANGES = {
    "api/decision-v1.yaml": ("93e2ba1779abe6487362cfcc4f2b0948f7dfe04e6dfc6e107e69ec4f22171145", ["K-157"]),
    "connectors/providers.json": ("7575fd4625d951107b2ffedcb6813274cbe0a029b33671b008d23d45a617703e", ["K-157"]),
    "examples/custom-waf.json": ("b57e83b17f0fbdb3732a2865f285347b35e93ec22bf644aa7fe92669a84022ba", ["K-157"]),
    "examples/http-preview.json": ("f23b1ddd7fad0d1176bd0d916133254455af9204d8bb93cbbaf1d57b24045b57", ["K-157"]),
    "quality/README.md": ("5e5cd01342b686a966e303f4a3f2df2481d24e776399eb5435f172b096dcb6f1", ["K-157"]),
    "quality/gate.py": ("a83f59dc094244955704c4e0345a87ad91914bf5f1e6bb1ce8bc96bfcf407150", ["K-082", "K-083", "K-157"]),
    "quality/preview.py": ("a5e4ce5d24f7564204749d12d2f8ca76bc94b0ea7907c19ad8379cec18279a2e", ["K-157"]),
    "quality/selftest.py": ("f70cfbebf7f730784dc6ef188bb26c10e89b30c8b2e3b9bf7ac15701577af112", ["K-082", "K-083", "K-157"]),
    "quality/stages.json": ("25c766a0376834bd3f77aecd1110946c370c1910d5703aa9eba090efe747ddff", ["K-157"]),
    "quality/test_preview.py": ("bdcd20d747cf4fed0917ed21d2480d34bb50ceb80c510d77d256619284c69d9d", ["K-157"]),
    "tests/fixtures/threshold-scenarios.json": ("8c505a0f376f8d0220b25bcab7fda065eccc02b970cfc9e9586a3ba773a2fd8b", ["K-157"]),
}

COMMENTED = {
    "a.go": "package a\n\n// remark\nfunc A() {}\n",
    "b.go": "package a\n\nfunc A() int { return 1 } /* remark */\n",
    "c.ts": "export const a = 1; // remark\n",
    "d.tsx": "export function A() {\n  /* remark */\n  return null;\n}\n",
    "e.py": "import os\n# remark\nprint(os.name)\n",
    "f.sh": "#!/bin/sh\n# remark\necho ok\n",
    "g.yml": "a: 1\n  # remark\nb: 2\n",
    "Makefile": "# remark\nall:\n\t@true\n",
    "deploy/docker/x.Dockerfile": "FROM scratch\n# remark\n",
    "h.sql": "-- remark\nSELECT 1;\n",
    "i.conf": "server {\n  # remark\n}\n",
    "j.css": "a { color: red; } /* remark */\n",
}
CLEAN = {
    "a.go": 'package a\n\nimport _ "embed"\n\n//go:embed x.txt\nvar X string\n\nconst U = "https://example.invalid/a"\nconst R = `// raw text`\n',
    "c.ts": 'export const u = "https://example.invalid//a";\nexport const t = `a // b`;\n',
    "e.py": '#!/usr/bin/env python3\nprint("# not")\n',
    "f.sh": '#!/bin/sh\necho "# not"\n',
    "g.yml": 'a: "#/components/schemas/X"\nb: 2\n',
    "deploy/docker/x.Dockerfile": "# syntax=docker/dockerfile:1\nFROM scratch\n",
    "h.sql": "SELECT '--' AS a;\n",
}


def block_hash(rel):
    text = (ROOT / rel).read_text(encoding="utf-8").rstrip("\n")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def decision_entries(text, numbers):
    entries = []
    for number in numbers:
        start = text.index("## " + number + " ")
        end = text.find("\n## ", start + 1)
        entries.append(text[start : end if end >= 0 else len(text)])
    return "\n".join(entries)


class Sources(unittest.TestCase):
    def test_comment_scanner_detects_each_language(self):
        for rel, text in COMMENTED.items():
            self.assertTrue(scan.comment_lines(rel, text), rel)

    def test_comment_scanner_accepts_directives_and_strings(self):
        for rel, text in CLEAN.items():
            self.assertEqual(scan.comment_lines(rel, text), [], rel)

    def test_repository_sources_have_no_comment_lines(self):
        findings = scan.comment_findings(ROOT, scan.repository_files(ROOT))
        self.assertEqual(findings, [])

    def test_reference_files_match_specification(self):
        self.assertLessEqual(set(OWNER_CHANGES), set(SPECIFICATION_BLOCKS))
        for rel, recorded in SPECIFICATION_BLOCKS.items():
            actual = block_hash(rel)
            if rel in OWNER_CHANGES:
                approved, numbers = OWNER_CHANGES[rel]
                self.assertNotEqual(actual, recorded, rel + " is listed as changed by the owner")
                self.assertEqual(hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(), approved, rel + " differs from the version the owner approved in docs/decisions.md " + ", ".join(numbers))
                continue
            self.assertEqual(actual, recorded, rel + " differs from its block in the original specification")

    def test_owner_changes_are_recorded_as_decisions(self):
        text = (ROOT / "docs" / "decisions.md").read_text(encoding="utf-8")
        for rel, (_, numbers) in OWNER_CHANGES.items():
            self.assertIn(rel, decision_entries(text, numbers), rel + " is not named in " + ", ".join(numbers))

    def test_gate_selftest_passes(self):
        proc = lib.sh([sys.executable, "quality/selftest.py"], timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertRegex(proc.stderr, r"Ran 14 tests")

    def test_connector_preview_examples_pass(self):
        proc = lib.sh([sys.executable, "test_preview.py"], cwd=ROOT / "quality", timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertRegex(proc.stderr, r"Ran 16 tests")

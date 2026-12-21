import json
import re
import unittest

import lib
import licenses

ROOT = lib.ROOT


class Licenses(unittest.TestCase):
    def test_policy_evaluates_expressions(self):
        self.assertTrue(licenses.allowed("MIT"))
        self.assertTrue(licenses.allowed("(MIT OR GPL-3.0-only)"))
        self.assertTrue(licenses.allowed("MIT AND ISC"))
        self.assertFalse(licenses.allowed("GPL-3.0-only"))
        self.assertFalse(licenses.allowed("MIT AND AGPL-3.0-only"))
        self.assertFalse(licenses.allowed("UNKNOWN"))
        self.assertFalse(licenses.allowed(""))
        self.assertFalse(licenses.allowed("SSPL-1.0"))
        self.assertFalse(licenses.allowed("LGPL-3.0-or-later", "some-package"))
        self.assertTrue(licenses.allowed("LGPL-3.0-or-later", "@img/sharp-libvips-linuxmusl-arm64"))

    def test_go_module_licenses_are_compatible(self):
        proc = lib.tool("gotools", "go", "run", "./tools/licenses")
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        entries = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        seen = {item["module"] for item in entries}
        required = set(re.findall(r"^(?:require\s+|\s+)(\S+) v\S+$", (ROOT / "go.mod").read_text(encoding="utf-8"), re.MULTILINE))
        self.assertTrue(required)
        self.assertTrue(required.issubset(seen), sorted(required - seen))
        rejected = [item for item in entries if not licenses.allowed(item["license"], item["module"])]
        self.assertEqual(rejected, [])

    def test_npm_package_licenses_are_compatible(self):
        proc = lib.tool("webtools", "node", "scripts/licenses.mjs")
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        entries = json.loads(proc.stdout)
        self.assertGreater(len(entries), 100)
        rejected = [item for item in entries if not licenses.allowed(item["license"], item["name"])]
        self.assertEqual(rejected, [])

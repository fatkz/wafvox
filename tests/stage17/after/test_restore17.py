import json
import subprocess
import sys
import unittest

import lib

ROOT = lib.ROOT


class After(unittest.TestCase):
    def test_1_development_installation_and_image_names_are_restored(self):
        try:
            proc = lib.sh(["sh", "scripts/drill.sh", "restore"], timeout=3600)
        except subprocess.TimeoutExpired:
            raise RuntimeError(lib.INFRA_MARKER + " the restore step did not finish within 3600 seconds")
        text = proc.stdout[-2000:] + "\n" + proc.stderr[-3000:]
        if proc.returncode != 0 and lib.INFRA_MARKER in text:
            raise RuntimeError(text)
        self.assertEqual(proc.returncode, 0, text)
        self.assertIn("the development images are unchanged", proc.stdout)
        self.assertFalse((ROOT / ".local" / "drill" / "state" / "parked").exists())

    def test_2_evidence_list_names_what_exists_and_what_is_missing(self):
        proc = lib.sh([sys.executable, "tools/qa/evidence.py"], timeout=600)
        self.assertEqual(proc.returncode, 0, proc.stdout[-1500:] + proc.stderr[-1500:])
        data = json.loads((ROOT / "reports" / "evidence.json").read_text(encoding="utf-8"))
        text = (ROOT / "reports" / "evidence.md").read_text(encoding="utf-8")
        expected = [item["id"] for item in json.loads((ROOT / "quality" / "stages.json").read_text(encoding="utf-8"))]
        self.assertEqual([stage["id"] for stage in data["stages"]], expected)
        self.assertIn("## Missing evidence", text)
        self.assertIsInstance(data["missing"], list)
        for item in data["missing"]:
            self.assertIn("MISSING " + item["stage"] + " " + item["kind"], text)
        drill = {item["step"]: item["status"] for item in data["drill"]}
        self.assertEqual(drill, {"clean": "passed", "old": "passed", "upgrade": "passed", "rollback": "passed", "remove": "passed"})
        self.assertTrue(data["resources"]["limits"], "the rendered Compose configuration was not read, the resource profile is empty")
        services = {row["service"] for row in data["resources"]["limits"]}
        for name in ("control", "agent", "postgres", "redis"):
            self.assertIn(name, services)

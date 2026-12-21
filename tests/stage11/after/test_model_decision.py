import gzip
import json
import os
import shutil
import unittest

import lib

ROOT = lib.ROOT
RUN = "model-selfcheck"
SAMPLES = 300


def inspect_env(service):
    listed = lib.compose("ps", "-q", service)
    container = listed.stdout.strip().splitlines()
    if listed.returncode != 0 or not container:
        raise RuntimeError(lib.INFRA_MARKER + " container of " + service + " was not found " + listed.stderr[-300:])
    proc = lib.sh(["docker", "inspect", "-f", "{{json .Config.Env}}", container[0]])
    if proc.returncode != 0:
        raise RuntimeError(lib.INFRA_MARKER + " container of " + service + " could not be inspected " + proc.stderr[-300:])
    return dict(item.split("=", 1) for item in json.loads(proc.stdout) if "=" in item)


class ModelDecision(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = ROOT / "reports" / "modelrun" / RUN
        shutil.rmtree(cls.directory, ignore_errors=True)
        env = dict(os.environ, MODELRUN_ID=RUN, MODELRUN_PROVIDER="local", MODELRUN_LIMIT=str(SAMPLES), MODELRUN_RATE="420")
        cls.proc = lib.sh(["sh", str(ROOT / "scripts" / "modelrun.sh")], timeout=1200, env=env)
        path = cls.directory / "manifest.json"
        cls.manifest = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
        cls.rows = []
        raw = cls.directory / "samples.jsonl.gz"
        if raw.exists():
            with gzip.open(raw, "rt", encoding="utf-8") as handle:
                cls.rows = [json.loads(line) for line in handle]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.directory, ignore_errors=True)
        parent = cls.directory.parent
        if parent.exists() and not any(parent.iterdir()):
            parent.rmdir()

    def result(self):
        if self.manifest is None:
            self.fail("the run wrote no result: " + (self.proc.stdout + self.proc.stderr)[-1500:])
        return self.manifest

    def test_every_labelled_request_is_answered_through_the_agent(self):
        manifest = self.result()
        self.assertEqual(self.proc.returncode, 0, (self.proc.stdout + self.proc.stderr)[-1500:])
        self.assertTrue(manifest["complete"], manifest.get("aborted"))
        self.assertEqual(manifest["requests"]["sent"], SAMPLES)
        self.assertEqual(manifest["requests"]["answered"], SAMPLES)
        self.assertEqual(manifest["requests"]["errors"], 0)
        self.assertEqual(len(self.rows), SAMPLES)

    def test_the_agent_asks_the_model_for_every_request_with_a_reviewed_field(self):
        manifest = self.result()
        model = manifest["model"]
        self.assertEqual(manifest["mode"], "enforce")
        self.assertEqual(manifest["scope"], "all")
        self.assertEqual(manifest["threshold"], 0.8)
        self.assertEqual(manifest["provider"], "local")
        self.assertGreater(model["scored"], SAMPLES * 9 // 10)
        self.assertEqual(model["unavailable"], 0)
        self.assertEqual(model["requests_asked"] + model["not_asked"], SAMPLES)
        self.assertEqual(model["fields_asked"], model["requests_asked"])
        self.assertGreaterEqual(model["calls"], model["requests_asked"])
        self.assertEqual(model["partly_judged"], 0)
        self.assertEqual(model["cost_usd"], 0)
        waited = [row["wait_ms"] for row in self.rows if row["asked"]]
        self.assertEqual(len(waited), model["requests_asked"])
        self.assertTrue(all(value is not None and value >= 0 for value in waited))

    def test_labelled_attacks_are_refused_and_normal_requests_are_served(self):
        manifest = self.result()
        security, legitimate = manifest["security"], manifest["legitimate"]
        self.assertGreater(security["total"], 0)
        self.assertGreater(security["judged"], 0)
        self.assertEqual(security["refused"], security["total"])
        self.assertGreater(legitimate["total"], SAMPLES // 2)
        self.assertEqual(legitimate["refused"], 0)
        self.assertEqual(manifest["served"]["fn"], 0)
        self.assertEqual(manifest["served"]["fp"], 0)

    def test_a_locally_refused_request_keeps_its_local_reason(self):
        self.result()
        refused = [row for row in self.rows if row["refused"]]
        self.assertTrue(refused)
        for row in refused:
            if row["rules_refused"]:
                self.assertNotEqual(row["reason"], "MODEL_CONTRADICTION", row["id"])
                self.assertFalse(row["by_model"], row["id"])
            else:
                self.assertEqual(row["reason"], "MODEL_CONTRADICTION", row["id"])
                self.assertFalse(row["unjudged"], row["id"])
                self.assertGreaterEqual(row["score"], 0.8, row["id"])

    def test_the_model_refuses_a_request_the_local_rules_let_through(self):
        manifest = self.result()
        probes = {item["name"]: item for item in manifest["probes"]}
        self.assertEqual(len(probes), 7)
        flagged = probes["program file name in the search text"]
        self.assertEqual(flagged["status"], 403, flagged)
        self.assertEqual(flagged["reason"], "MODEL_CONTRADICTION")
        self.assertTrue(flagged["by_model"])
        self.assertFalse(flagged["rules_refused"])
        self.assertEqual(flagged["field"], "query.q")
        self.assertGreaterEqual(flagged["score"], 0.8)
        for name in ("ordinary product search", "ordinary delivery note", "ordinary contact message"):
            self.assertIn(probes[name]["status"], (200, 201), name)
            self.assertFalse(probes[name]["refused"], name)
            self.assertEqual(probes[name]["state"], "scored", name)
            self.assertLess(probes[name]["score"], 0.8, name)

    def test_result_files_carry_no_request_text(self):
        self.result()
        for row in self.rows:
            self.assertNotIn("text", row)
            self.assertNotIn("record", row)
        self.assertFalse((self.directory / "harness.log").exists())

    def test_the_stack_is_back_to_normal_afterwards(self):
        self.result()
        agent = inspect_env("labagent")
        self.assertNotIn("AGENT_MODEL_DECISION", agent)
        control = inspect_env("control")
        self.assertEqual(control.get("CELERIS_KEY_FILE"), "/run/secrets/waf/test/celeris_api_key")
        self.assertNotIn("CONTROL_AI_RATE_SHARE", control)
        running = lib.compose("ps", "--status", "running", "--services").stdout.split()
        for service in ("aisim", "control", "labagent"):
            self.assertIn(service, running)


if __name__ == "__main__":
    unittest.main()

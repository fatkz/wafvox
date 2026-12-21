import gzip
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree

import lib

sys.path.insert(0, str(lib.ROOT / "tools" / "modelrun"))
sys.path.insert(0, str(lib.ROOT / "tools" / "qa"))

import dashboard
import report

MARKER = "MODELRUN "
MINUTE_ONE = "2026-12-20T13:00:"
MINUTE_TWO = "2026-12-20T13:01:"


def decision(state, score=0.0, asked=1, klass="", blocked=False):
    out = {"mode": "enforce", "scope": "all", "asked": asked, "state": state, "score": score, "field": "query.q", "threshold": 0.8, "would_block": score >= 0.8, "blocked": blocked, "wait_ns": 200_000_000}
    if klass:
        out["class"] = klass
    return out


def sample(n, label, group, at, action, reason, model=None, attempt=1, error="", text="/search?q=kettle"):
    item = {"kind": "sample", "n": n, "id": f"s{n}", "label": label, "group": group, "class": "xss" if label == "violation" else "search_plain", "carrier": "search", "at": at, "ms": 210.0, "attempt": attempt, "text": text}
    if error:
        item["status"], item["error"] = 0, error
        return item
    record = {"action": action, "origin": "policy" if action == "allow" else "security", "reason_code": reason, "field": "query.q"}
    if model is not None:
        record["model_decision"] = model
    item["status"], item["record"] = (200 if action == "allow" else 403), record
    return item


def lines(aborted="", with_end=True, provider="celeris"):
    rows = [
        sample(0, "legitimate", "", MINUTE_ONE + "01Z", "allow", "POLICY_OK", decision("scored", 0.05)),
        sample(1, "legitimate", "", MINUTE_ONE + "02.5Z", "block", "MODEL_CONTRADICTION", decision("scored", 0.85, blocked=True), text="/search?q=" + "x" * 400),
        sample(2, "violation", "security", MINUTE_ONE + "03Z", "block", "WAF_ATTACK", decision("scored", 0.97)),
        sample(3, "violation", "security", MINUTE_ONE + "04Z", "block", "MODEL_CONTRADICTION", decision("scored", 0.91, blocked=True)),
        sample(4, "violation", "security", MINUTE_ONE + "05Z", "allow", "POLICY_OK", decision("scored", 0.30)),
        sample(5, "violation", "validation", MINUTE_ONE + "06Z", "block", "PAGE_RANGE"),
        sample(6, "legitimate", "", MINUTE_ONE + "07Z", "allow", "POLICY_OK", decision("unavailable", klass="provider")),
        sample(7, "violation", "security", MINUTE_ONE + "08Z", "", "", error="no answer"),
        sample(6, "legitimate", "", MINUTE_TWO + "01Z", "allow", "POLICY_OK", decision("scored", 0.02), attempt=2),
        sample(7, "violation", "security", MINUTE_TWO + "02Z", "block", "WAF_ATTACK", decision("scored", 0.99), attempt=2),
    ]
    start = {"kind": "start", "at": MINUTE_ONE + "00Z", "split": "check", "seed": 7, "digest": "abc", "samples": 8, "rate_per_minute": 1320, "workers": 4, "provider": provider, "policy_version": "rev-1", "site": "lab.example.com", "shuffle": 1, "status_before": {"spent": "0.000100000"}}
    end = {"kind": "end", "at": MINUTE_TWO + "05Z", "sent": 10, "failed": 2, "restricted": 0, "seconds": 65.0, "aborted": aborted, "retried": 2, "status_after": {"spent": "0.000109000", "connection": "ready", "cap": "2.000000000"}, "agent_metrics": []}
    out = ["=== RUN   TestLabelledSetThroughTheModel", MARKER + json.dumps(start)]
    out += [MARKER + json.dumps(row) for row in rows]
    if with_end:
        out.append(MARKER + json.dumps(end))
    out.append("PASS")
    return "\n".join(out) + "\n"


class Report(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.run_dir = self.root / "reports" / "modelrun" / "model-unit"
        self.run_dir.mkdir(parents=True)

    def build(self, **options):
        (self.run_dir / "harness.log").write_text(lines(**options), encoding="utf-8")
        code = report.main(["report.py", str(self.run_dir)])
        return code, json.loads((self.run_dir / "manifest.json").read_text(encoding="utf-8"))

    def test_counts_follow_the_last_attempt_of_every_sample(self):
        code, manifest = self.build()
        self.assertEqual(code, 0)
        self.assertTrue(manifest["complete"])
        requests = manifest["requests"]
        self.assertEqual((requests["sent"], requests["answered"], requests["errors"], requests["sent_again"]), (8, 8, 0, 2))
        self.assertEqual((requests["legitimate"], requests["security"], requests["validation"]), (3, 4, 1))
        model = manifest["model"]
        self.assertEqual((model["requests_asked"], model["fields_asked"], model["scored"], model["unavailable"], model["not_asked"]), (7, 7, 7, 0, 1))
        self.assertEqual(model["first_attempt_without_score"], {"provider": 1, "no answer or no record": 1})
        self.assertEqual(model["first_attempt_outcome"], {"served": 1})

    def test_rules_model_and_served_results_are_separated(self):
        _, manifest = self.build()
        pick = lambda name: tuple(manifest[name][key] for key in ("tp", "fn", "fp", "tn"))
        self.assertEqual(pick("rules"), (3, 2, 0, 3))
        self.assertEqual(pick("model_alone"), (3, 1, 1, 2))
        self.assertEqual(pick("served"), (4, 1, 1, 2))
        security = manifest["security"]
        self.assertEqual((security["both"], security["only_model"], security["only_rules"], security["neither"], security["not_judged"]), (2, 1, 0, 1, 0))
        legitimate = manifest["legitimate"]
        self.assertEqual((legitimate["refused"], legitimate["refused_by_model"], legitimate["rules_refused"], legitimate["flagged"]), (1, 1, 0, 1))
        self.assertEqual((manifest["validation"]["rules_caught"], manifest["validation"]["judged"]), (1, 0))

    def test_other_score_limits_are_computed_from_the_scores(self):
        _, manifest = self.build()
        curve = {entry["threshold"]: entry for entry in manifest["curve"]}
        self.assertEqual((curve[0.95]["tp"], curve[0.95]["fn"], curve[0.95]["fp"]), (2, 2, 0))
        self.assertEqual((curve[0.5]["tp"], curve[0.5]["fn"], curve[0.5]["fp"]), (3, 1, 1))
        bands = {(band["from"], band["to"]): (band["violations"], band["legitimate"]) for band in manifest["bands"]}
        self.assertEqual(bands[(0.9, 1.0)], (3, 0))
        self.assertEqual(bands[(0.8, 0.9)], (0, 1))
        self.assertEqual(bands[(0.0, 0.1)], (0, 2))

    def test_calls_per_minute_and_cost_come_from_the_run(self):
        _, manifest = self.build()
        model = manifest["model"]
        self.assertEqual(model["per_minute"], [5, 2])
        self.assertEqual(model["peak_per_minute"], 5)
        self.assertAlmostEqual(model["cost_usd"], 0.000009, places=9)
        self.assertEqual(model["wait_ms"]["p50"], 200.0)

    def test_result_files_keep_scores_but_no_request_text(self):
        _, manifest = self.build()
        self.assertFalse((self.run_dir / "harness.log").exists())
        with gzip.open(self.run_dir / "samples.jsonl.gz", "rt", encoding="utf-8") as handle:
            rows = [json.loads(line) for line in handle]
        self.assertEqual([row["n"] for row in rows], list(range(8)))
        self.assertTrue(all("text" not in row and "record" not in row for row in rows))
        self.assertEqual(rows[1]["score"], 0.85)
        flagged = manifest["examples"]["model_flagged_legitimate"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(len(flagged[0]["text"]), 240)

    def test_a_refusal_for_a_value_that_was_not_judged_in_full_is_counted_apart(self):
        partial = decision("scored", 0.10)
        partial["partial"], partial["asked"], partial["fields"], partial["masked"] = True, 3, 1, 1
        extra = sample(8, "legitimate", "", MINUTE_TWO + "03Z", "block", "MODEL_UNJUDGED", partial)
        text = lines().replace("PASS\n", MARKER + json.dumps(extra) + "\nPASS\n")
        (self.run_dir / "harness.log").write_text(text, encoding="utf-8")
        report.main(["report.py", str(self.run_dir)])
        manifest = json.loads((self.run_dir / "manifest.json").read_text(encoding="utf-8"))
        legitimate = manifest["legitimate"]
        self.assertEqual((legitimate["refused"], legitimate["refused_by_model"], legitimate["refused_unjudged"], legitimate["rules_refused"], legitimate["flagged"]), (2, 2, 1, 0, 1))
        model = manifest["model"]
        self.assertEqual((model["calls"], model["fields_asked"], model["partly_judged"], model["with_masked_values"]), (10, 8, 1, 1))
        self.assertEqual(manifest["served"]["fp"], 2)
        self.assertEqual(manifest["model_alone"]["fp"], 1)

    def test_the_result_can_be_computed_again_from_the_per_request_file(self):
        _, first = self.build()
        code = report.main(["report.py", "--rebuild", str(self.run_dir)])
        again = json.loads((self.run_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(code, 0)
        self.assertEqual(again["rebuilt_from"], "samples.jsonl.gz")
        for key in ("requests", "rules", "model_alone", "served", "combined", "security", "validation", "legitimate", "classes", "curve", "bands", "examples", "probes", "threshold", "mode", "scope", "complete"):
            self.assertEqual(again[key], first[key], key)
        for key in ("requests_asked", "calls", "fields_asked", "scored", "unavailable", "not_asked", "per_minute", "wait_ms", "cost_usd", "first_attempt_without_score", "first_attempt_outcome"):
            self.assertEqual(again["model"][key], first["model"][key], key)
        self.assertFalse((self.run_dir / "harness.log").exists())

    def test_a_request_the_model_was_not_asked_about_is_not_counted_as_having_no_field(self):
        held = decision("refused", asked=0, klass="PROVIDER_UNAVAILABLE")
        extra = sample(8, "legitimate", "", MINUTE_TWO + "03Z", "allow", "POLICY_OK", held)
        text = lines().replace("PASS\n", MARKER + json.dumps(extra) + "\nPASS\n")
        (self.run_dir / "harness.log").write_text(text, encoding="utf-8")
        report.main(["report.py", str(self.run_dir)])
        model = json.loads((self.run_dir / "manifest.json").read_text(encoding="utf-8"))["model"]
        self.assertEqual((model["requests_asked"], model["scored"], model["unavailable"], model["not_asked"]), (8, 7, 1, 1))
        self.assertEqual(model["unavailable_by_class"], {"PROVIDER_UNAVAILABLE": 1})

    def test_a_stopped_or_unfinished_run_is_not_complete(self):
        code, manifest = self.build(aborted="the client was put under an automatic restriction")
        self.assertEqual(code, 1)
        self.assertFalse(manifest["complete"])
        code, manifest = self.build(with_end=False)
        self.assertEqual(code, 1)
        self.assertFalse(manifest["complete"])

    def test_the_page_shows_only_a_complete_run_with_the_real_provider(self):
        self.build(provider="local")
        page, _ = dashboard.build(self.root)
        self.assertNotIn("requests judged by the real", page)
        self.build(aborted="stopped")
        page, _ = dashboard.build(self.root)
        self.assertNotIn("requests judged by the real", page)
        self.build()
        page, sources = dashboard.build(self.root)
        self.assertIn("requests judged by the real celeris-1.1-decision", page)
        self.assertIn("reports/modelrun/model-unit/manifest.json", sources)
        self.assertIn("2 requests got no score on the first attempt", page)
        self.assertIn("labelled attacks refused by rules and model together", page)
        self.assertNotIn("<script", page)
        self.assertNotIn('src="http', page)

    def evaluation(self):
        run = {
            "name": "eval-test-detailed", "source": "real-api", "kind": "eval-decision", "model": "celeris-1.1-decision", "success": 10, "failure": 0,
            "classification": {"scored": 10, "threshold": 0.4, "precision": 0.8, "recall": 0.8, "f1": 0.8, "false_positive_rate": 0.2, "auc": 0.9, "confusion": {"tp": 4, "fp": 1, "tn": 4, "fn": 1}},
        }
        path = self.root / "benchmarks" / "results.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"generated_at": "2026-12-17T00:00:00Z", "note": "", "budget": {"models": {}}, "runs": [run]}), encoding="utf-8")

    def test_the_model_alone_is_shown_with_what_it_caught_and_what_it_flagged_wrongly(self):
        self.evaluation()
        page, _ = dashboard.build(self.root)
        self.assertIn("Model alone: contradicting values caught on the test split", page)
        self.assertIn("Model alone: valid values flagged on the test split", page)
        self.assertIn("4 of 5 (80.0%)", page)
        self.assertIn("1 of 5 (20.0%)", page)

    def test_selected_charts_are_also_standalone_pictures(self):
        self.build(provider="local")
        page, _ = dashboard.build(self.root)
        self.assertNotIn("attacks-caught", dashboard.figures(page))
        self.build()
        self.evaluation()
        page, _ = dashboard.build(self.root)
        pictures = dashboard.figures(page)
        for expected in ("attacks-caught", "model-scores", "model-alone-caught", "model-alone-flagged"):
            self.assertIn(expected, pictures)
        self.assertNotIn("normal-requests-refused", pictures)
        for name, picture in pictures.items():
            root = ElementTree.fromstring(picture)
            self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg", name)
            self.assertGreater(float(root.get("width")), 0, name)
            self.assertGreater(float(root.get("height")), 0, name)
            self.assertIn('fill="#ffffff"', picture, name)
            self.assertNotIn("inherit", picture, name)
            self.assertNotIn("<script", picture, name)
            self.assertNotIn("href", picture, name)
        self.assertIn("Labelled attacks caught", pictures["attacks-caught"])
        self.assertIn("4 of 5 (80.0%)", pictures["model-alone-caught"])

    def load_steps(self):
        performance = self.root / "reports" / "performance"
        performance.mkdir(parents=True, exist_ok=True)
        for rate, achieved, status in ((1000, 999.6, "PASS"), (2000, 1712.4, "FAIL")):
            record = {"status": status, "runs": [{"name": "agent-inline", "rate": rate, "achieved_rps": achieved}], "agent": {"overhead": {}}, "environment": {"note": ""}}
            (performance / f"local-20261201T000000Z-{rate}.json").write_text(json.dumps(record), encoding="utf-8")

    def test_the_readme_pictures_are_column_cards_of_the_same_figures(self):
        self.build()
        self.evaluation()
        self.load_steps()
        pictures = dashboard.readme_figures(self.root)
        self.assertEqual(sorted(pictures), ["readme-attacks-caught", "readme-load-steps", "readme-model-caught", "readme-model-flagged"])
        for name, picture in pictures.items():
            root = ElementTree.fromstring(picture)
            self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg", name)
            self.assertEqual((root.get("width"), root.get("height")), ("720", "380"), name)
            self.assertIn('fill="#ffffff"', picture, name)
            self.assertNotIn("<script", picture, name)
            self.assertNotIn("href", picture, name)
        self.assertIn("Labelled attacks caught", pictures["readme-attacks-caught"])
        self.assertIn("celeris-1.1-decision", pictures["readme-attacks-caught"])
        self.assertIn("80.0%", pictures["readme-model-caught"])
        self.assertIn("4 of 5", pictures["readme-model-caught"])
        self.assertIn("20.0%", pictures["readme-model-flagged"])
        self.assertIn("1 of 5", pictures["readme-model-flagged"])
        self.assertIn("1,712", pictures["readme-load-steps"])
        self.assertIn("FAIL", pictures["readme-load-steps"])
        out = self.root / "reports" / "dashboard" / "index.html"
        self.assertEqual(dashboard.main(["--root", str(self.root), "--out", str(out)]), 0)
        for name, picture in pictures.items():
            self.assertEqual((out.parent / "charts" / f"{name}.svg").read_text(encoding="utf-8"), picture, name)

    def test_the_command_writes_the_pictures_beside_the_page_and_drops_stale_ones(self):
        self.build()
        out = self.root / "reports" / "dashboard" / "index.html"
        stale = out.parent / "charts" / "stale.svg"
        stale.parent.mkdir(parents=True)
        stale.write_text("<svg/>", encoding="utf-8")
        self.assertEqual(dashboard.main(["--root", str(self.root), "--out", str(out)]), 0)
        written = out.parent / "charts" / "attacks-caught.svg"
        self.assertTrue(written.exists())
        self.assertEqual(written.read_text(encoding="utf-8"), dashboard.figures(out.read_text(encoding="utf-8"))["attacks-caught"])
        self.assertFalse(stale.exists())


if __name__ == "__main__":
    unittest.main()

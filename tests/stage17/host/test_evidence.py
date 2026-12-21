import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import lib

ROOT = lib.ROOT
TOOL = ROOT / "tools" / "qa" / "evidence.py"
STAGES = [{"id": "%02d" % number, "name": "stage", "build": "", "verify": ""} for number in range(18)]
PASSING = '<?xml version="1.0"?><testsuites tests="3" failures="0" errors="0" skipped="0"><testsuite name="a" tests="3"><testcase classname="a" name="one"/><testcase classname="a" name="two"/><testcase classname="a" name="three"/></testsuite></testsuites>'
FAILING = '<?xml version="1.0"?><testsuites><testsuite name="a" tests="4"><testcase classname="a" name="one"/><testcase classname="a" name="two"><failure message="expectation not met">detail</failure></testcase><testcase classname="a" name="three"><error message="infrastructure error">detail</error></testcase><testcase classname="a" name="four"><skipped message="later"/></testcase></testsuite></testsuites>'
EMPTY = '<?xml version="1.0"?><testsuites tests="0"></testsuites>'
INFLATED = '<?xml version="1.0"?><testsuites tests="900" failures="0"><testsuite name="a" tests="900"><testcase classname="a" name="one"/></testsuite></testsuites>'
CONFIG = {
    "name": "wafdemo",
    "services": {
        "control": {"image": "local/waf-control:dev", "deploy": {"resources": {"limits": {"cpus": "1.5", "memory": "536870912"}}}},
        "agent": {"image": "local/waf-agent:dev", "mem_limit": "268435456", "cpus": 0.75},
        "postgres": {"image": "postgres:18"},
    },
}
STATS = "\n".join(
    json.dumps(row)
    for row in (
        {"Name": "wafdemo-control-1", "CPUPerc": "1.25%", "MemUsage": "61.5MiB / 512MiB", "MemPerc": "12.01%"},
        {"Name": "wafdemo-agent-1", "CPUPerc": "0.40%", "MemUsage": "48MiB / 256MiB", "MemPerc": "18.75%"},
        {"Name": "othershop-web-1", "CPUPerc": "77.77%", "MemUsage": "999MiB / 1GiB", "MemPerc": "97.56%"},
    )
)


def load():
    if not TOOL.is_file():
        raise AssertionError("tools/qa/evidence.py does not exist")
    sys.path.insert(0, str(TOOL.parent))
    import evidence

    return evidence


class Tree:
    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="waf-evidence-test-"))
        self.put("quality/stages.json", json.dumps(STAGES))

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def put(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, bytes):
            path.write_bytes(text)
        else:
            path.write_text(text, encoding="utf-8")
        return path

    def complete(self):
        for stage in STAGES:
            self.put("reports/junit/stage-" + stage["id"] + ".xml", PASSING)
            self.put(".gate-local/pass-" + stage["id"] + ".json", json.dumps({"at": "2026-12-18T10:00:00+00:00", "stage": stage["id"], "rc": 0, "tests": ["a::one", "a::two", "a::three"], "failed": []}))
        self.put("reports/screenshots/panel-390.png", b"\x89PNG fixture")
        self.put("reports/performance/local-250-20261217T220234Z.json", json.dumps({"profile": "local-250", "status": "PASS", "runs": []}))
        self.put("reports/drill/clean.json", json.dumps({"step": "clean", "status": "passed", "finished_at": "2026-12-18T10:00:00Z"}))
        self.put("reports/drill/old.json", json.dumps({"step": "old", "status": "passed", "finished_at": "2026-12-18T10:05:00Z"}))
        self.put("reports/drill/upgrade.json", json.dumps({"step": "upgrade", "status": "passed", "finished_at": "2026-12-18T10:10:00Z"}))
        self.put("reports/drill/rollback.json", json.dumps({"step": "rollback", "status": "passed", "finished_at": "2026-12-18T10:20:00Z"}))
        self.put("reports/drill/remove.json", json.dumps({"step": "remove", "status": "passed", "finished_at": "2026-12-18T10:25:00Z"}))
        config = self.put("fixtures/config.json", json.dumps(CONFIG))
        stats = self.put("fixtures/stats.jsonl", STATS)
        return config, stats


class Evidence(unittest.TestCase):
    def setUp(self):
        self.evidence = load()
        self.tree = Tree()
        self.addCleanup(self.tree.close)

    def collect(self, **options):
        return self.evidence.collect(self.tree.root, **options)

    def test_a_complete_tree_lists_every_stage_and_nothing_missing(self):
        _, stats = self.tree.complete()
        limited = json.loads(json.dumps(CONFIG))
        limited["services"]["postgres"]["deploy"] = {"resources": {"limits": {"cpus": "2", "memory": "1073741824"}}}
        config = self.tree.put("fixtures/limited.json", json.dumps(limited))
        report = self.collect(compose_config=config, stats=stats)
        self.assertEqual([stage["id"] for stage in report["stages"]], [stage["id"] for stage in STAGES])
        for stage in report["stages"]:
            self.assertEqual(len(stage["junit"]), 1, stage["id"])
            found = stage["junit"][0]
            self.assertEqual((found["tests"], found["failures"], found["errors"], found["skipped"]), (3, 0, 0, 0), stage["id"])
            self.assertEqual(found["path"], "reports/junit/stage-" + stage["id"] + ".xml")
            self.assertEqual(stage["gate"]["pass"]["tests"], 3, stage["id"])
        self.assertEqual(report["missing"], [], report["missing"])
        self.assertEqual(report["screenshots"]["count"], 1)
        self.assertEqual(report["measurements"][0]["status"], "PASS")
        self.assertEqual(report["measurements"][0]["profile"], "local-250")

    def test_an_empty_tree_reports_every_requirement_as_missing(self):
        report = self.collect(docker=False)
        kinds = {(item["stage"], item["kind"]) for item in report["missing"]}
        for stage in STAGES:
            self.assertIn((stage["id"], "junit"), kinds)
            self.assertIn((stage["id"], "gate-pass"), kinds)
        self.assertIn(("14", "screenshots"), kinds)
        self.assertIn(("16", "measurement"), kinds)
        self.assertIn(("17", "resource-profile"), kinds)
        for step in ("clean", "old", "upgrade", "rollback", "remove"):
            self.assertIn(("17", "drill-" + step), kinds)
        self.assertEqual(report["resources"]["limits"], [])
        self.assertEqual(report["resources"]["usage"], [])

    def test_counts_come_from_test_cases_and_not_from_the_declared_totals(self):
        self.tree.complete()
        self.tree.put("reports/junit/stage-03.xml", INFLATED)
        report = self.collect(docker=False)
        stage = report["stages"][3]
        self.assertEqual(stage["junit"][0]["tests"], 1)
        self.assertEqual(stage["junit"][0]["declared_tests"], 900)
        self.assertIn(("03", "junit-inconsistent"), {(item["stage"], item["kind"]) for item in report["missing"]})

    def test_failing_empty_and_unreadable_reports_are_not_accepted_as_evidence(self):
        self.tree.complete()
        self.tree.put("reports/junit/stage-02.xml", FAILING)
        self.tree.put("reports/junit/stage-04.xml", EMPTY)
        self.tree.put("reports/junit/stage-05.xml", "<testsuites><broken")
        report = self.collect(docker=False)
        failing = report["stages"][2]["junit"][0]
        self.assertEqual((failing["tests"], failing["failures"], failing["errors"], failing["skipped"]), (4, 1, 1, 1))
        kinds = {(item["stage"], item["kind"]) for item in report["missing"]}
        self.assertIn(("02", "junit-not-clean"), kinds)
        self.assertIn(("04", "junit-zero-tests"), kinds)
        self.assertIn(("05", "junit-unreadable"), kinds)
        self.assertNotIn(("06", "junit"), kinds)

    def test_gate_run_directories_are_read_and_red_runs_do_not_count_as_a_pass(self):
        self.tree.put(".gate-local/check-07-abc123/result-07.xml", PASSING)
        self.tree.put(".gate-local/red-08-abc123/result-08.xml", FAILING)
        self.tree.put(".gate-local/ci-09-abc123/complete.json", json.dumps({"mode": "ci", "at": "2026-12-18T11:00:00+00:00", "through": "09", "results": [{"stage": "09", "rc": 0, "tests": ["a::one", "a::two"], "failed": []}]}))
        report = self.collect(docker=False)
        seven = report["stages"][7]
        self.assertEqual([item["run"] for item in seven["junit"]], ["check"])
        eight = report["stages"][8]
        self.assertEqual([item["run"] for item in eight["junit"]], ["red"])
        kinds = {(item["stage"], item["kind"]) for item in report["missing"]}
        self.assertNotIn(("07", "junit"), kinds)
        self.assertIn(("08", "junit"), kinds)
        self.assertNotIn(("09", "gate-pass"), kinds)
        self.assertEqual(report["stages"][9]["gate"]["runs"][0]["tests"], 2)

    def test_a_gate_pass_that_records_failures_is_reported(self):
        self.tree.complete()
        self.tree.put(".gate-local/pass-06.json", json.dumps({"at": "x", "stage": "06", "rc": 1, "tests": ["a::one"], "failed": ["a::one"]}))
        report = self.collect(docker=False)
        self.assertIn(("06", "gate-pass"), {(item["stage"], item["kind"]) for item in report["missing"]})

    def test_resource_profile_reads_limits_and_usage_for_this_project_only(self):
        config, stats = self.tree.complete()
        report = self.collect(compose_config=config, stats=stats)
        limits = {row["service"]: row for row in report["resources"]["limits"]}
        self.assertEqual(limits["control"]["cpus"], "1.5")
        self.assertEqual(limits["control"]["memory"], "536870912")
        self.assertEqual(limits["agent"]["cpus"], "0.75")
        self.assertEqual(limits["agent"]["memory"], "268435456")
        self.assertEqual(limits["postgres"]["cpus"], None)
        self.assertEqual(limits["postgres"]["memory"], None)
        usage = {row["container"]: row for row in report["resources"]["usage"]}
        self.assertEqual(sorted(usage), ["wafdemo-agent-1", "wafdemo-control-1"])
        self.assertEqual(usage["wafdemo-control-1"]["cpu"], "1.25%")
        self.assertEqual(usage["wafdemo-control-1"]["memory"], "61.5MiB / 512MiB")
        self.assertNotIn("77.77%", json.dumps(report))
        self.assertIn(("17", "resource-limits-unset"), {(item["stage"], item["kind"]) for item in report["missing"]})

    def test_without_usage_the_profile_says_so_and_prints_no_figure(self):
        config, _ = self.tree.complete()
        report = self.collect(compose_config=config, docker=False)
        self.assertEqual(report["resources"]["usage"], [])
        self.assertIn(("17", "resource-usage"), {(item["stage"], item["kind"]) for item in report["missing"]})
        text = self.evidence.render(report)
        self.assertIn("NOT COLLECTED", text)

    def test_measurement_status_is_copied_and_unknown_files_carry_no_figures(self):
        self.tree.complete()
        self.tree.put("reports/performance/distributed-100000.json", json.dumps({"profile": "distributed-100000", "status": "NOT_RUN"}))
        self.tree.put("reports/performance/notes.json", json.dumps({"p99_ms": 1.75}))
        self.tree.put("reports/performance/broken.json", "{")
        report = self.collect(docker=False)
        by_path = {row["path"]: row for row in report["measurements"]}
        self.assertEqual(by_path["reports/performance/distributed-100000.json"]["status"], "NOT_RUN")
        self.assertEqual(by_path["reports/performance/notes.json"]["status"], None)
        self.assertEqual(by_path["reports/performance/broken.json"]["status"], None)
        self.assertFalse(by_path["reports/performance/broken.json"]["readable"])
        text = self.evidence.render(report)
        self.assertNotIn("1.75", text)
        self.assertIn("NOT_RUN", text)
        kinds = {(item["stage"], item["kind"]) for item in report["missing"]}
        self.assertIn(("16", "measurement-not-run"), kinds)

    def test_failed_drill_steps_are_missing_evidence(self):
        self.tree.complete()
        self.tree.put("reports/drill/rollback.json", json.dumps({"step": "rollback", "status": "failed", "finished_at": "2026-12-18T10:20:00Z", "message": "images differ"}))
        report = self.collect(docker=False)
        self.assertIn(("17", "drill-rollback"), {(item["stage"], item["kind"]) for item in report["missing"]})

    def test_every_figure_in_the_document_is_present_in_a_source_file(self):
        config, stats = self.tree.complete()
        report = self.collect(compose_config=config, stats=stats)
        text = self.evidence.render(report)
        self.assertIn("| 00 |", text)
        self.assertIn("61.5MiB / 512MiB", text)
        self.assertIn("## Missing evidence", text)
        self.assertIn("resource-limits-unset", text)
        for needle in ("reports/junit/stage-17.xml", "reports/screenshots/panel-390.png", "reports/performance/local-250-20261217T220234Z.json"):
            self.assertIn(needle, text)

    def test_command_line_writes_both_files_and_strict_mode_fails_on_gaps(self):
        config, stats = self.tree.complete()
        base = [sys.executable, str(TOOL), "--root", str(self.tree.root), "--compose-config", str(config), "--stats", str(stats)]
        proc = subprocess.run(base, capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        document = (self.tree.root / "reports" / "evidence.md").read_text(encoding="utf-8")
        data = json.loads((self.tree.root / "reports" / "evidence.json").read_text(encoding="utf-8"))
        self.assertIn("## Missing evidence", document)
        self.assertEqual(len(data["stages"]), 18)
        self.assertEqual([item["kind"] for item in data["missing"]], ["resource-limits-unset"])
        strict = subprocess.run(base + ["--strict"], capture_output=True, text=True, timeout=60)
        self.assertEqual(strict.returncode, 1, strict.stdout + strict.stderr)
        self.assertIn("resource-limits-unset", strict.stdout)
        (self.tree.root / "reports" / "junit" / "stage-11.xml").unlink()
        again = subprocess.run(base + ["--strict"], capture_output=True, text=True, timeout=60)
        self.assertEqual(again.returncode, 1)
        self.assertIn("MISSING 11 junit", again.stdout)

    def test_the_tool_never_needs_docker_when_fixtures_are_given(self):
        config, stats = self.tree.complete()
        empty = self.tree.root / "bin"
        empty.mkdir()
        proc = subprocess.run([sys.executable, str(TOOL), "--root", str(self.tree.root), "--compose-config", str(config), "--stats", str(stats)], capture_output=True, text=True, timeout=60, env={"PATH": str(empty)})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

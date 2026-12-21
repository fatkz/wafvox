import json
import sys
import tempfile
import unittest
from pathlib import Path

import lib

sys.path.insert(0, str(lib.ROOT / "quality"))

import gate


def event(**fields):
    return json.dumps(fields)


def sample_case():
    class Sample(unittest.TestCase):
        def test_ok(self):
            self.assertTrue(True)

        def test_bad(self):
            self.assertEqual(1, 2)

        def test_broken(self):
            raise RuntimeError("infrastructure")

        def test_skipped(self):
            self.skipTest("skipped")

        def test_sub(self):
            for value in (1, 2):
                with self.subTest(value=value):
                    self.assertEqual(value, 1)

    return Sample


class Runner(unittest.TestCase):
    def test_go_events_map_to_statuses(self):
        lines = [
            event(Action="run", Package="p/a", Test="TestOk"),
            event(Action="pass", Package="p/a", Test="TestOk", Elapsed=0.01),
            event(Action="run", Package="p/a", Test="TestBad"),
            event(Action="output", Package="p/a", Test="TestBad", Output="expected 1\n"),
            event(Action="fail", Package="p/a", Test="TestBad", Elapsed=0.02),
            event(Action="skip", Package="p/a", Test="TestSkip", Elapsed=0),
            event(Action="run", Package="p/a", Test="TestHang"),
            event(Action="fail", Package="p/a", Elapsed=0.1),
        ]
        cases = {c.name: c for c in lib.go_cases(lines, 1)}
        self.assertEqual(cases["TestOk"].status, "passed")
        self.assertEqual(cases["TestBad"].status, "failed")
        self.assertIn("expected 1", cases["TestBad"].detail)
        self.assertEqual(cases["TestSkip"].status, "skipped")
        self.assertEqual(cases["TestHang"].status, "error")
        self.assertNotIn("package", cases)

    def test_go_infrastructure_marker_is_an_error(self):
        lines = [
            event(Action="run", Package="p/c", Test="TestNetwork"),
            event(Action="output", Package="p/c", Test="TestNetwork", Output="    x_test.go:9: INFRA-ERROR connection: refused\n"),
            event(Action="fail", Package="p/c", Test="TestNetwork", Elapsed=0.01),
            event(Action="run", Package="p/c", Test="TestClaim"),
            event(Action="output", Package="p/c", Test="TestClaim", Output="    x_test.go:12: status 501\n"),
            event(Action="fail", Package="p/c", Test="TestClaim", Elapsed=0.01),
            event(Action="fail", Package="p/c", Elapsed=0.1),
        ]
        cases = {c.name: c.status for c in lib.go_cases(lines, 1)}
        self.assertEqual(cases, {"TestNetwork": "error", "TestClaim": "failed"})

    def test_go_build_failure_is_an_error(self):
        lines = [
            event(ImportPath="p/b [p/b.test]", Action="build-output", Output="x.go:1: syntax error\n"),
            event(ImportPath="p/b [p/b.test]", Action="build-fail"),
            event(Action="fail", Package="p/b", Elapsed=0, FailedBuild="p/b [p/b.test]"),
        ]
        cases = lib.go_cases(lines, 1)
        self.assertTrue(cases)
        self.assertTrue(all(c.status == "error" for c in cases))

    def test_go_silent_failure_is_an_error(self):
        cases = lib.go_cases([], 1, "docker not found")
        self.assertEqual([c.status for c in cases], ["error"])
        cases = lib.go_cases([], 0)
        self.assertEqual([c.status for c in cases], ["error"])

    def test_unittest_collector_separates_failure_from_error(self):
        result = lib.Collector()
        unittest.defaultTestLoader.loadTestsFromTestCase(sample_case()).run(result)
        statuses = {c.name: c.status for c in result.cases}
        self.assertEqual(statuses, {"test_ok": "passed", "test_bad": "failed", "test_broken": "error", "test_skipped": "skipped", "test_sub": "failed"})

    def test_junit_report_is_accepted_by_gate(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "r.xml"
            lib.write_junit(path, [("a", [lib.Case("k", "passing", 0.1, "passed"), lib.Case("k", "failing", 0.1, "failed", "x")])])
            states, digest = gate.junit(path)
            self.assertEqual(states, {"k::passing": "passed", "k::failing": "failed"})
            self.assertEqual(len(digest), 64)

    def test_gate_rejects_error_skip_and_empty_reports(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "r.xml"
            for cases in ([lib.Case("k", "a", 0.0, "error", "x")], [lib.Case("k", "a", 0.0, "skipped", "x")], []):
                lib.write_junit(path, [("a", cases)])
                with self.assertRaises(gate.Block):
                    gate.junit(path)

    def test_foreign_junit_is_imported_with_unique_names(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "n.xml"
            path.write_text(
                '<testsuites><testsuite name="s"><testcase name="a" classname="test"/><testcase name="a" classname="test"><failure message="m">d</failure></testcase><testcase name="b" classname="test"><skipped/></testcase></testsuite></testsuites>',
                encoding="utf-8",
            )
            cases = lib.junit_cases(path, "web.unit")
            self.assertEqual([(c.classname, c.name, c.status) for c in cases], [("web.unit.test", "a", "passed"), ("web.unit.test", "a #2", "failed"), ("web.unit.test", "b", "skipped")])
            missing = lib.junit_cases(Path(folder) / "missing.xml", "web.unit")
            self.assertEqual([c.status for c in missing], ["error"])

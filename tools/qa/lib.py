import json
import os
import subprocess
import time
import unittest
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERSIONS = ROOT / "deploy" / "versions.env"
TOOLS_COMPOSE = ROOT / "deploy" / "compose" / "tools.yml"
MAX_TEXT = 6000
INFRA_MARKER = "INFRA-ERROR"


@dataclass
class Case:
    classname: str
    name: str
    seconds: float
    status: str
    detail: str = ""


def versions():
    out = {}
    for line in VERSIONS.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            out[key.strip()] = value.strip()
    return out


def sh(argv, timeout=600, env=None, cwd=ROOT, stdin=None):
    return subprocess.run(
        [str(a) for a in argv],
        cwd=cwd,
        env=env,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def tool_argv(service, *cmd, env=None):
    if service == "tester":
        argv = ["sh", str(ROOT / "scripts" / "compose.sh"), "run", "--rm", "-T", "--quiet-pull"]
    else:
        argv = ["docker", "compose", "--env-file", str(VERSIONS), "-f", str(TOOLS_COMPOSE), "run", "--rm", "-T", "--quiet-pull"]
    for key, value in (env or {}).items():
        argv += ["-e", f"{key}={value}"]
    return argv + [service, *cmd]


def compose(*args, timeout=900):
    return sh(["sh", str(ROOT / "scripts" / "compose.sh"), *args], timeout=timeout)


def tool(service, *cmd, timeout=900, env=None):
    return sh(tool_argv(service, *cmd, env=env), timeout=timeout)


def clean(text):
    text = "".join(ch if ch in "\n\t" or ord(ch) >= 32 else "?" for ch in text)
    if len(text) > MAX_TEXT:
        text = text[: MAX_TEXT // 2] + "\n...\n" + text[-MAX_TEXT // 2 :]
    return text


class Collector(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.cases = []
        self.started = {}
        self.seen = set()
        self.sub = {}

    def startTest(self, test):
        super().startTest(test)
        self.started[test.id()] = time.monotonic()

    def record(self, test, status, detail=""):
        ident = test.id()
        classname, _, name = ident.rpartition(".")
        self.seen.add(ident)
        self.cases.append(Case(classname, name, time.monotonic() - self.started.get(ident, time.monotonic()), status, detail))

    def addSuccess(self, test):
        super().addSuccess(test)
        self.record(test, "passed")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.record(test, "failed", self._exc_info_to_string(err, test))

    def addError(self, test, err):
        super().addError(test, err)
        self.record(test, "error", self._exc_info_to_string(err, test))

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.record(test, "skipped", reason)

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self.record(test, "error", "expected-failure markers are not accepted")

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self.record(test, "error", "expected-failure markers are not accepted")

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is None:
            return
        kind = "failed" if issubclass(err[0], test.failureException) else "error"
        previous = self.sub.get(test.id())
        if previous != "error":
            self.sub[test.id()] = kind
        self.sub.setdefault(test.id() + "#detail", "")
        self.sub[test.id() + "#detail"] += self._exc_info_to_string(err, subtest) + "\n"

    def stopTest(self, test):
        super().stopTest(test)
        ident = test.id()
        if ident not in self.seen:
            self.record(test, self.sub.get(ident, "error"), self.sub.get(ident + "#detail", "result was not recorded"))


def host_cases(directory):
    loader = unittest.TestLoader()
    suite = loader.discover(str(ROOT / directory), pattern="test_*.py", top_level_dir=str(ROOT / directory))
    result = Collector()
    suite.run(result)
    return result.cases


def go_cases(lines, returncode, stderr=""):
    tests = {}
    packages = {}
    noise = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            noise.append(line)
            continue
        if not isinstance(event, dict):
            continue
        package = event.get("Package") or event.get("ImportPath") or ""
        action = event.get("Action")
        test = event.get("Test")
        if test:
            rec = tests.setdefault((package, test), {"status": None, "out": [], "elapsed": 0.0})
            if action == "output":
                rec["out"].append(event.get("Output", ""))
            elif action in ("pass", "fail", "skip"):
                rec["status"] = action
                rec["elapsed"] = float(event.get("Elapsed", 0.0) or 0.0)
        else:
            rec = packages.setdefault(package, {"status": None, "out": []})
            if action in ("output", "build-output"):
                rec["out"].append(event.get("Output", ""))
            elif action in ("pass", "fail", "skip", "build-fail"):
                if rec["status"] not in ("fail", "build-fail"):
                    rec["status"] = action
    cases = []
    broken = set()
    mapping = {"pass": "passed", "fail": "failed", "skip": "skipped"}
    for (package, test), rec in sorted(tests.items()):
        status = mapping.get(rec["status"], "error")
        if status == "failed" and INFRA_MARKER in "".join(rec["out"]):
            status = "error"
        if status in ("failed", "error"):
            broken.add(package)
        detail = "" if status == "passed" else "".join(rec["out"]) or "test did not complete"
        cases.append(Case(package, test, rec["elapsed"], status, detail))
    for package, rec in sorted(packages.items()):
        if rec["status"] in ("fail", "build-fail") and package.split(" ")[0] not in broken:
            cases.append(Case(package or "go", "package", 0.0, "error", "".join(rec["out"]) or "package failed to build or run"))
    if returncode != 0 and not any(c.status in ("failed", "error") for c in cases):
        cases.append(Case("go", "run", 0.0, "error", "\n".join(noise[-40:]) + "\n" + stderr[-3000:]))
    if returncode == 0 and not cases:
        cases.append(Case("go", "run", 0.0, "error", "no Go tests ran"))
    return cases


def junit_cases(path, prefix):
    path = Path(path)
    if not path.is_file():
        return [Case(prefix, "report", 0.0, "error", "JUnit report was not produced")]
    try:
        top = ET.fromstring(path.read_bytes())
    except ET.ParseError as err:
        return [Case(prefix, "report", 0.0, "error", "JUnit report could not be read " + str(err))]
    cases = []
    used = set()
    for item in top.iter("testcase"):
        classname = item.get("classname", "").strip()
        name = item.get("name", "").strip() or "unnamed"
        full = prefix + ("." + classname if classname else "")
        key = (full, name)
        serial = 2
        while key in used:
            key = (full, name + " #" + str(serial))
            serial += 1
        used.add(key)
        status = "passed"
        detail = ""
        for tag, mapped in (("failure", "failed"), ("error", "error"), ("skipped", "skipped")):
            node = item.find(tag)
            if node is not None:
                status = mapped
                detail = (node.get("message") or "") + "\n" + (node.text or "")
                break
        cases.append(Case(key[0], key[1], float(item.get("time", "0") or 0), status, detail))
    if not cases:
        cases.append(Case(prefix, "report", 0.0, "error", "report contains no tests"))
    return cases


def write_junit(path, suites):
    top = ET.Element("testsuites")
    total = failures = errors = skipped = 0
    for name, cases in suites:
        node = ET.SubElement(top, "testsuite", name=name)
        node.set("tests", str(len(cases)))
        node.set("failures", str(sum(c.status == "failed" for c in cases)))
        node.set("errors", str(sum(c.status == "error" for c in cases)))
        node.set("skipped", str(sum(c.status == "skipped" for c in cases)))
        node.set("time", f"{sum(c.seconds for c in cases):.3f}")
        for case in cases:
            item = ET.SubElement(node, "testcase", classname=case.classname, name=case.name, time=f"{case.seconds:.3f}")
            if case.status == "failed":
                ET.SubElement(item, "failure", message="expectation not met").text = clean(case.detail)
            elif case.status == "error":
                ET.SubElement(item, "error", message="infrastructure error").text = clean(case.detail)
            elif case.status == "skipped":
                ET.SubElement(item, "skipped", message=clean(case.detail)[:200])
        total += len(cases)
        failures += sum(c.status == "failed" for c in cases)
        errors += sum(c.status == "error" for c in cases)
        skipped += sum(c.status == "skipped" for c in cases)
    top.set("tests", str(total))
    top.set("failures", str(failures))
    top.set("errors", str(errors))
    top.set("skipped", str(skipped))
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_suffix(path.suffix + ".partial")
    ET.ElementTree(top).write(partial, encoding="utf-8", xml_declaration=True)
    os.replace(partial, path)
    return total, failures, errors, skipped

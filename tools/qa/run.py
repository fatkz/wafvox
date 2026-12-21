import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import lib

ROOT = lib.ROOT


def stage_manifest(stage):
    path = ROOT / "tests" / ("stage" + stage) / "stage.json"
    if not path.is_file():
        raise SystemExit("Stage definition missing " + str(path.relative_to(ROOT)))
    return json.loads(path.read_text(encoding="utf-8"))


def run_setup(steps):
    cases = []
    for index, step in enumerate(steps):
        begin = time.monotonic()
        proc = lib.sh(step["argv"], timeout=step.get("timeout", 900))
        took = time.monotonic() - begin
        if proc.returncode != 0:
            detail = (proc.stdout[-3000:] + "\n" + proc.stderr[-3000:]).strip()
            cases.append(lib.Case("setup", step.get("name", "step" + str(index)), took, "error", detail))
            break
    return cases


def run_steps(steps):
    for step in steps:
        proc = lib.sh(step, timeout=600)
        if proc.returncode != 0:
            return (proc.stdout[-2000:] + "\n" + proc.stderr[-2000:]).strip()
    return None


def run_go(spec):
    problem = run_steps(spec.get("before", []))
    if problem is not None:
        return [lib.Case("setup", spec.get("name", "go") + "-before", 0.0, "error", problem)]
    try:
        cases = run_go_tests(spec)
    finally:
        problem = run_steps(spec.get("after", []))
    if problem is not None:
        cases.append(lib.Case("setup", spec.get("name", "go") + "-after", 0.0, "error", problem))
    return cases


def run_go_tests(spec):
    argv = ["go", "test", "-json", "-count=1"] + spec.get("flags", []) + spec["packages"]
    env = dict(spec.get("env", {}))
    if "-race" in spec.get("flags", []):
        env["CGO_ENABLED"] = "1"
    full = lib.tool_argv(spec.get("service", "gotools"), *argv, env=env)
    proc = subprocess.run(full, cwd=ROOT, capture_output=True, text=True, timeout=spec.get("timeout", 900))
    return lib.go_cases(proc.stdout.splitlines(), proc.returncode, proc.stderr)


def run_junit(spec):
    report = ROOT / spec["report"]
    report.unlink(missing_ok=True)
    report.parent.mkdir(parents=True, exist_ok=True)
    proc = lib.sh(spec["argv"], timeout=spec.get("timeout", 900))
    cases = lib.junit_cases(report, spec["prefix"])
    if proc.returncode != 0 and not any(c.status in ("failed", "error") for c in cases):
        detail = (proc.stdout[-3000:] + "\n" + proc.stderr[-3000:]).strip()
        cases.append(lib.Case(spec["prefix"], "run", 0.0, "error", detail))
    return cases


def main():
    parser = argparse.ArgumentParser(description="Runs the stage acceptance suite and writes a JUnit report")
    parser.add_argument("stage")
    args = parser.parse_args()
    stage = args.stage
    if len(stage) != 2 or not stage.isdigit():
        parser.error("Stage must be two digits")
    manifest = stage_manifest(stage)
    target = os.environ.get("JUNIT_XML") or str(ROOT / "reports" / "junit" / ("stage-" + stage + ".xml"))
    os.environ["QA_STAGE"] = stage
    suites = []
    setup = run_setup(manifest.get("setup", []))
    if setup:
        suites.append(("setup", setup))
    else:
        for directory in manifest.get("host", []):
            suites.append(("host:" + directory, lib.host_cases(directory)))
        for spec in manifest.get("go", []):
            suites.append(("go:" + spec.get("name", " ".join(spec["packages"])), run_go(spec)))
        for spec in manifest.get("junit", []):
            suites.append(("junit:" + spec["prefix"], run_junit(spec)))
        for directory in manifest.get("after", []):
            suites.append(("after:" + directory, lib.host_cases(directory)))
    total, failures, errors, skipped = lib.write_junit(target, suites)
    print(f"Stage {stage} tests {total} failed {failures} errors {errors} skipped {skipped}")
    for _, cases in suites:
        for case in cases:
            if case.status != "passed":
                print(f"  {case.status.upper()} {case.classname}::{case.name}")
                for line in lib.clean(case.detail).strip().splitlines()[-12:]:
                    print("    " + line)
    sys.exit(0 if total and not (failures or errors or skipped) else 1)


if __name__ == "__main__":
    main()

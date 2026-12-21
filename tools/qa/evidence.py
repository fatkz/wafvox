import argparse
import json
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[2]
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp"}
SCREENSHOT_DIRS = ("reports/screenshots", "reports/e2e", "reports/drill", "web/test-results")
MEASUREMENT_DIRS = ("reports/performance", "reports/quality")
DRILL_STEPS = ("clean", "old", "upgrade", "rollback", "remove")
PASSING_RUNS = ("check", "ci")
LISTED_FILES = 60


def relative(root, path):
    return path.relative_to(root).as_posix()


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def stage_ids(root):
    data = read_json(root / "quality" / "stages.json")
    if not isinstance(data, list):
        raise SystemExit("quality/stages.json could not be read")
    return [str(item["id"]) for item in data]


def junit_summary(root, path, run):
    out = {"path": relative(root, path), "run": run, "readable": False, "tests": None, "failures": None, "errors": None, "skipped": None, "declared_tests": None}
    try:
        data = path.read_bytes()
        if b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
            return out
        top = ET.fromstring(data)
    except (OSError, ET.ParseError):
        return out
    if top.tag not in ("testsuites", "testsuite"):
        return out
    cases = list(top.iter("testcase"))
    out["readable"] = True
    out["tests"] = len(cases)
    out["failures"] = sum(case.find("failure") is not None for case in cases)
    out["errors"] = sum(case.find("error") is not None for case in cases)
    out["skipped"] = sum(case.find("skipped") is not None for case in cases)
    declared = top.get("tests")
    if declared is not None and declared.strip().isdigit():
        out["declared_tests"] = int(declared)
    return out


def junit_problem(item):
    if not item["readable"]:
        return "junit-unreadable"
    if item["tests"] == 0:
        return "junit-zero-tests"
    if item["declared_tests"] is not None and item["declared_tests"] != item["tests"]:
        return "junit-inconsistent"
    if item["failures"] or item["errors"] or item["skipped"]:
        return "junit-not-clean"
    return None


def gate_directories(root):
    base = root / ".gate-local"
    if not base.is_dir():
        return []
    found = []
    for path in sorted(base.iterdir()):
        mode = path.name.split("-", 1)[0]
        if path.is_dir() and mode in ("check", "ci", "red") and path.name.count("-") >= 2:
            found.append((mode, path))
    return found


def junit_files(root, stage):
    found = []
    reports = root / "reports" / "junit"
    if reports.is_dir():
        for path in sorted(reports.glob("stage-" + stage + "*.xml")):
            rest = path.name[len("stage-" + stage) : -len(".xml")]
            if rest == "" or rest.startswith("-"):
                found.append(junit_summary(root, path, "report"))
    for mode, directory in gate_directories(root):
        path = directory / ("result-" + stage + ".xml")
        if path.is_file():
            found.append(junit_summary(root, path, mode))
    return found


def gate_record(root, path):
    data = read_json(path)
    if not isinstance(data, dict):
        return {"path": relative(root, path), "readable": False, "at": None, "rc": None, "tests": None, "failed": None}
    tests = data.get("tests")
    failed = data.get("failed")
    return {
        "path": relative(root, path),
        "readable": True,
        "at": data.get("at"),
        "rc": data.get("rc"),
        "tests": len(tests) if isinstance(tests, list) else None,
        "failed": len(failed) if isinstance(failed, list) else None,
    }


def gate_summary(root, stage):
    base = root / ".gate-local"
    out = {"pass": None, "red": None, "runs": []}
    for kind in ("pass", "red"):
        path = base / (kind + "-" + stage + ".json")
        if path.is_file():
            out[kind] = gate_record(root, path)
    for mode, directory in gate_directories(root):
        if mode not in PASSING_RUNS:
            continue
        complete = read_json(directory / "complete.json")
        if not isinstance(complete, dict):
            continue
        for result in complete.get("results") or []:
            if not isinstance(result, dict) or str(result.get("stage")) != stage:
                continue
            tests = result.get("tests")
            failed = result.get("failed")
            out["runs"].append(
                {
                    "path": relative(root, directory / "complete.json"),
                    "mode": mode,
                    "at": complete.get("at"),
                    "rc": result.get("rc"),
                    "tests": len(tests) if isinstance(tests, list) else None,
                    "failed": len(failed) if isinstance(failed, list) else None,
                }
            )
    return out


def gate_accepts(record):
    return bool(record) and record.get("rc") == 0 and record.get("failed") == 0 and bool(record.get("tests"))


def files_under(root, directories, suffixes):
    found = []
    for name in directories:
        base = root / name
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if path.is_file() and path.suffix.lower() in suffixes:
                found.append(relative(root, path))
    return sorted(set(found))


def measurement(root, name):
    data = read_json(root / name)
    out = {"path": name, "readable": isinstance(data, dict), "profile": None, "status": None}
    if isinstance(data, dict):
        if isinstance(data.get("profile"), str):
            out["profile"] = data["profile"]
        if isinstance(data.get("status"), str):
            out["status"] = data["status"]
    return out


def drill_step(root, step):
    path = root / "reports" / "drill" / (step + ".json")
    out = {"step": step, "path": relative(root, path), "found": path.is_file(), "status": None, "finished_at": None, "message": None}
    data = read_json(path) if path.is_file() else None
    if isinstance(data, dict):
        for key in ("status", "finished_at", "message"):
            if isinstance(data.get(key), str):
                out[key] = data[key]
    return out


def limit_of(service, deploy_key, flat_key):
    limits = ((service.get("deploy") or {}).get("resources") or {}).get("limits") or {}
    value = limits.get(deploy_key)
    if value in (None, ""):
        value = service.get(flat_key)
    if value in (None, "", 0, "0"):
        return None
    return str(value)


def resource_limits(config):
    rows = []
    for name, service in sorted((config.get("services") or {}).items()):
        rows.append({"service": name, "cpus": limit_of(service, "cpus", "cpus"), "memory": limit_of(service, "memory", "mem_limit")})
    return rows


def resource_usage(text, project):
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        name = str(row.get("Name") or "")
        if not project or not name.startswith(project + "-"):
            continue
        rows.append({"container": name, "cpu": row.get("CPUPerc"), "memory": row.get("MemUsage"), "memory_share": row.get("MemPerc")})
    return sorted(rows, key=lambda row: row["container"])


def capture(root, argv, target):
    if shutil.which(argv[0]) is None:
        return None
    try:
        proc = subprocess.run(argv, cwd=root, capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(proc.stdout, encoding="utf-8")
    return target


def resources(root, compose_config, stats, docker):
    out = {"config_source": None, "usage_source": None, "project": None, "limits": [], "usage": []}
    store = root / "reports" / "evidence"
    if compose_config is None and docker and (root / "scripts" / "compose.sh").is_file():
        compose_config = capture(root, ["sh", str(root / "scripts" / "compose.sh"), "config", "--format", "json"], store / "compose-config.json")
    config = read_json(Path(compose_config)) if compose_config is not None else None
    if not isinstance(config, dict):
        return out
    out["config_source"] = describe(root, Path(compose_config))
    out["project"] = config.get("name") if isinstance(config.get("name"), str) else None
    out["limits"] = resource_limits(config)
    if stats is None and docker:
        stats = capture(root, ["docker", "stats", "--no-stream", "--format", "{{json .}}"], store / "docker-stats.jsonl")
    if stats is not None:
        try:
            text = Path(stats).read_text(encoding="utf-8")
        except OSError:
            text = ""
        out["usage_source"] = describe(root, Path(stats))
        out["usage"] = resource_usage(text, out["project"])
    return out


def describe(root, path):
    try:
        return relative(root, path.resolve())
    except ValueError:
        return str(path)


def collect(root, compose_config=None, stats=None, docker=True):
    root = Path(root).resolve()
    missing = []

    def lack(stage, kind, detail):
        missing.append({"stage": stage, "kind": kind, "detail": detail})

    stages = []
    for stage in stage_ids(root):
        reports = junit_files(root, stage)
        gate = gate_summary(root, stage)
        stages.append({"id": stage, "junit": reports, "gate": gate})
        usable = [item for item in reports if item["run"] != "red"]
        if not usable:
            lack(stage, "junit", "no JUnit report of a passing run was found under reports/junit or .gate-local")
        elif not any(junit_problem(item) is None for item in usable):
            for kind in sorted({junit_problem(item) for item in usable}):
                paths = ", ".join(item["path"] for item in usable if junit_problem(item) == kind)
                lack(stage, kind, paths)
        if not gate_accepts(gate["pass"]) and not any(gate_accepts(run) for run in gate["runs"]):
            lack(stage, "gate-pass", "no gate record with return code 0, at least one test and no failed test")
    known = {stage["id"] for stage in stages}
    shots = files_under(root, SCREENSHOT_DIRS, IMAGE_SUFFIXES)
    if not shots and "14" in known:
        lack("14", "screenshots", "no image file under " + ", ".join(SCREENSHOT_DIRS))
    measurements = [measurement(root, name) for name in files_under(root, MEASUREMENT_DIRS, {".json"})]
    if "16" in known:
        if not any(item["status"] for item in measurements):
            lack("16", "measurement", "no measurement file with a status under " + ", ".join(MEASUREMENT_DIRS))
        for item in measurements:
            if item["status"] == "NOT_RUN":
                lack("16", "measurement-not-run", item["path"])
            elif item["status"] == "FAIL":
                lack("16", "measurement-failed", item["path"])
    profile = resources(root, compose_config, stats, docker)
    drill = [drill_step(root, step) for step in DRILL_STEPS]
    if "17" in known:
        if profile["config_source"] is None:
            lack("17", "resource-profile", "the rendered Compose configuration was not available, limits and usage were not collected")
        else:
            unset = [row["service"] for row in profile["limits"] if row["cpus"] is None or row["memory"] is None]
            if unset:
                lack("17", "resource-limits-unset", "no CPU or memory limit in the rendered configuration for: " + ", ".join(unset))
            if not profile["usage"]:
                lack("17", "resource-usage", "current usage was not collected, no running container of the project was read")
        for item in drill:
            if item["status"] != "passed":
                lack("17", "drill-" + item["step"], item["path"] + (" is absent" if not item["found"] else " has status " + str(item["status"])))
    missing.sort(key=lambda item: (item["stage"], item["kind"], item["detail"]))
    return {
        "stages": stages,
        "screenshots": {"count": len(shots), "files": shots},
        "measurements": measurements,
        "resources": profile,
        "drill": drill,
        "missing": missing,
    }


def cell(value):
    return "" if value is None else str(value).replace("|", "/")


def render(report):
    lines = ["# Evidence list", ""]
    lines.append("Every figure below was read from the file named next to it. Nothing is estimated and nothing is carried over from an earlier run.")
    lines += ["", "## Stages", "", "| Stage | JUnit file | Run | Tests | Failures | Errors | Skipped | Gate record |", "|---|---|---|---|---|---|---|---|"]
    for stage in report["stages"]:
        gate = stage["gate"]
        notes = []
        if gate["pass"]:
            notes.append(gate["pass"]["path"] + " (" + cell(gate["pass"]["tests"]) + " tests, " + cell(gate["pass"]["failed"]) + " failed)")
        for run in gate["runs"]:
            notes.append(run["path"] + " (" + cell(run["tests"]) + " tests, " + cell(run["failed"]) + " failed)")
        note = "; ".join(notes) or "none found"
        if not stage["junit"]:
            lines.append("| " + stage["id"] + " | none found | | | | | | " + note + " |")
        for item in stage["junit"]:
            numbers = [cell(item[key]) for key in ("tests", "failures", "errors", "skipped")] if item["readable"] else ["unreadable", "", "", ""]
            lines.append("| " + stage["id"] + " | " + item["path"] + " | " + item["run"] + " | " + " | ".join(numbers) + " | " + note + " |")
    shots = report["screenshots"]
    lines += ["", "## Screenshots", "", "Image files found: " + str(shots["count"]), ""]
    for name in shots["files"][:LISTED_FILES]:
        lines.append("- " + name)
    if shots["count"] > LISTED_FILES:
        lines.append("- the full list is in reports/evidence.json")
    lines += ["", "## Measurement files", ""]
    if report["measurements"]:
        lines += ["| File | Profile | Status |", "|---|---|---|"]
        for item in report["measurements"]:
            status = item["status"] or ("no status field" if item["readable"] else "unreadable")
            lines.append("| " + item["path"] + " | " + cell(item["profile"]) + " | " + status + " |")
    else:
        lines.append("None found.")
    profile = report["resources"]
    lines += ["", "## Resource profile", ""]
    if profile["config_source"] is None:
        lines.append("Limits: NOT COLLECTED. Usage: NOT COLLECTED.")
    else:
        lines += ["Limits read from " + profile["config_source"] + ".", "", "| Service | CPU limit | Memory limit |", "|---|---|---|"]
        for row in profile["limits"]:
            lines.append("| " + row["service"] + " | " + (row["cpus"] or "no limit set") + " | " + (row["memory"] or "no limit set") + " |")
        lines.append("")
        if profile["usage"]:
            lines += ["Usage read from " + cell(profile["usage_source"]) + ", one sample.", "", "| Container | CPU | Memory | Memory share |", "|---|---|---|---|"]
            for row in profile["usage"]:
                lines.append("| " + row["container"] + " | " + cell(row["cpu"]) + " | " + cell(row["memory"]) + " | " + cell(row["memory_share"]) + " |")
        else:
            lines.append("Usage: NOT COLLECTED.")
    lines += ["", "## Installation drill", "", "| Step | File | Status | Finished |", "|---|---|---|---|"]
    for item in report["drill"]:
        status = item["status"] or ("no status field" if item["found"] else "absent")
        lines.append("| " + item["step"] + " | " + item["path"] + " | " + status + " | " + cell(item["finished_at"]) + " |")
    lines += ["", "## Missing evidence", ""]
    if report["missing"]:
        for item in report["missing"]:
            lines.append("- MISSING " + item["stage"] + " " + item["kind"] + ": " + item["detail"])
    else:
        lines.append("None.")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Writes the evidence list of the working tree to reports/evidence.md and reports/evidence.json")
    parser.add_argument("--root", default=str(DEFAULT_ROOT))
    parser.add_argument("--compose-config", help="rendered Compose configuration as JSON, read instead of calling docker")
    parser.add_argument("--stats", help="output of docker stats --no-stream --format '{{json .}}', read instead of calling docker")
    parser.add_argument("--no-docker", action="store_true", help="never call docker; the resource profile is listed as missing unless files are given")
    parser.add_argument("--strict", action="store_true", help="exit with 1 when any evidence is missing")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    report = collect(root, compose_config=args.compose_config, stats=args.stats, docker=not args.no_docker)
    out = root / "reports"
    out.mkdir(parents=True, exist_ok=True)
    (out / "evidence.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out / "evidence.md").write_text(render(report), encoding="utf-8")
    print("Evidence list written to reports/evidence.md and reports/evidence.json")
    print("Stages " + str(len(report["stages"])) + ", missing items " + str(len(report["missing"])))
    for item in report["missing"]:
        print("MISSING " + item["stage"] + " " + item["kind"] + " " + item["detail"])
    sys.exit(1 if args.strict and report["missing"] else 0)


if __name__ == "__main__":
    main()

import argparse
import collections
import datetime
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / ".gate-local"
ARCHIVE = GATE / "archive-pre-english"
REPORT = ARCHIVE / "test-id-map.json"


def load(path):
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def group(identity):
    classname, _, name = identity.partition("::")
    if "/" in name:
        return classname + "::" + name.split("/", 1)[0]
    return classname


def plan(stage, run):
    red = load(GATE / ("red-" + stage + ".json"))
    baseline = load(GATE / ("baseline-" + stage + ".json"))
    fresh = load(run / (stage + ".json"))
    if not fresh:
        raise SystemExit("stage " + stage + " has no result in " + str(run))
    if fresh.get("rc") != 0 or fresh.get("failed"):
        raise SystemExit("stage " + stage + " did not pass in the reference run")
    old = set(red.get("tests", [])) | set(baseline.get("tests", []))
    new = set(fresh["tests"])
    gone = collections.defaultdict(list)
    added = collections.defaultdict(list)
    for identity in sorted(old - new):
        gone[(group(identity), 0)].append(identity)
    for identity in sorted(new - old):
        added[(group(identity), 0)].append(identity)
    mapping = {}
    problems = []
    for key, missing in sorted(gone.items()):
        candidates = added.get(key, [])
        if len(candidates) < len(missing):
            problems.append({"stage": stage, "group": key[0], "depth": key[1], "missing": len(missing), "replacements": len(candidates), "examples": missing[:3]})
            continue
        for before, after in zip(missing, candidates):
            mapping[before] = after
    return {"stage": stage, "kept": len(old & new), "renamed": len(mapping), "new": len(new - old) - len(mapping), "mapping": mapping, "problems": problems, "had_red": bool(red), "had_baseline": bool(baseline)}


def rewrite(path, mapping, stamp):
    data = load(path)
    if not data:
        return
    data["tests"] = sorted(mapping.get(identity, identity) for identity in data.get("tests", []))
    data["failed"] = [mapping.get(identity, identity) for identity in data.get("failed", [])]
    data["renamed"] = {"at": stamp, "pairs": len(mapping), "reason": "test names translated to English on the owner's instruction", "map": str(REPORT.relative_to(ROOT)), "original": str((ARCHIVE / path.name).relative_to(ROOT))}
    temp = path.with_suffix(".partial")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp.replace(path)


def main():
    parser = argparse.ArgumentParser(description="Maps translated test identities onto recorded gate evidence without dropping any test")
    parser.add_argument("run", help="folder of a passing 'quality/gate.py ci NN' run")
    parser.add_argument("through", help="last stage to migrate, two digits")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    run = Path(args.run).resolve()
    stages = ["%02d" % index for index in range(int(args.through) + 1)]
    plans = [plan(stage, run) for stage in stages]
    problems = [item for entry in plans for item in entry["problems"]]
    for entry in plans:
        print("stage", entry["stage"], "kept", entry["kept"], "renamed", entry["renamed"], "new", entry["new"], "problems", len(entry["problems"]))
    if problems:
        print(json.dumps(problems, ensure_ascii=False, indent=2))
        raise SystemExit("a recorded test has no translated counterpart; nothing was changed")
    if not args.apply:
        print("dry run only; pass --apply to rewrite the evidence")
        return
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    ARCHIVE.mkdir(parents=True, exist_ok=True)
    for stage in stages:
        for kind in ("red", "baseline", "pass"):
            source = GATE / (kind + "-" + stage + ".json")
            target = ARCHIVE / source.name
            if source.is_file() and not target.exists():
                shutil.copy2(source, target)
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps({"at": stamp, "reference_run": run.name, "stages": [{k: v for k, v in entry.items() if k != "problems"} for entry in plans]}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for entry in plans:
        for kind in ("red", "baseline"):
            rewrite(GATE / (kind + "-" + entry["stage"] + ".json"), entry["mapping"], stamp)
    print("evidence rewritten; originals kept in", ARCHIVE.relative_to(ROOT), "and the map in", REPORT.relative_to(ROOT))


if __name__ == "__main__":
    sys.exit(main())

import json
import sys
from pathlib import Path

import affected
import lib


def stale(root):
    stages = [item["id"] for item in json.loads((Path(root) / "quality" / "stages.json").read_text(encoding="utf-8"))]
    prints = affected.fingerprints(root, stages)
    out = []
    for stage in stages:
        record = Path(root) / ".gate-local" / ("pass-" + stage + ".json")
        digest = None
        if record.is_file():
            digest = json.loads(record.read_text(encoding="utf-8")).get("inputs", {}).get("digest")
        if digest is None or digest != prints.get(stage, {}).get("digest"):
            out.append(stage)
    return out


def main():
    print(" ".join(stale(lib.ROOT)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

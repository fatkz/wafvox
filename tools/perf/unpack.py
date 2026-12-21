import json
import sys
from pathlib import Path


def plain(name):
    return bool(name) and "/" not in name and "\\" not in name and not name.startswith(".")


def unpack(bundle, root):
    directory = bundle.get("directory", "")
    files = bundle.get("files", {})
    if not plain(directory):
        raise ValueError("the bundle names no plain directory")
    if not isinstance(files, dict) or not files:
        raise ValueError("the bundle holds no files")
    for name, content in files.items():
        if not plain(name) or not isinstance(content, str):
            raise ValueError("the bundle holds the file name " + repr(name))
    target = Path(root) / directory
    target.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (target / name).write_text(content, encoding="utf-8")
    return target


def main(argv):
    if len(argv) != 2:
        print("usage: unpack.py <directory> < bundle.json", file=sys.stderr)
        return 2
    try:
        bundle = json.load(sys.stdin)
        if not isinstance(bundle, dict):
            raise ValueError("the bundle is not an object")
        print(unpack(bundle, argv[1]))
    except (ValueError, OSError) as problem:
        print("bundle could not be unpacked: " + str(problem), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

MODULE = "wafcore"
BINARIES = {
    "agent": ["./cmd/agent"],
    "control": ["./cmd/control"],
    "setup": ["./cmd/setup"],
    "shop": ["./cmd/shop"],
    "adapter": ["./cmd/adapter"],
    "worker": ["./cmd/worker"],
    "sims": ["./tests/cmd/..."],
}
TREES = {
    "web": ["web/**"],
    "nginx": ["deploy/nginx/**"],
    "apache": ["deploy/apache/**"],
    "helm": ["deploy/helm/**"],
}
EVERYTHING = sorted(set(BINARIES) | {"web", "nginx", "apache"})
STACK_FILES = [
    "docker-compose.yml",
    "deploy/compose/**",
    "deploy/docker/**",
    "deploy/valkey/**",
    "deploy/versions.env",
    "scripts/stack.sh",
    "scripts/compose.sh",
    "scripts/preflight.sh",
    "scripts/tools.sh",
    ".env.example",
]
STACK_BINARIES = ["setup", "shop"]
ALWAYS = ["go.mod", "go.sum", "tools/qa/lib.py", "tools/qa/run.py", "tests/fixtures/**"]
LOGS = {"docs/test-results.md", "docs/decisions.md"}
OUTPUTS = ("reports/stage17/screenshots/", "reports/dashboard/")
COMPOSE = ("docker-compose.yml", "deploy/compose/")
SERVICES = {
    "agent": {"agent", "agent2", "labagent"},
    "control": {"control", "migrate"},
    "setup": {"setup"},
    "shop": {"shop"},
    "adapter": {"adapter"},
    "worker": {"worker", "labworker", "labworker2"},
    "sims": {"wafsim", "aisim", "hooksim"},
    "web": {"web", "browser"},
    "nginx": {"nginx"},
    "apache": {"apache"},
    "helm": {"helm"},
}
KNOWN = set().union(*SERVICES.values())
SERVICE = re.compile(r"^  ([A-Za-z0-9_.-]+):(\s*&\S+)?\s*$")


def compose_view(text, services):
    if services is None:
        return text
    kept, block, inside = [], True, False
    for line in text.splitlines(keepends=True):
        if line[:1] not in (" ", "\n", "#", "") and not line.startswith("services:"):
            inside, block = False, True
        elif line.startswith("services:"):
            inside, block = True, True
        elif inside:
            found = SERVICE.match(line.rstrip("\n"))
            if found:
                name = found.group(1)
                block = name not in KNOWN or name in services
        if block:
            kept.append(line)
    return "".join(kept)


def tracked(root):
    try:
        out = subprocess.run(
            ["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=root, capture_output=True, check=True
        ).stdout.decode("utf-8")
    except (OSError, subprocess.CalledProcessError):
        raise SystemExit("the file list of the repository could not be read")
    return sorted(p for p in out.split("\0") if p and (Path(root) / p).is_file())


def matches(path, pattern):
    if pattern == "**":
        return True
    if pattern.endswith("/**"):
        return path.startswith(pattern[:-2])
    return fnmatch.fnmatchcase(path, pattern)


def go_packages(root):
    env = dict(os.environ, GOTOOLCHAIN="local", GOFLAGS="-mod=readonly")
    argv = ["go", "list", "-e", "-deps", "-test", "-json", "./..."]
    proc = None
    if shutil.which("go"):
        proc = subprocess.run(argv, cwd=root, capture_output=True, text=True, env=env)
    if proc is None or proc.returncode != 0:
        proc = subprocess.run(["sh", "scripts/tools.sh", "gotools"] + argv, cwd=root, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit("go list failed: " + proc.stderr[-500:])
    decoder = json.JSONDecoder()
    text, index, out = proc.stdout, 0, []
    while True:
        while index < len(text) and text[index].isspace():
            index += 1
        if index >= len(text):
            return out
        item, index = decoder.raw_decode(text, index)
        out.append(item)


def base(import_path):
    name = import_path.split(" ")[0]
    for suffix in (".test", "_test"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name


def local(name):
    return name == MODULE or name.startswith(MODULE + "/")


def selected(name, patterns):
    for pattern in patterns:
        path = MODULE + "/" + pattern[2:] if pattern.startswith("./") else pattern
        if path.endswith("/..."):
            stem = path[:-4]
            if name == stem or name.startswith(stem + "/"):
                return True
        elif name == path:
            return True
    return False


class Index:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.items = go_packages(root)
        self.dirs = {}
        self.embeds = {}
        for item in self.items:
            name = base(item.get("ImportPath", ""))
            if not local(name) or not item.get("Dir"):
                continue
            self.dirs[name] = item["Dir"]
            files = self.embeds.setdefault(name, set())
            for key in ("EmbedFiles", "TestEmbedFiles", "XTestEmbedFiles"):
                files.update(item.get(key) or [])

    def closure(self, patterns, tests=True):
        names = set()
        for item in self.items:
            path = item.get("ImportPath", "")
            if not tests and (" " in path or path.endswith(".test")):
                continue
            if not selected(base(path), patterns):
                continue
            for dep in [item.get("ImportPath", "")] + (item.get("Deps") or []):
                if local(base(dep)):
                    names.add(base(dep))
        out = set()
        for name in names:
            folder = self.dirs.get(name)
            if not folder:
                continue
            folder = Path(folder).resolve()
            relative = folder.relative_to(self.root).as_posix()
            prefix = "" if relative == "." else relative + "/"
            for child in folder.iterdir():
                if child.is_file() and (tests or not child.name.endswith("_test.go")):
                    out.add(prefix + child.name)
            for embedded in self.embeds.get(name, ()):
                out.add(prefix + embedded)
            if tests:
                out.add(prefix + "testdata/**")
        return out


def manifest(root, stage):
    path = Path(root) / "tests" / ("stage" + stage) / "stage.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def uses_stack(spec):
    if spec.get("setup") or spec.get("host") or spec.get("after") or spec.get("junit"):
        return True
    return any(g.get("service") == "tester" for g in spec.get("go", []))


def stage_inputs(root, stage, index):
    spec = manifest(root, stage)
    if spec is None:
        return ["**"], set(), None
    patterns = list(ALWAYS) + ["tests/stage" + stage + "/**"] + list(spec.get("inputs", []))
    packages, binaries = [], []
    for group in spec.get("go", []):
        packages.extend(group["packages"])
    services = set()
    if uses_stack(spec):
        parts = spec.get("stack", EVERYTHING)
        for part in set(parts) | set(STACK_BINARIES):
            services |= SERVICES.get(part, set())
        unknown = [p for p in parts if p not in BINARIES and p not in TREES]
        if unknown:
            raise SystemExit("unknown stack part in stage " + stage + ": " + ", ".join(unknown))
        patterns += STACK_FILES
        for part in sorted(set(parts) | set(STACK_BINARIES)):
            if part in BINARIES:
                binaries.extend(BINARIES[part])
            else:
                patterns.extend(TREES[part])
    files = index.closure(packages) if packages else set()
    if binaries:
        files |= index.closure(binaries, tests=False)
    if "**" in patterns:
        services = None
    return patterns, files, services


def inputs(root, stages):
    root = Path(root)
    universe = tracked(root)
    index = Index(root)
    out = {}
    for stage in stages:
        patterns, closure, services = stage_inputs(root, stage, index)
        everything = "**" in patterns
        trees = [c[:-2] for c in closure if c.endswith("/**")]
        chosen = []
        for path in universe:
            if path.startswith(OUTPUTS):
                continue
            if path in LOGS and path not in patterns:
                continue
            if everything or path in closure or any(matches(path, p) for p in patterns) or any(path.startswith(t) for t in trees):
                chosen.append(path)
        out[stage] = (chosen, services)
    return out


def fingerprints(root, stages):
    root = Path(root)
    digests = {}
    cache = {}

    def digest(path, services):
        if path.startswith(COMPOSE) and path.endswith(".yml"):
            text = compose_view((root / path).read_text(encoding="utf-8"), services)
            return hashlib.sha256(text.encode("utf-8")).hexdigest()
        if path not in cache:
            cache[path] = hashlib.sha256((root / path).read_bytes()).hexdigest()
        return cache[path]

    for stage, (chosen, services) in inputs(root, stages).items():
        total = hashlib.sha256()
        for path in chosen:
            total.update(path.encode("utf-8") + b"\0" + digest(path, services).encode("ascii") + b"\n")
        digests[stage] = {"digest": total.hexdigest(), "files": len(chosen)}
    return digests

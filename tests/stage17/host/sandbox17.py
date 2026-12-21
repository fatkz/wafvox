import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import lib

ROOT = lib.ROOT
SCRIPTS = ("backup.sh", "restore.sh", "compose.sh", "stack.sh", "preflight.sh", "smoke.sh", "upgrade.sh", "rollback.sh", "support.sh")
VOLUMES = ("secrets", "agentstate", "agentstate2", "workervault", "pgdata", "redisdata", "controlstate", "gocache")
SERVICES = ("postgres", "redis", "control", "shop", "agent", "agent2", "adapter", "nginx", "apache", "worker", "web")
BUILT = {"control": "local/waf-control:dev", "shop": "local/waf-shop:dev", "agent": "local/waf-agent:dev", "agent2": "local/waf-agent:dev", "adapter": "local/waf-adapter:dev", "worker": "local/waf-worker:dev", "web": "local/waf-web:dev"}
PINNED = {"postgres": "postgres:18", "redis": "valkey/valkey:9", "nginx": "nginx:1.30", "apache": "httpd:2.4"}
FAKE_DOCKER = r'''#!/usr/bin/env python3
import fcntl
import fnmatch
import hashlib
import json
import os
import shutil
import socket
import sys
import time
from pathlib import Path

top = Path(os.environ["FAKE_STATE"])
args = sys.argv[1:]
project = os.environ.get("COMPOSE_PROJECT_NAME") or "wafdemo"
state = top / project
state.mkdir(parents=True, exist_ok=True)
(state / "logs").mkdir(exist_ok=True)
LABEL = "label=com.docker.compose.project="


def load(name, default):
    path = state / name
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def save(name, value):
    (state / name).write_text(json.dumps(value, indent=1, sort_keys=True), encoding="utf-8")


def up(service):
    return containers.get(service, {}).get("status") == "running"


def load_top(name, default):
    path = top / name
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def save_images():
    (top / "images.json").write_text(json.dumps(images, indent=1, sort_keys=True), encoding="utf-8")


def of(name):
    path = top / name / "containers.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def listening(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.2)
        return probe.connect_ex(("127.0.0.1", port)) == 0


def settle(wanted):
    port = os.environ.get("FAKE_READY_PORT")
    if not port or project == "wafdemo":
        return
    ends = time.monotonic() + 10
    while listening(int(port)) != wanted and time.monotonic() < ends:
        time.sleep(0.05)


containers = load("containers.json", {})
images = load_top("images.json", {})
with open(top / "log", "a", encoding="utf-8") as log:
    log.write(" ".join(args) + " [control=" + ("up" if up("control") else "down") + " agents=" + ("up" if up("agent") or up("agent2") else "down") + "]\n")
fail = os.environ.get("FAKE_FAIL", "")
if fail and any(part and part in " ".join(args) for part in fail.split("||")):
    sys.stderr.write("simulated failure\n")
    sys.exit(1)


def volume(name):
    return top / "volumes" / name


def built(reference, label):
    return "sha256:" + hashlib.sha256((reference + "|" + label).encode()).hexdigest()


def tree_label(directory):
    path = Path(directory) / "VERSION_LABEL"
    return path.read_text(encoding="utf-8").strip() if path.exists() else "unlabelled"


def modules_of(directory):
    path = Path(directory) / "MODULES"
    return path.read_text(encoding="utf-8").strip() if path.exists() else tree_label(directory)


def definition(directory, everything=False):
    path = Path(directory) / "docker-compose.yml"
    services = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("service "):
            _, name, _, reference = line.split(" ")
            if everything or name != "setup":
                services[name] = reference
    return services


class Rows:
    def __enter__(self):
        self.handle = open(top / "data.lock", "w")
        fcntl.flock(self.handle, fcntl.LOCK_EX)
        path = state / "data"
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        self.value = json.loads(text) if text.strip().startswith("{") else None
        return self

    def __exit__(self, *problem):
        if self.value is not None and problem[0] is None:
            (state / "data").write_text(json.dumps(self.value), encoding="utf-8")
        self.handle.close()


def modern():
    return len(migrations()) >= 3


def panel_address():
    port = "8442"
    settings = Path(".env")
    if settings.is_file():
        for line in settings.read_text(encoding="utf-8").splitlines():
            if line.startswith("WEB_PORT="):
                port = line.split("=", 1)[1].strip() or port
    return (os.environ.get("DRILL_TOOL_SCHEME") or "https") + "://localhost:" + port


def convert(rows):
    rows["modern"] = True
    for email, role in rows.get("members", {}).items():
        if role == "billing":
            rows["members"][email] = "read_only"
    for item in rows.get("invitations", []):
        if item["role"] == "billing":
            item["role"] = "read_only"
    for email, role in rows.get("staff", {}).items():
        if role == "billing":
            rows["staff"][email] = "support"


def role_counts(rows):
    found = {}
    for role in rows.get("members", {}).values():
        found["memberships " + role] = found.get("memberships " + role, 0) + 1
    if rows.get("owner"):
        found["memberships owner"] = 1
    for item in rows.get("invitations", []):
        found["invitations " + item["role"]] = found.get("invitations " + item["role"], 0) + 1
    for role in rows.get("staff", {}).values():
        found["platform_staff " + role] = found.get("platform_staff " + role, 0) + 1
    return "".join(name + " " + str(count) + "\n" for name, count in sorted(found.items()))


def migrations():
    path = state / "migrations"
    return [line.split(" ") for line in path.read_text(encoding="utf-8").splitlines() if line.strip()] if path.exists() else []


def write_migrations(rows):
    (state / "migrations").write_text("".join(" ".join(row) + "\n" for row in rows), encoding="utf-8")


def start(service, reference, force):
    current = containers.get(service)
    wanted = images.get(reference, "sha256:pulled-" + hashlib.sha256(reference.encode()).hexdigest())
    images.setdefault(reference, wanted)
    if os.environ.get("FAKE_UNHEALTHY", "") == service:
        sys.stderr.write("container " + service + " is unhealthy\n")
        save("containers.json", containers)
        save_images()
        sys.exit(1)
    if current is None or force or current["image"] != wanted or current["reference"] != reference:
        serial = load("serial.json", 0) + 1
        save("serial.json", serial)
        containers[service] = {"id": "cid-" + service + "-" + str(serial), "image": wanted, "reference": reference, "status": "running", "health": "healthy"}
    else:
        current["status"] = "running"
        current["health"] = "healthy"


if args[:1] == ["version"]:
    print("28.0.4")
elif args[:2] == ["volume", "inspect"]:
    sys.exit(0 if volume(args[2]).is_dir() else 1)
elif args[:2] == ["volume", "rm"]:
    shutil.rmtree(volume(args[2]))
elif args[:2] in (["volume", "ls"], ["network", "ls"], ["ps", "-aq"], ["ps", "-q"]):
    wanted = [a[len(LABEL):] for a in args if a.startswith(LABEL)][0]
    if args[0] == "volume":
        names = [p.name for p in sorted((top / "volumes").iterdir()) if p.name.startswith(wanted + "_")] if (top / "volumes").is_dir() else []
    elif args[0] == "network":
        path = top / wanted / "networks"
        names = path.read_text(encoding="utf-8").split() if path.exists() else []
    else:
        names = [item["id"] for item in of(wanted).values() if args[1] == "-aq" or item["status"] == "running"]
    if names:
        print("\n".join(names))
elif args[:2] == ["rm", "-f"] or args[:2] == ["network", "rm"] or args[:2] == ["image", "rm"]:
    if args[:2] == ["image", "rm"]:
        images.pop(args[2], None)
        save_images()
elif args[:2] == ["image", "ls"]:
    pattern = [a[len("reference="):] for a in args if a.startswith("reference=")][0]
    template = args[args.index("--format") + 1] if "--format" in args else "{{.ID}}"
    shown = set()
    for name, identifier in sorted(images.items()):
        if fnmatch.fnmatchcase(name.rsplit(":", 1)[0], pattern):
            line = name + " " + identifier if ".Repository" in template and ".ID" in template else name if ".Repository" in template else identifier
            if line not in shown:
                shown.add(line)
                print(line)
elif args[:2] == ["system", "df"]:
    listed = [{"Name": p.name, "Size": "100MB"} for p in sorted((top / "volumes").iterdir())] if (top / "volumes").is_dir() else []
    print(json.dumps({"Images": [], "Containers": [], "Volumes": listed, "BuildCache": []}))
elif args[:1] == ["tag"]:
    source, target = args[1], args[2]
    identifier = images.get(source, source if source.startswith("sha256:") else None)
    if identifier is None:
        sys.exit(1)
    images[target] = identifier
    save_images()
elif args[:2] == ["image", "inspect"]:
    reference = args[-1]
    if reference not in images and reference not in images.values():
        sys.exit(1)
    print("104857600" if ".Size" in " ".join(args) else images.get(reference, reference))
elif args[:1] == ["inspect"]:
    template = args[2]
    target = args[3]
    found = [(name, item) for name, item in containers.items() if item["id"] == target]
    if not found:
        sys.exit(1)
    name, item = found[0]
    if "oneoff=" in template:
        print(name + " oneoff=False " + item["status"] + " " + item["health"] + " " + item["image"] + " " + item["reference"] + " " + item["id"])
    else:
        print(name + " state=" + item["status"] + " health=" + item["health"] + " restarts=0 started=2026-12-18T10:15:00.123456789Z image=" + item["image"])
elif args[:1] == ["run"] and "df" in args:
    print("Filesystem 1024-blocks Used Available Capacity Mounted on")
    print("overlay 104857600 1 " + (os.environ.get("FAKE_DOCKER_FREE_KB") or "83886080") + " 1% /")
elif args[:1] == ["run"]:
    mount = [a for a in args if ":/volume" in a][0].split(":")[0]
    script = args[-1]
    content = volume(mount) / "content"
    if "-cf -" in script:
        sys.stdout.buffer.write(content.read_bytes())
    else:
        sys.exit(2)
elif args[:1] == ["compose"]:
    rest = args[1:]
    if rest[:2] == ["version", "--short"]:
        print("2.32.4")
        sys.exit(0)
    directory = rest[rest.index("--project-directory") + 1]
    verbs = ("config", "ps", "exec", "run", "up", "down", "build", "pull", "stop", "start", "logs")
    index = min(rest.index(v) for v in verbs if v in rest)
    verb, tail = rest[index], rest[index + 1:]
    joined = " ".join(tail)
    defined = definition(directory)
    with_setup = definition(directory, True)
    if verb == "config":
        if "--services" in tail:
            print("\n".join(list(defined) + (["tester"] if "test" in rest[:index] else [])))
        elif "--images" in tail:
            print("\n".join(sorted(set(with_setup.values()))))
        else:
            print("name: " + project)
            print("services:")
            for name, reference in defined.items():
                print("  " + name + ":")
                print("    image: " + reference)
            print(os.environ.get("FAKE_CONFIG_EXTRA", ""))
    elif verb == "ps":
        wanted = [a for a in tail if not a.startswith("-") and a not in ("running",)]
        only_running = "--status" in tail
        everything = "-aq" in tail or "-a" in tail
        for name, item in sorted(containers.items()):
            if wanted and name not in wanted:
                continue
            if only_running and item["status"] != "running":
                continue
            if not everything and not only_running and item["status"] != "running":
                continue
            if "-q" in tail or "-aq" in tail:
                print(item["id"])
            else:
                print(name + "  " + item["status"] + "  127.0.0.1:8443->8443/tcp")
    elif verb == "exec":
        if "createdb" in joined and "sh" in tail:
            (state / "scratch").write_text("created", encoding="utf-8")
        elif "pg_dump" in tail:
            with Rows():
                dump = {"migrations": migrations(), "data": (state / "data").read_text(encoding="utf-8") if (state / "data").exists() else ""}
            sys.stdout.buffer.write(b"DUMP-PLAINTEXT-MARKER " + json.dumps(dump).encode())
        elif "pg_restore" in tail:
            raw = sys.stdin.buffer.read()
            if not raw.startswith(b"DUMP-PLAINTEXT-MARKER "):
                sys.exit(1)
            dump = json.loads(raw[len(b"DUMP-PLAINTEXT-MARKER "):])
            if "--list" in tail:
                print("; archive")
                print("1; TABLE waf")
            else:
                if (state / "migrations").exists() and migrations():
                    sys.stderr.write("schema waf already exists\n")
                    sys.exit(1)
                with Rows() as rows:
                    rows.value = None
                    write_migrations(dump["migrations"])
                    (state / "data").write_text(dump["data"], encoding="utf-8")
        elif "psql" in tail and "DROP SCHEMA" in joined:
            with Rows() as rows:
                rows.value = None
                write_migrations([])
                (state / "data").write_text("", encoding="utf-8")
        elif "psql" in tail and "waf.mailbox" in joined:
            with Rows() as rows:
                bodies = [item["body"] for item in (rows.value or {}).get("mailbox", []) if "'" + item["recipient"] + "'" in joined and item["kind"] == "invitation"]
            if bodies:
                print(bodies[-1])
        elif "psql" in tail and "platform_staff" in joined:
            with Rows() as rows:
                sys.stdout.write(role_counts(rows.value or {}))
        elif "psql" in tail and "count(*)" in joined:
            print(len(migrations()))
        elif "psql" in tail and "applied_at" in joined:
            for row in migrations():
                print(row[0] + " " + row[1] + " 2026-12-18 10:00:00+00")
        elif "psql" in tail and "schema_migrations" in joined:
            for row in migrations():
                print(" ".join(row))
        elif "--rdb -" in joined:
            sys.stdout.buffer.write(b"STATE-SNAPSHOT-PLAINTEXT-MARKER")
        elif "dbsize" in joined:
            print("12")
        elif "version" in tail:
            service = [a for a in tail if not a.startswith("-")][0]
            print("wafvox " + service + " " + containers.get(service, {}).get("image", "none")[7:19])
        else:
            sys.exit(2)
    elif verb == "run":
        if "staff" in tail:
            email, role = tail[-2], tail[-1]
            if role not in (("operator", "support") if modern() else ("operator", "billing", "support")):
                sys.stderr.write("role must be operator or support\n")
                sys.exit(1)
            with Rows() as rows:
                if rows.value is None or email not in rows.value.get("users", {}):
                    sys.stderr.write("no active account\n")
                    sys.exit(1)
                rows.value.setdefault("staff", {})[email] = role
            print("platform staff member assigned, role " + role)
        elif "setup-link" in tail:
            data = (state / "data").read_text(encoding="utf-8") if (state / "data").exists() else ""
            if '"users": {"' in data:
                print("the first administrator is already set up, no setup link was generated")
            else:
                print("first administrator setup link (valid for 30 minutes, single use):")
                print(panel_address() + "/setup?token=" + os.environ.get("FAKE_SETUP_CODE", "set_missing"))
        elif "audit" in tail:
            print('{"path":"agent/session/hmac.key","mode":"0400","sha256":"' + hashlib.sha256(b"secrets").hexdigest() + '"}')
        elif "export-ca" in tail:
            print("CERTIFICATE")
        elif "generate" in tail:
            (state / "generated").write_text(tree_label(directory), encoding="utf-8")
            folder = volume(project + "_secrets")
            if not folder.is_dir():
                folder.mkdir(parents=True)
                (folder / "content").write_bytes(b"VOLUME-secrets" * 20)
        elif "migrate" in tail and "PGDATABASE=wafscratch" in tail:
            if not (state / "scratch").exists():
                sys.stderr.write("could not connect to the database\n")
                sys.exit(1)
            print("migrations " + str(len(list((Path(directory) / "migrations").glob("*.sql")))) + ", applied in this run 0")
        elif "migrate" in tail:
            known = {}
            for path in sorted((Path(directory) / "migrations").glob("*.sql")):
                version, _, name = path.stem.partition("_")
                known[str(int(version))] = (name, hashlib.sha256(path.read_bytes()).hexdigest())
            rows = migrations()
            for row in rows:
                if row[0] not in known:
                    sys.stderr.write("database contains a migration newer than this version: " + row[0] + "\n")
                    sys.exit(1)
                if known[row[0]][1] != row[2]:
                    sys.stderr.write("applied migration has been modified: " + row[0] + "\n")
                    sys.exit(1)
            have = {row[0] for row in rows}
            added = 0
            for version in sorted(known, key=int):
                if version not in have:
                    rows.append([version, known[version][0], known[version][1]])
                    added += 1
            with Rows() as data:
                write_migrations(rows)
                if data.value is not None and len(rows) >= 3:
                    convert(data.value)
            print("migrations " + str(len(known)) + ", applied in this run " + str(added))
        elif "tester" in tail and not volume(project + "_secrets").is_dir():
            sys.stderr.write("failed to populate volume: subpath tester not found in volume " + project + "_secrets\n")
            sys.exit(1)
        elif "tester" in tail and tail[-2:] == ["mod", "download"]:
            folder = volume(project + "_gocache")
            folder.mkdir(parents=True, exist_ok=True)
            if not (folder / "content").exists():
                (folder / "content").write_bytes(b"VOLUME-gocache" * 20)
            with open(state / "modcache", "a", encoding="utf-8") as cache:
                cache.write(modules_of(directory) + "\n")
        elif "tester" in tail:
            with open(state / "checks", "a", encoding="utf-8") as checks:
                checks.write(("no-deps" if "--no-deps" in tail else "with-deps") + " control=" + ("up" if up("control") else "down") + " agents=" + ("up" if up("agent") and up("agent2") else "partial" if up("agent") or up("agent2") else "down") + " tree=" + tree_label(directory) + "\n")
            if not (up("agent") or up("agent2")):
                sys.stderr.write("gateway unreachable\n")
                sys.exit(1)
            time.sleep(float(os.environ.get("FAKE_TESTER_DELAY") or 0))
            print("ok")
        else:
            sys.exit(2)
    elif verb == "build":
        label = tree_label(directory)
        for reference in sorted(set(with_setup.values())):
            if reference.startswith("local/"):
                images[reference] = built(reference, label)
        save_images()
    elif verb == "pull":
        pass
    elif verb == "stop":
        for name in [a for a in tail if not a.startswith("-")]:
            if name in containers:
                containers[name]["status"] = "exited"
                containers[name]["health"] = "none"
        save("containers.json", containers)
    elif verb == "start":
        for name in [a for a in tail if not a.startswith("-")]:
            if name in containers:
                containers[name]["status"] = "running"
                containers[name]["health"] = "healthy"
        save("containers.json", containers)
    elif verb == "up":
        names = [a for a in tail if not a.startswith("-")]
        force = "--force-recreate" in tail
        cached = (state / "modcache").read_text(encoding="utf-8").split() if (state / "modcache").exists() else []
        if (not names or "control" in names) and modules_of(directory) not in cached:
            sys.stderr.write("container hooksim is unhealthy: the module cache lacks the modules of this version and its network has no way out\n")
            sys.exit(1)
        for name in names or list(defined):
            if name not in defined:
                sys.stderr.write("no such service: " + name + "\n")
                sys.exit(1)
            start(name, defined[name], force and bool(names))
        if "--remove-orphans" in tail:
            for name in [n for n in containers if n not in defined]:
                del containers[name]
        save("containers.json", containers)
        save_images()
        for name in ("secrets", "pgdata", "redisdata", "agentstate", "agentstate2", "workervault", "controlstate", "gocache"):
            folder = volume(project + "_" + name)
            if not folder.is_dir():
                folder.mkdir(parents=True)
                (folder / "content").write_bytes(("VOLUME-" + name).encode() * 20)
        (state / "networks").write_text(project + "_edge " + project + "_mesh\n", encoding="utf-8")
        (state / "started").write_text("1", encoding="utf-8")
        settle(True)
    elif verb == "logs":
        service = [a for a in tail if not a.startswith("-") and not a.isdigit()][-1]
        path = state / "logs" / service
        if path.exists():
            sys.stdout.write(path.read_text(encoding="utf-8"))
        else:
            print("2026-12-18T10:15:00.000000000Z " + service + " started")
    elif verb == "down":
        if "--remove-orphans" in tail or "--volumes" in tail:
            containers.clear()
            (state / "networks").unlink(missing_ok=True)
        else:
            for item in containers.values():
                item["status"] = "exited"
        save("containers.json", containers)
        if "--volumes" in tail and (top / "volumes").is_dir():
            for folder in list((top / "volumes").iterdir()):
                if folder.name.startswith(project + "_"):
                    shutil.rmtree(folder)
            for name in ("migrations", "data", "modcache", "generated", "scratch"):
                (state / name).unlink(missing_ok=True)
        (state / "started").unlink(missing_ok=True)
        settle(False)
else:
    sys.exit(2)
'''


def require(tool):
    if shutil.which(tool) is None:
        raise RuntimeError("INFRA-ERROR the " + tool + " command is required for this test and was not found")


def image(reference, label):
    return "sha256:" + hashlib.sha256((reference + "|" + label).encode()).hexdigest()


class Sandbox:
    def __init__(self):
        for tool in ("gpg", "sh", "make", "tar"):
            require(tool)
        self.base = Path(tempfile.mkdtemp(prefix="waf-upgrade-test-", dir="/tmp")).resolve()
        self.root = self.base / "repo"
        self.top = self.base / "state"
        self.state = self.top / "wafdemo"
        self.bin = self.base / "bin"
        self.passphrase = self.base / "operator-phrase"
        self.trees = self.base / "trees"
        (self.top / "volumes").mkdir(parents=True)
        (self.state / "logs").mkdir(parents=True)
        self.bin.mkdir()
        self.root.mkdir()
        fake = self.bin / "docker"
        fake.write_text(FAKE_DOCKER, encoding="utf-8")
        fake.chmod(0o755)
        self.passphrase.write_text("-".join(["operator", "supplied", "phrase", str(os.getpid())]) + "\n", encoding="utf-8")
        self.passphrase.chmod(0o600)

    def close(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def tree(self, label, migrations, services=None, extra=None):
        target = self.trees / label
        (target / "scripts").mkdir(parents=True)
        (target / "deploy" / "nginx").mkdir(parents=True)
        (target / "migrations").mkdir()
        (target / "tests" / "stage02").mkdir(parents=True)
        for name in SCRIPTS:
            source = ROOT / "scripts" / name
            if source.is_file():
                shutil.copy(source, target / "scripts" / name)
        shutil.copy(ROOT / "deploy" / "versions.env", target / "deploy" / "versions.env")
        shutil.copy(ROOT / ".env.example", target / ".env.example")
        (target / "deploy" / "nginx" / "nginx.conf").write_text("worker_processes " + label + ";\n", encoding="utf-8")
        chosen = dict(PINNED)
        chosen.update(BUILT)
        chosen.update(services or {})
        chosen["setup"] = "local/waf-setup:dev"
        lines = ["name: wafdemo", "release " + label] + ["service " + name + " image: " + reference for name, reference in chosen.items()]
        (target / "docker-compose.yml").write_text("\n".join(lines) + "\n", encoding="utf-8")
        (target / "VERSION_LABEL").write_text(label + "\n", encoding="utf-8")
        for number in range(1, migrations + 1):
            (target / "migrations" / ("%04d_step_%d.sql" % (number, number))).write_text("CREATE TABLE step_%d ();\n" % number, encoding="utf-8")
        for name, text in (extra or {}).items():
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return target

    def checkout(self, label):
        keep = {".local", ".env", ".git"}
        for entry in list(self.root.iterdir()):
            if entry.name in keep:
                continue
            if entry.is_dir():
                shutil.rmtree(entry)
            else:
                entry.unlink()
        shutil.copytree(self.trees / label, self.root, dirs_exist_ok=True)

    def install(self, label):
        self.checkout(label)
        source = self.trees / label
        containers = {}
        images = {}
        serial = 0
        definition = {}
        for line in (source / "docker-compose.yml").read_text(encoding="utf-8").splitlines():
            if line.startswith("service "):
                _, name, _, reference = line.split(" ")
                definition[name] = reference
        images[definition.pop("setup")] = image("local/waf-setup:dev", label)
        for name, reference in definition.items():
            serial += 1
            identifier = image(reference, label) if reference.startswith("local/") else "sha256:pulled-" + hashlib.sha256(reference.encode()).hexdigest()
            images[reference] = identifier
            containers[name] = {"id": "cid-" + name + "-" + str(serial), "image": identifier, "reference": reference, "status": "running", "health": "healthy"}
        (self.state / "modcache").write_text(label + "\n", encoding="utf-8")
        (self.state / "containers.json").write_text(json.dumps(containers), encoding="utf-8")
        (self.top / "images.json").write_text(json.dumps(images), encoding="utf-8")
        (self.state / "serial.json").write_text(str(serial), encoding="utf-8")
        (self.state / "networks").write_text("wafdemo_edge wafdemo_mesh\n", encoding="utf-8")
        rows = []
        for path in sorted((source / "migrations").glob("*.sql")):
            version, _, name = path.stem.partition("_")
            rows.append(str(int(version)) + " " + name + " " + hashlib.sha256(path.read_bytes()).hexdigest())
        (self.state / "migrations").write_text("\n".join(rows) + "\n", encoding="utf-8")
        (self.state / "data").write_text("rows written before the upgrade", encoding="utf-8")
        for name in VOLUMES:
            folder = self.top / "volumes" / ("wafdemo_" + name)
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "content").write_bytes(("VOLUME-" + name).encode() * 20)

    def run(self, script, *args, env=None, cwd=None):
        merged = {
            "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
            "HOME": str(self.base),
            "FAKE_STATE": str(self.top),
            "BACKUP_PASSPHRASE_FILE": str(self.passphrase),
        }
        merged.update(env or {})
        merged = {key: value for key, value in merged.items() if value is not None}
        path = script if os.path.isabs(str(script)) else str(self.root / "scripts" / script)
        return subprocess.run(["sh", path, *args], env=merged, capture_output=True, text=True, timeout=240, cwd=cwd)

    def log(self):
        path = self.top / "log"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def forget(self):
        (self.top / "log").unlink(missing_ok=True)
        (self.state / "checks").unlink(missing_ok=True)

    def checks(self):
        path = self.state / "checks"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def containers(self):
        return json.loads((self.state / "containers.json").read_text(encoding="utf-8"))

    def images(self):
        return json.loads((self.top / "images.json").read_text(encoding="utf-8"))

    def migrations(self):
        return [line.split(" ")[0] for line in (self.state / "migrations").read_text(encoding="utf-8").splitlines() if line.strip()]

    def data(self):
        return (self.state / "data").read_text(encoding="utf-8")

    def write(self, text):
        (self.state / "data").write_text(text, encoding="utf-8")

    def points(self):
        folder = self.root / ".local" / "upgrade" / "points"
        return sorted(p for p in folder.iterdir() if p.is_dir() and not p.name.endswith(".partial")) if folder.is_dir() else []

    def volumes(self):
        return {p.name: (p / "content").read_bytes() for p in sorted((self.top / "volumes").iterdir())}


def destructive(lines):
    return [line for line in lines if "volume rm" in line or re.search(r"\bdown\b", line.split(" [control=")[0]) or "--volumes" in line or " rm " in line.split(" [control=")[0] or "prune" in line]

import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import lib

ROOT = lib.ROOT
SCRIPTS = ("backup.sh", "restore.sh", "compose.sh", "stack.sh", "preflight.sh")
VOLUMES = ("secrets", "agentstate", "agentstate2", "workervault")
DATABASE = b"DATABASE-DUMP-PLAINTEXT-MARKER " * 40
SNAPSHOT = b"STATE-SNAPSHOT-PLAINTEXT-MARKER " * 40
FAKE_DOCKER = r'''#!/usr/bin/env python3
import hashlib
import os
import shutil
import sys
from pathlib import Path

state = Path(os.environ["FAKE_STATE"])
args = sys.argv[1:]
with open(state / "log", "a", encoding="utf-8") as log:
    log.write(" ".join(args) + "\n")
fail = os.environ.get("FAKE_FAIL", "")
if fail and fail in " ".join(args):
    sys.exit(1)
project = "wafdemo"
names = ("secrets", "pgdata", "redisdata", "agentstate", "agentstate2", "workervault")


def volume(name):
    return state / "volumes" / name


def running():
    path = state / "running"
    return path.read_text(encoding="utf-8").split() if path.exists() else []


def audit():
    path = volume(project + "_secrets") / "content"
    data = path.read_bytes() if path.exists() else b""
    extra = os.environ.get("FAKE_AUDIT_EXTRA", "")
    print('{"path":"agent/session/hmac.key","mode":"0400","uid":65532,"gid":65532,"sha256":"' + hashlib.sha256(data).hexdigest() + extra + '"}')


if args[:1] == ["version"]:
    print("28.0.4")
elif args[:2] == ["volume", "inspect"]:
    sys.exit(0 if volume(args[2]).is_dir() else 1)
elif args[:2] == ["volume", "rm"]:
    shutil.rmtree(volume(args[2]))
elif args[:1] == ["run"]:
    mount = [a for a in args if ":/volume" in a][0].split(":")[0]
    script = args[-1]
    content = volume(mount) / "content"
    if "ls -A" in script:
        if content.exists() and content.stat().st_size:
            print("content")
    elif "-cf -" in script:
        sys.stdout.buffer.write(content.read_bytes())
    elif "-xpf -" in script:
        if not volume(mount).is_dir():
            sys.exit(1)
        content.write_bytes(sys.stdin.buffer.read())
    else:
        sys.exit(2)
elif args[:1] == ["compose"]:
    rest = args[1:]
    if rest[:2] == ["version", "--short"]:
        print("2.32.4")
        sys.exit(0)
    verbs = ("config", "ps", "exec", "run", "up", "down", "build")
    index = min(rest.index(v) for v in verbs if v in rest)
    verb, tail = rest[index], rest[index + 1:]
    joined = " ".join(tail)
    if verb == "config":
        print("name: " + project)
    elif verb == "ps":
        wanted = [a for a in tail if not a.startswith("-") and a != "running"]
        for service in running():
            if not wanted or service in wanted:
                print("id-" + service)
    elif verb == "exec":
        if "sh" in tail and "createdb" in joined:
            (state / "scratch").write_text("created", encoding="utf-8")
        elif "pg_dump" in tail:
            sys.stdout.buffer.write((state / "db").read_bytes())
        elif "pg_restore" in tail:
            (state / "db.restored").write_bytes(sys.stdin.buffer.read())
        elif "psql" in tail and "count(*)" in joined:
            print("7")
        elif "psql" in tail:
            pass
        elif "--rdb -" in joined:
            sys.stdout.buffer.write((state / "rdb").read_bytes())
        elif "dbsize" in joined:
            print("12")
        else:
            sys.exit(2)
    elif verb == "run":
        if "audit" in tail:
            audit()
        elif "export-ca" in tail:
            print("CERTIFICATE")
        elif "redis" in tail:
            (state / "rdb.loaded").write_bytes(sys.stdin.buffer.read())
            print("12")
    elif verb == "up":
        if "--no-start" in tail:
            for name in names:
                volume(project + "_" + name).mkdir(parents=True, exist_ok=True)
        else:
            services = [a for a in tail if not a.startswith("-")] or ["postgres", "redis", "control", "agent"]
            (state / "running").write_text("\n".join(sorted(set(running() + services))), encoding="utf-8")
            if "postgres" in services:
                (volume(project + "_pgdata") / "content").write_bytes(b"cluster")
    elif verb == "down":
        (state / "running").write_text("", encoding="utf-8")
else:
    sys.exit(2)
'''


def require(tool):
    if shutil.which(tool) is None:
        raise RuntimeError("INFRA-ERROR the " + tool + " command is required for this test and was not found")


class Sandbox:
    def __init__(self, template=None):
        for tool in ("gpg", "sh", "make"):
            require(tool)
        self.base = Path(tempfile.mkdtemp(prefix="waf-backup-test-", dir="/tmp"))
        self.root = self.base / "repo"
        self.state = self.base / "state"
        self.bin = self.base / "bin"
        self.out = self.base / "backups"
        self.passphrase = self.base / "passphrase"
        if template is not None:
            shutil.copytree(template.base, self.base, dirs_exist_ok=True)
            return
        (self.root / "scripts").mkdir(parents=True)
        (self.root / "deploy").mkdir()
        for name in SCRIPTS:
            shutil.copy(ROOT / "scripts" / name, self.root / "scripts" / name)
        shutil.copy(ROOT / "deploy" / "versions.env", self.root / "deploy" / "versions.env")
        shutil.copy(ROOT / ".env.example", self.root / ".env.example")
        (self.state / "volumes").mkdir(parents=True)
        self.bin.mkdir()
        fake = self.bin / "docker"
        fake.write_text(FAKE_DOCKER, encoding="utf-8")
        fake.chmod(0o755)
        self.passphrase.write_text("-".join(["operator", "supplied", "phrase", str(os.getpid())]) + "\n", encoding="utf-8")
        self.passphrase.chmod(0o600)

    def close(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def volume(self, name):
        return self.state / "volumes" / ("wafdemo_" + name)

    def payload(self, name):
        return ("VOLUME-" + name.upper() + "-PLAINTEXT-MARKER ").encode() * 30

    def populate(self):
        (self.state / "db").write_bytes(DATABASE)
        (self.state / "rdb").write_bytes(SNAPSHOT)
        for name in VOLUMES:
            self.volume(name).mkdir(parents=True, exist_ok=True)
            (self.volume(name) / "content").write_bytes(self.payload(name))
        self.volume("pgdata").mkdir(parents=True, exist_ok=True)
        (self.volume("pgdata") / "content").write_bytes(b"cluster")
        self.volume("redisdata").mkdir(parents=True, exist_ok=True)
        (self.volume("redisdata") / "content").write_bytes(b"aof")
        (self.state / "running").write_text("postgres\nredis\ncontrol\nagent", encoding="utf-8")

    def wipe(self):
        shutil.rmtree(self.state / "volumes")
        (self.state / "volumes").mkdir()
        (self.state / "running").write_text("", encoding="utf-8")
        for name in ("db.restored", "rdb.loaded", "log"):
            (self.state / name).unlink(missing_ok=True)

    def run(self, script, *args, env=None):
        merged = {
            "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
            "HOME": str(self.base),
            "FAKE_STATE": str(self.state),
            "BACKUP_PASSPHRASE_FILE": str(self.passphrase),
        }
        merged.update(env or {})
        merged = {key: value for key, value in merged.items() if value is not None}
        return subprocess.run(["sh", str(self.root / "scripts" / script), *args], env=merged, capture_output=True, text=True, timeout=180)

    def log(self):
        path = self.state / "log"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def backup(self):
        proc = self.run("backup.sh", "--output", str(self.out))
        if proc.returncode != 0:
            raise AssertionError("backup failed\n" + proc.stdout[-800:] + proc.stderr[-800:])
        made = sorted(p for p in self.out.iterdir() if p.is_dir())
        return made[-1]


def manifest(directory):
    files = {}
    fields = {}
    for line in (directory / "MANIFEST").read_text(encoding="utf-8").splitlines():
        parts = line.split(" ")
        if parts[0] == "file":
            files[parts[3]] = (parts[1], int(parts[2]))
        else:
            fields[parts[0] + ("-" + parts[1] if parts[0] == "note" else "")] = parts[-1]
    return fields, files


def mutating(lines):
    return [line for line in lines if any(word in line for word in (" up ", " down", "volume rm", "-xpf -", "pg_restore", "DROP SCHEMA", " migrate", " build")) or line.endswith(" up")]


class Backup(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        self.addCleanup(self.box.close)
        self.box.populate()

    def test_nothing_is_written_without_an_encryption_key(self):
        proc = self.box.run("backup.sh", "--output", str(self.box.out), env={"BACKUP_PASSPHRASE_FILE": None})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("nothing is written without encryption", proc.stderr)
        self.assertFalse(self.box.out.exists())
        self.assertEqual(self.box.log(), [])
        both = self.box.run("backup.sh", "--output", str(self.box.out), env={"BACKUP_RECIPIENT": "age1example"})
        self.assertNotEqual(both.returncode, 0)
        self.assertFalse(self.box.out.exists())

    def test_passphrase_file_readable_by_others_is_refused(self):
        self.box.passphrase.chmod(0o644)
        proc = self.box.run("backup.sh", "--output", str(self.box.out))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("must not be readable by group or others", proc.stderr)
        self.assertFalse(self.box.out.exists())

    def test_backup_holds_every_part_encrypted_with_matching_checksums(self):
        made = self.box.backup()
        fields, files = manifest(made)
        self.assertEqual(fields["format"], "1")
        self.assertEqual(fields["project"], "wafdemo")
        self.assertEqual(fields["encryption"], "gpg")
        self.assertEqual(fields["note-migrations"], "7")
        self.assertEqual(fields["note-state-keys"], "12")
        expected = {"postgres.dump.enc", "valkey.rdb.enc", "secrets.audit.enc"} | {"volume-" + name + ".tar.enc" for name in VOLUMES}
        self.assertEqual(set(files), expected)
        self.assertEqual({p.name for p in made.iterdir()}, expected | {"MANIFEST"})
        for name, (digest, size) in files.items():
            data = (made / name).read_bytes()
            self.assertEqual(len(data), size, name)
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest, name)
            self.assertNotIn(b"PLAINTEXT-MARKER", data, name)
            self.assertNotIn(b"sha256", data, name)
            self.assertEqual(stat.S_IMODE((made / name).stat().st_mode) & 0o077, 0, name)
        self.assertEqual(stat.S_IMODE(made.stat().st_mode) & 0o077, 0)
        self.assertFalse(list(self.box.out.glob("*.partial")))
        log = "\n".join(self.box.log())
        self.assertIn("exec -T --user postgres postgres pg_dump --no-password -U postgres -d waf --format=custom", log)
        self.assertIn("wafdemo_secrets:/volume:ro", log)
        self.assertEqual(mutating(self.box.log()), [])

    def test_failed_source_leaves_no_backup_behind(self):
        for broken in ("pg_dump", "--rdb -", "wafdemo_workervault:/volume", "audit"):
            proc = self.box.run("backup.sh", "--output", str(self.box.out), env={"FAKE_FAIL": broken})
            self.assertNotEqual(proc.returncode, 0, broken)
            self.assertIn("backup error", proc.stderr, broken)
            self.assertEqual([p.name for p in self.box.out.iterdir()], [], broken)

    def test_backup_needs_running_data_services_and_can_skip_the_state_store(self):
        (self.box.state / "running").write_text("postgres", encoding="utf-8")
        proc = self.box.run("backup.sh", "--output", str(self.box.out))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("redis service is not running", proc.stderr)
        proc = self.box.run("backup.sh", "--output", str(self.box.out), "--skip-state")
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        fields, files = manifest(sorted(self.box.out.iterdir())[-1])
        self.assertNotIn("valkey.rdb.enc", files)
        self.assertEqual(fields["note-state-keys"], "skipped")


class Restore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.golden = Sandbox()
        cls.addClassCleanup(cls.golden.close)
        cls.golden.populate()
        cls.golden.backup()

    def setUp(self):
        self.box = Sandbox(self.golden)
        self.addCleanup(self.box.close)
        self.made = sorted(p for p in self.box.out.iterdir() if p.is_dir())[-1]
        (self.box.state / "log").unlink(missing_ok=True)

    def test_restore_into_an_empty_installation_brings_back_every_part(self):
        self.box.wipe()
        proc = self.box.run("restore.sh", str(self.made))
        self.assertEqual(proc.returncode, 0, proc.stdout[-1500:] + proc.stderr[-1500:])
        for name in VOLUMES:
            self.assertEqual((self.box.volume(name) / "content").read_bytes(), self.box.payload(name), name)
        self.assertEqual((self.box.state / "db.restored").read_bytes(), DATABASE)
        self.assertEqual((self.box.state / "rdb.loaded").read_bytes(), SNAPSHOT)
        log = self.box.log()
        order = [next(i for i, line in enumerate(log) if needle in line) for needle in ("up --no-start", "wafdemo_secrets:/volume ", " setup audit", "--entrypoint sh redis", "up -d --wait --quiet-pull postgres redis", "DROP SCHEMA IF EXISTS waf CASCADE", "pg_restore --no-password --exit-on-error --single-transaction")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(len([line for line in log if line.endswith("run --rm -T migrate")]), 3)
        self.assertIn("identical to the recorded listing", proc.stdout)
        self.assertRegex(proc.stdout, r"Migrations now\s+7")
        self.assertRegex(proc.stdout, r"State keys loaded\s+12")
        self.assertNotIn("PLAINTEXT-MARKER", proc.stdout + proc.stderr)

    def test_non_empty_installation_is_refused_and_left_untouched(self):
        before = {name: (self.box.volume(name) / "content").read_bytes() for name in VOLUMES + ("pgdata", "redisdata")}
        (self.box.state / "log").unlink(missing_ok=True)
        proc = self.box.run("restore.sh", str(self.made))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not empty", proc.stderr)
        self.assertIn("--overwrite", proc.stderr)
        self.assertEqual(mutating(self.box.log()), [])
        after = {name: (self.box.volume(name) / "content").read_bytes() for name in before}
        self.assertEqual(before, after)
        (self.box.state / "running").write_text("", encoding="utf-8")
        proc = self.box.run("restore.sh", str(self.made))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("volume:pgdata", proc.stderr)
        self.assertEqual(mutating(self.box.log()), [])

    def test_overwrite_replaces_the_existing_installation(self):
        for name in VOLUMES:
            (self.box.volume(name) / "content").write_bytes(b"newer and unwanted")
        proc = self.box.run("restore.sh", "--overwrite", str(self.made))
        self.assertEqual(proc.returncode, 0, proc.stdout[-1500:] + proc.stderr[-1500:])
        log = "\n".join(self.box.log())
        self.assertIn("--profile setup down --remove-orphans", log)
        for name in VOLUMES + ("pgdata", "redisdata"):
            self.assertIn("volume rm wafdemo_" + name, log)
        for name in VOLUMES:
            self.assertEqual((self.box.volume(name) / "content").read_bytes(), self.box.payload(name), name)

    def test_tampered_or_incomplete_backup_is_rejected_before_any_change(self):
        self.box.wipe()
        target = self.made / "volume-secrets.tar.enc"
        original = target.read_bytes()
        target.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        proc = self.box.run("restore.sh", str(self.made))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("does not match its recorded checksum", proc.stderr)
        self.assertEqual(self.box.log(), [])
        target.write_bytes(original)
        (self.made / "postgres.dump.enc").unlink()
        proc = self.box.run("restore.sh", str(self.made))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("missing", proc.stderr)
        self.assertEqual(self.box.log(), [])

    def test_wrong_key_is_detected_before_any_change(self):
        self.box.wipe()
        other = self.box.base / "other"
        other.write_text("a different phrase\n", encoding="utf-8")
        other.chmod(0o600)
        proc = self.box.run("restore.sh", str(self.made), env={"BACKUP_PASSPHRASE_FILE": str(other)})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("could not be decrypted", proc.stderr)
        self.assertEqual(self.box.log(), [])
        missing = self.box.run("restore.sh", str(self.made), env={"BACKUP_PASSPHRASE_FILE": None})
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("BACKUP_PASSPHRASE_FILE", missing.stderr)

    def test_restore_stops_when_the_secrets_volume_differs_from_the_listing(self):
        self.box.wipe()
        proc = self.box.run("restore.sh", str(self.made), env={"FAKE_AUDIT_EXTRA": "00"})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("differs from the recorded listing", proc.stderr)
        log = "\n".join(self.box.log())
        self.assertNotIn("pg_restore", log)
        self.assertNotIn("up -d", log)

    def test_state_store_can_be_left_out_on_restore(self):
        self.box.wipe()
        proc = self.box.run("restore.sh", "--skip-state", str(self.made))
        self.assertEqual(proc.returncode, 0, proc.stdout[-1500:] + proc.stderr[-1500:])
        self.assertFalse((self.box.state / "rdb.loaded").exists())
        self.assertRegex(proc.stdout, r"State keys loaded\s+skipped")
        self.assertEqual((self.box.state / "db.restored").read_bytes(), DATABASE)

import fcntl
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import unittest
import urllib.parse
from http.server import ThreadingHTTPServer
from pathlib import Path

import lib
import sandbox17
from test_drilltool import SETUP_CODE, STARTER, Handler, Product

ROOT = lib.ROOT
LOCK = threading.Lock()
BASE_PORTS = {"web": 8442, "control": 8443, "agent": 9443, "nginx": 9444, "apache": 9445, "adapter": 9446}


class Stored(Handler):
    folder = None
    role = "control"
    sessions = {}

    def running(self, *names):
        path = self.folder / "containers.json"
        containers = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        return any(containers.get(name, {}).get("status") == "running" for name in names)

    def modern(self):
        path = self.folder / "migrations"
        return path.exists() and len([line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]) >= 3

    def route(self, method):
        with LOCK, open(self.folder.parent / "data.lock", "w") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            path = urllib.parse.urlsplit(self.path).path
            if self.role == "web" and not (path.startswith("/api/") or path == "/setup"):
                return self.reply(200 if self.running("web") else 503, {})
            if self.role == "web" and not self.running("web"):
                return self.reply(503, {})
            if path in ("/search", "/drill") and not self.running("agent", "agent2"):
                return self.reply(502, {})
            if path not in ("/search", "/drill") and not self.running("control"):
                return self.reply(503, {})
            product = Product()
            store = self.folder / "data"
            text = store.read_text(encoding="utf-8") if store.exists() else ""
            if text.strip().startswith("{"):
                product.restore(json.loads(text))
            product.modern = self.modern()
            product.sessions = type(self).sessions
            self.product = product
            Handler.route(self, method)
            store.write_text(json.dumps(product.snapshot()), encoding="utf-8")


class Installation(threading.Thread):
    def __init__(self, folder, offset):
        super().__init__(daemon=True)
        self.folder = folder
        self.offset = offset
        self.halt = threading.Event()
        self.servers = []
        self.problem = ""

    def open(self):
        sessions = {}
        for role, port in BASE_PORTS.items():
            handler = type("Bound", (Stored,), {"folder": self.folder, "role": role, "sessions": sessions})
            server = ThreadingHTTPServer(("127.0.0.1", port + self.offset), handler)
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.servers.append(server)

    def close(self):
        for server in sorted(self.servers, key=lambda item: item.server_port == BASE_PORTS["control"] + self.offset):
            server.shutdown()
            server.server_close()
        self.servers = []

    def run(self):
        try:
            while not self.halt.is_set():
                wanted = (self.folder / "started").exists()
                if wanted and not self.servers:
                    self.open()
                if not wanted and self.servers:
                    self.close()
                time.sleep(0.02)
        except OSError as err:
            self.problem = str(err)
        finally:
            self.close()


def free_offset():
    for offset in range(21000, 41000, 137):
        try:
            for port in list(BASE_PORTS.values()) + [9447]:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                    probe.bind(("127.0.0.1", port + offset))
        except OSError:
            continue
        return offset
    raise RuntimeError("INFRA-ERROR no free range of local ports was found for the drill test")


class DrillFlow(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        for tool in ("git", "gpg", "python3"):
            sandbox17.require(tool)
        self.box = sandbox17.Sandbox()
        self.addCleanup(self.box.close)
        self.repo = self.box.root
        self.commit("v1", 2, "Stage 11: earlier version", scripts=("compose.sh", "stack.sh", "preflight.sh", "smoke.sh", "backup.sh", "restore.sh"), first=True)
        self.commit("v2", 4, "Stage 16: current version", scripts=sandbox17.SCRIPTS + ("drill.sh",))
        self.earlier = self.git("rev-parse", "HEAD~1")
        self.box.install("v2")
        self.offset = free_offset()
        self.project = self.box.top / "wafdrill"
        self.project.mkdir(parents=True)
        self.installation = Installation(self.project, self.offset)
        self.installation.start()
        self.addCleanup(self.installation.join, 5)
        self.addCleanup(self.installation.halt.set)
        self.drill_dir = self.repo / ".local" / "drill"
        self.install = self.drill_dir / "install"
        self.env = {
            "PATH": str(self.box.bin) + os.pathsep + os.environ["PATH"],
            "HOME": str(self.box.base),
            "FAKE_STATE": str(self.box.top),
            "FAKE_SETUP_CODE": SETUP_CODE,
            "FAKE_READY_PORT": str(8443 + self.offset),
            "FAKE_TESTER_DELAY": "1.6",
            "DRILL_TOOL_SCHEME": "http",
            "DRILL_EVENT_WAIT": "3",
            "DRILL_USAGE_WAIT": "3",
            "DRILL_AGENT_WAIT": "3",
            "DRILL_POLL": "0.2",
            "DRILL_PORT_OFFSET": str(self.offset),
            "DRILL_FROM": self.earlier,
            "DRILL_DOCKER_DISK": "separate",
            "DRILL_DISK_RESERVE_MB": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
        }

    def git(self, *args):
        proc = subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=drill", "-c", "user.email=drill@example.com", *args], capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError("INFRA-ERROR git " + " ".join(args) + " failed " + proc.stderr[-300:])
        return proc.stdout.strip()

    def commit(self, label, migrations, subject, scripts, first=False):
        self.box.tree(label, migrations)
        tree = self.box.trees / label
        for path in (tree / "scripts").iterdir():
            path.unlink()
        for name in scripts:
            shutil.copy(ROOT / "scripts" / name, tree / "scripts" / name)
        if "drill.sh" in scripts:
            helper = tree / "tests" / "stage17" / "drill"
            helper.mkdir(parents=True)
            shutil.copy(ROOT / "tests" / "stage17" / "drill" / "drilltool.py", helper / "drilltool.py")
            self.assertIn("go mod download", (tree / "scripts" / "stack.sh").read_text(encoding="utf-8"))
        else:
            stack = tree / "scripts" / "stack.sh"
            kept = [line for line in stack.read_text(encoding="utf-8").splitlines() if "module cache" not in line and "go mod download" not in line]
            stack.write_text("\n".join(kept) + "\n", encoding="utf-8")
        (tree / "internal" / "starter").mkdir(parents=True)
        (tree / "internal" / "starter" / "starter.json").write_text(json.dumps(STARTER), encoding="utf-8")
        (tree / ".gitignore").write_text(".env\n.local/\nreports/\n__pycache__/\n", encoding="utf-8")
        self.box.checkout(label)
        if first:
            self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", subject)

    def drill(self, step, **extra):
        env = dict(self.env)
        env.update(extra)
        env = {key: value for key, value in env.items() if value is not None}
        return subprocess.run(["sh", str(self.repo / "scripts" / "drill.sh"), step], env=env, capture_output=True, text=True, timeout=600)

    def result(self, step):
        return json.loads((self.repo / "reports" / "drill" / (step + ".json")).read_text(encoding="utf-8"))

    def labelled(self, kind):
        proc = subprocess.run(["docker", kind, "ls", "-q", "--filter", "label=com.docker.compose.project=wafdrill"], env=self.env, capture_output=True, text=True)
        return proc.stdout.split()

    def ok(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stdout[-3000:] + "\n" + proc.stderr[-3000:])
        return proc.stdout

    def development(self):
        return {name: identifier for name, identifier in self.box.images().items() if name.startswith("local/waf-")}

    def drill_images(self):
        return sorted(name for name in self.box.images() if name.startswith("local/wafdrill-"))

    def commands(self):
        return [line.split(" [control=")[0] for line in self.box.log() if str(self.install) in line]

    def test_every_step_from_park_to_restore(self):
        volumes = self.box.volumes()
        running = self.box.containers()
        images = self.development()
        self.assertEqual(len(images), 7)
        parked = self.ok(self.drill("park"))
        for needle in ("Disk estimate for the drill, an upper bound and not a measurement", "images          3824 MiB", "reserve         1 MiB", "Docker storage  needs"):
            self.assertIn(needle, parked)
        self.assertEqual(self.box.containers(), {})
        self.assertEqual(self.box.volumes(), volumes)
        self.assertTrue((self.drill_dir / "state" / "parked").is_file())
        self.assertTrue(json.loads((self.repo / "reports" / "drill" / "disk.json").read_text(encoding="utf-8"))["enough"])

        self.ok(self.drill("clean"))
        clean = self.result("clean")
        self.assertEqual((clean["status"], clean["project"]), ("passed", "wafdrill"))
        self.assertEqual(clean["details"]["installation"]["migrations"], 4)
        self.assertEqual(sorted(clean["details"]["installation"]["entries"]), ["adapter", "agent", "apache", "nginx"])
        self.assertIn("wafdrill_gocache", clean["details"]["installation"]["volumes_created"])
        self.assertEqual(clean["details"]["installation"]["volumes_before"], 0)
        settings = (self.install / ".env").read_text(encoding="utf-8")
        self.assertIn("COMPOSE_PROJECT_NAME=wafdrill\n", settings)
        self.assertIn("CONTROL_PORT=" + str(8443 + self.offset) + "\n", settings)
        self.assertIn("CELERIS_API_KEY=\n", settings)
        self.assertEqual(settings.count("CONTROL_PORT="), 1)
        self.assertNotIn("SUBNET", settings)
        compose = (self.install / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("image: local/wafdrill-control:dev", compose)
        self.assertNotIn("local/waf-", compose)
        self.assertIn("local/wafdrill-control:dev", self.drill_images())
        self.assertEqual(self.development(), images)
        log = (self.drill_dir / "logs" / "clean-demo.log").read_text(encoding="utf-8")
        self.assertIn("token=[redacted]", log)
        self.assertIn("Preparing the module cache of the local test helpers", log)
        self.assertNotIn(SETUP_CODE, log)
        self.assertFalse((self.drill_dir / "logs" / "clean-demo.raw").exists())
        self.assertTrue(self.labelled("volume"))

        self.ok(self.drill("remove"))
        self.assertEqual(self.result("remove")["status"], "passed")
        self.assertEqual(self.labelled("volume") + self.labelled("network"), [])
        self.assertEqual(self.drill_images(), [])
        self.assertFalse(self.install.exists())
        self.assertFalse((self.drill_dir / "trees").exists())
        self.assertEqual(self.box.volumes(), volumes)

        self.box.forget()
        old = self.ok(self.drill("old"))
        state = self.drill_dir / "state"
        self.assertEqual((state / "from").read_text(encoding="utf-8").strip(), self.earlier)
        self.assertIn("the starting version cannot start its local test helpers from an empty module cache", old)
        commands = self.commands()
        order = [next(index for index, line in enumerate(commands) if needle in line) for needle in ("config --images", "--profile setup build", "setup generate", "tester go mod download", "up -d --wait --quiet-pull --remove-orphans")]
        self.assertEqual(order, sorted(order), commands)
        self.assertFalse((self.install / "scripts" / "upgrade.sh").exists())
        self.assertEqual(len(list((self.install / "migrations").glob("*.sql"))), 2)
        self.assertIn("Seeded on the starting version: account, organisation, project, environment, site, policy draft, policy version, policy published to the agents of the demo site", old)
        self.assertIn("member with role billing", old)
        self.assertIn("Not seeded: alert rules (", old)
        self.assertIn("refusal record (the starting version answers 404 for the usage ledger", old)
        seeded = self.result("old")
        self.assertEqual(seeded["status"], "passed")
        self.assertIn("refusal record", seeded["details"]["user-data"]["not_seeded"])
        self.assertEqual(seeded["details"]["member"]["member_role"], "billing")
        seed = json.loads((state / "seed.json").read_text(encoding="utf-8"))
        self.assertIsNone(seed["refusal"])
        self.assertEqual((state / "roles-before").read_text(encoding="utf-8"), "invitations billing 1\nmemberships billing 1\nmemberships owner 1\nplatform_staff billing 1\n")
        self.assertFalse((state / "mail").exists())

        self.ok(self.drill("upgrade"))
        upgrade = self.result("upgrade")
        self.assertEqual(upgrade["status"], "passed")
        self.assertEqual(upgrade["from"], self.earlier)
        data = upgrade["details"]["user-data"]
        self.assertEqual((data["migrations_before"], data["migrations_after"]), (2, 4))
        self.assertEqual(data["roles"], {"converted": True, "member_role": "read_only", "pending_invitation_role": "read_only", "staff_converted": True, "rows_with_removed_role": 0})
        self.assertEqual(data["seeded_policy_running_on"], ["demo-1", "demo-2"])
        self.assertGreaterEqual(data["new_features"]["usage_requests"], 1)
        self.assertGreaterEqual(data["new_features"]["default_alert_rules"], 1)
        self.assertEqual(upgrade["details"]["enforcement"]["fail_open"], 0)
        self.assertGreaterEqual(upgrade["details"]["enforcement"]["proven_while_control_down"], 1)
        self.assertEqual((state / "roles-after").read_text(encoding="utf-8"), "invitations read_only 1\nmemberships owner 1\nmemberships read_only 1\nplatform_staff support 1\n")
        self.assertTrue((self.install / "scripts" / "upgrade.sh").exists())
        self.assertEqual(len(list((self.install / "migrations").glob("*.sql"))), 4)
        self.assertIn("COMPOSE_PROJECT_NAME=wafdrill\n", (self.install / ".env").read_text(encoding="utf-8"))
        self.assertEqual(self.development(), images)

        self.ok(self.drill("rollback"))
        rollback = self.result("rollback")
        self.assertEqual(rollback["status"], "passed")
        self.assertEqual(rollback["details"]["user-data"]["migrations"], 2)
        self.assertEqual(rollback["details"]["user-data"]["member_role"], "billing")
        self.assertEqual(rollback["details"]["user-data"]["lost_as_announced"], "rev-2")
        self.assertEqual((state / "roles-rolled-back").read_text(encoding="utf-8"), (state / "roles-before").read_text(encoding="utf-8"))
        self.assertFalse((self.install / "scripts" / "upgrade.sh").exists())
        drill_containers = json.loads((self.project / "containers.json").read_text(encoding="utf-8"))
        self.assertEqual(drill_containers["control"]["image"], sandbox17.image("local/wafdrill-control:dev", "v1"))

        removed = self.ok(self.drill("remove"))
        self.assertIn("the development images are unchanged", removed)
        self.assertEqual(self.labelled("volume") + self.labelled("network"), [])
        self.assertEqual(self.drill_images(), [])
        self.assertFalse(self.install.exists())
        self.assertFalse((state / "credentials.json").exists())
        self.assertFalse((state / "backup-phrase").exists())
        self.assertEqual(self.development(), images)

        status = self.ok(self.drill("status"))
        self.assertEqual(status.split("\n")[:5], ["clean passed", "old passed", "upgrade passed", "rollback passed", "remove passed"])

        restored = self.ok(self.drill("restore"))
        self.assertIn("the development images are unchanged", restored)
        self.assertFalse((state / "parked").exists())
        again = self.box.containers()
        self.assertEqual(sorted(again), sorted(running))
        self.assertEqual(again["control"]["image"], images["local/waf-control:dev"])
        self.assertEqual(self.development(), images)
        self.assertEqual(self.box.volumes(), volumes)
        commands = "\n".join(line.split(" [control=")[0] for line in self.box.log())
        self.assertNotIn("volume rm wafdemo_", commands)
        self.assertNotIn("image rm local/waf-", commands)
        self.assertNotIn("prune", commands)

    def test_failed_step_is_recorded_and_everything_it_left_is_removed(self):
        images = self.development()
        self.ok(self.drill("park"))
        failed = self.drill("clean", FAKE_FAIL="-T --quiet-pull tester go test")
        self.assertEqual(failed.returncode, 1, failed.stdout + failed.stderr)
        self.assertNotIn(lib.INFRA_MARKER, failed.stderr)
        self.assertIn("the demo of the clean installation failed", failed.stderr)
        self.assertNotIn(SETUP_CODE, failed.stdout + failed.stderr)
        self.assertEqual(self.result("clean")["status"], "failed")
        self.assertTrue(self.drill_images())
        again = self.drill("clean")
        self.assertEqual(again.returncode, 3, again.stdout + again.stderr)
        self.assertIn(lib.INFRA_MARKER, again.stderr)
        self.assertIn("left from an earlier drill", again.stderr)
        self.ok(self.drill("remove"))
        self.assertEqual(self.drill_images(), [])
        self.assertEqual(self.labelled("volume") + self.labelled("network"), [])
        self.assertFalse(self.install.exists())
        self.assertEqual(self.development(), images)
        self.ok(self.drill("clean"))
        self.assertEqual(self.result("clean")["status"], "passed")
        self.ok(self.drill("remove"))

    def test_too_little_disk_stops_the_drill_before_anything_is_touched(self):
        running = self.box.containers()
        proc = self.drill("park", FAKE_DOCKER_FREE_KB="1000000")
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertIn(lib.INFRA_MARKER, proc.stderr)
        self.assertIn("not enough free disk space", proc.stderr)
        self.assertIn("free 976 MiB", proc.stdout)
        self.assertEqual(self.box.containers(), running)
        self.assertFalse((self.drill_dir / "state" / "parked").exists())
        self.assertFalse(json.loads((self.repo / "reports" / "drill" / "disk.json").read_text(encoding="utf-8"))["enough"])
        stated = self.ok(self.drill("park", FAKE_DOCKER_FREE_KB="1000000", DRILL_DISK_ASSUME_MB="900"))
        self.assertIn("900 MiB, given by the operator", stated)
        proc = self.drill("clean", FAKE_DOCKER_FREE_KB="1000000")
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertEqual(self.labelled("volume"), [])
        self.assertEqual(self.drill_images(), [])

    def test_running_development_installation_blocks_the_drill_until_parked(self):
        proc = self.drill("clean")
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertIn(lib.INFRA_MARKER, proc.stderr)
        self.assertIn("park", proc.stderr)
        self.assertEqual(self.labelled("volume"), [])
        proc = self.drill("park", DRILL_PARK="0")
        self.assertEqual(proc.returncode, 3)
        self.assertIn("DRILL_NET", proc.stderr)

    def test_default_starting_version_is_the_stage_11_release(self):
        plan = self.ok(self.drill("plan", DRILL_FROM=None))
        self.assertRegex(plan, r"starting version\s+b00c464 \(Stage 11, last migration 0008\)")
        self.ok(self.drill("park"))
        proc = self.drill("old", DRILL_FROM=None)
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertIn(lib.INFRA_MARKER, proc.stderr)
        self.assertIn("b00c464", proc.stderr)
        self.assertIn("DRILL_FROM", proc.stderr)
        self.assertEqual(self.result("old")["status"], "failed")
        self.assertEqual(self.labelled("volume"), [])

    def test_upgrade_without_a_prepared_installation_is_refused(self):
        self.ok(self.drill("park"))
        proc = self.drill("upgrade")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("run the old step first", proc.stderr)
        self.assertEqual(self.result("upgrade")["status"], "failed")
        proc = self.drill("rollback")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("nothing to roll back", proc.stderr)

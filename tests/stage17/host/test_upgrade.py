import unittest

import sandbox17
from sandbox17 import BUILT, Sandbox, destructive, image

MUTATING = (" build", " stop ", " up ", " migrate", "tag ", "DROP SCHEMA", "pg_restore --no-password", " generate")
BEFORE = "rows written before the upgrade"
AFTER = "rows written after the upgrade"


def position(lines, needle, start=0):
    for index in range(start, len(lines)):
        if needle in lines[index]:
            return index
    raise AssertionError("the command log holds no line with: " + needle + "\n" + "\n".join(lines[-40:]))


def ordered(test, lines, needles):
    at = 0
    for needle in needles:
        at = position(lines, needle, at) + 1


def mutating(lines):
    return [line for line in lines if any(word in line for word in MUTATING)]


class Base(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        self.addCleanup(self.box.close)
        self.box.tree("v1", 2)
        self.box.tree("v2", 4, services={"mailbox": "local/waf-mailbox:dev"})
        for name in ("upgrade.sh", "rollback.sh", "support.sh", "backup.sh", "restore.sh"):
            (self.box.trees / "v1" / "scripts" / name).unlink(missing_ok=True)
        self.box.install("v1")
        self.box.checkout("v2")
        self.previous = str(self.box.trees / "v1")

    def upgrade(self, *args, env=None):
        return self.box.run("upgrade.sh", *args, env=env)

    def done(self):
        proc = self.upgrade("--from-tree", self.previous)
        self.assertEqual(proc.returncode, 0, proc.stdout[-2500:] + proc.stderr[-2500:])
        return proc

    def assert_upgraded(self):
        containers = self.box.containers()
        for service, reference in BUILT.items():
            self.assertEqual(containers[service]["image"], image(reference, "v2"), service)
            self.assertEqual((containers[service]["status"], containers[service]["health"]), ("running", "healthy"), service)
        self.assertEqual(containers["mailbox"]["image"], image("local/waf-mailbox:dev", "v2"))
        self.assertEqual(self.box.migrations(), ["1", "2", "3", "4"])
        self.assertEqual(self.box.data(), BEFORE)
        self.assertFalse((self.box.root / ".local" / "upgrade" / "current").exists())
        self.assertEqual(len(self.box.points()), 1)

    def assert_untouched(self):
        containers = self.box.containers()
        for service, reference in BUILT.items():
            self.assertEqual(containers[service]["image"], image(reference, "v1"), service)
        self.assertEqual(self.box.migrations(), ["1", "2"])
        self.assertEqual(mutating(self.box.log()), [])


class Refusals(Base):
    def test_no_upgrade_without_an_encrypted_backup_setting(self):
        proc = self.upgrade("--from-tree", self.previous, env={"BACKUP_PASSPHRASE_FILE": None})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("never starts without an encrypted backup", proc.stderr)
        self.assert_untouched()
        self.assertEqual(self.box.points(), [])
        proc = self.upgrade("--from-tree", self.previous, env={"BACKUP_PASSPHRASE_FILE": None, "BACKUP_RECIPIENT": "age1example"})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("could not be opened here", proc.stderr)
        self.assert_untouched()
        self.assertEqual(self.box.points(), [])

    def test_unknown_previous_version_is_refused(self):
        proc = self.upgrade()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("unknown state", proc.stderr)
        self.assertIn("--from-tree", proc.stderr)
        self.assert_untouched()
        self.assertEqual(self.box.points(), [])

    def test_installation_that_is_not_running_is_refused(self):
        self.box.run("compose.sh", "stop", "control")
        self.box.forget()
        proc = self.upgrade("--from-tree", self.previous)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("unknown state: the control service", proc.stderr)
        self.assertEqual(mutating(self.box.log()), [])
        self.assertEqual(self.box.points(), [])

    def test_unhealthy_or_stopped_service_is_a_dirty_state(self):
        containers = self.box.containers()
        containers["agent2"]["health"] = "unhealthy"
        (self.box.state / "containers.json").write_text(sandbox17.json.dumps(containers), encoding="utf-8")
        proc = self.upgrade("--from-tree", self.previous)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("dirty state", proc.stderr)
        self.assertIn("agent2(running,unhealthy)", proc.stderr)
        self.assert_untouched()
        self.assertEqual(self.box.points(), [])

    def test_database_newer_than_the_working_tree_is_refused(self):
        with open(self.box.state / "migrations", "a", encoding="utf-8") as handle:
            handle.write("9 from_the_future " + "0" * 64 + "\n")
        proc = self.upgrade("--from-tree", self.previous)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("the database is newer than this working tree", proc.stderr)
        self.assertEqual(mutating(self.box.log()), [])
        self.assertEqual(self.box.points(), [])

    def test_changed_applied_migration_is_refused(self):
        (self.box.root / "migrations" / "0002_step_2.sql").write_text("CREATE TABLE something_else ();\n", encoding="utf-8")
        proc = self.upgrade("--from-tree", self.previous)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("applied migration 2 (step_2) differs", proc.stderr)
        self.assertEqual(mutating(self.box.log()), [])

    def test_containers_of_one_image_running_different_builds_are_refused(self):
        containers = self.box.containers()
        containers["agent2"]["image"] = image("local/waf-agent:dev", "someone-rebuilt")
        (self.box.state / "containers.json").write_text(sandbox17.json.dumps(containers), encoding="utf-8")
        proc = self.upgrade("--from-tree", self.previous)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("run different builds", proc.stderr)
        self.assertEqual([line for line in self.box.log() if " build" in line or " stop " in line or " migrate" in line], [])
        self.assertEqual(self.box.points(), [])


class Upgrade(Base):
    def test_steps_run_in_the_safe_order_and_user_data_stays(self):
        volumes = self.box.volumes()
        postgres = self.box.containers()["postgres"]["id"]
        proc = self.done()
        log = self.box.log()
        ordered(
            self,
            log,
            [
                "pg_dump",
                "pg_restore --list",
                "--profile setup build",
                "--profile setup pull",
                "setup generate",
                "--no-deps --quiet-pull tester go mod download",
                "stop web",
                "stop worker",
                "stop control",
                "--no-deps --quiet-pull tester go test",
                "--profile setup run --rm -T migrate",
                "up -d --wait --quiet-pull postgres redis",
                "up -d --wait --quiet-pull control",
                "up -d --wait --quiet-pull --no-deps agent2",
                "up -d --wait --quiet-pull --no-deps agent ",
                "--force-recreate nginx",
                "--force-recreate apache",
                "up -d --wait --quiet-pull --remove-orphans",
                "run --rm -T --quiet-pull tester",
            ],
        )
        self.assert_upgraded()
        self.assertEqual(self.box.containers()["postgres"]["id"], postgres)
        self.assertEqual(self.box.volumes(), volumes)
        self.assertEqual(destructive(log), [])
        checks = self.box.checks()
        self.assertEqual(checks[0], "no-deps control=down agents=up tree=v2")
        self.assertEqual((self.box.state / "modcache").read_text(encoding="utf-8").split(), ["v1", "v2"])
        self.assertEqual(checks[-1], "with-deps control=up agents=up tree=v2")
        migrate = position(log, "--profile setup run --rm -T migrate")
        self.assertIn("[control=down agents=up]", log[migrate])
        for needle in ("Upgrade finished", "Migrations before       2", "Migrations now          4", "Migration applied       3 step_3", "Migration applied       4 step_4", "Image replaced          control", "Image unchanged         postgres", "Service added           mailbox", "No volume was removed", "--confirm-data-loss"):
            self.assertIn(needle, proc.stdout)

    def test_rollback_point_holds_images_migrations_backup_and_the_script(self):
        self.done()
        point = self.box.points()[0]
        state = dict(line.split(" ", 1) for line in (point / "state").read_text(encoding="utf-8").splitlines())
        self.assertEqual(state["format"], "1")
        self.assertEqual(state["project"], "wafdemo")
        self.assertEqual(state["from-label"], "tree:" + self.previous)
        self.assertNotEqual(state["from-fingerprint"], state["to-fingerprint"])
        self.assertRegex(state["from-fingerprint"], r"^[0-9a-f]{64}$")
        recorded = {line.split(" ")[0]: line.split(" ")[1] for line in (point / "images").read_text(encoding="utf-8").splitlines()}
        for service, reference in BUILT.items():
            self.assertEqual(recorded[service], image(reference, "v1"), service)
        self.assertNotIn("mailbox", recorded)
        images = self.box.images()
        for line in (point / "tags").read_text(encoding="utf-8").splitlines():
            identifier, reference, tag = line.split(" ")
            self.assertEqual(tag, reference.rsplit(":", 1)[0] + ":rollback-" + point.name)
            self.assertEqual(images[tag], identifier)
            self.assertEqual(identifier, image(reference, "v1"))
        self.assertIn("local/waf-setup:dev", (point / "tags").read_text(encoding="utf-8"))
        self.assertEqual([line.split(" ")[0] for line in (point / "migrations").read_text(encoding="utf-8").splitlines()], ["1", "2"])
        self.assertEqual((point / "rollback.sh").read_bytes(), (self.box.root / "scripts" / "rollback.sh").read_bytes())
        backup = sandbox17.Path(state["backup"])
        self.assertTrue((backup / "MANIFEST").is_file())
        self.assertNotIn(b"PLAINTEXT-MARKER", (backup / "postgres.dump.enc").read_bytes())
        self.assertEqual((point / "steps").read_text(encoding="utf-8").split(), ["point", "backup", "build", "secrets", "stop", "migrate", "start", "smoke", "finished"])
        installed = dict(line.split(" ", 1) for line in (self.box.root / ".local" / "upgrade" / "installed").read_text(encoding="utf-8").splitlines())
        self.assertEqual(installed["fingerprint"], state["to-fingerprint"])

    def test_the_next_upgrade_knows_the_previous_version_from_the_record(self):
        self.done()
        first = self.box.points()[0]
        self.box.tree("v3", 5, services={"mailbox": "local/waf-mailbox:dev"})
        self.box.checkout("v3")
        sandbox17.subprocess.run(["sleep", "1"], check=True)
        proc = self.upgrade()
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        points = self.box.points()
        self.assertEqual(len(points), 2)
        old = dict(line.split(" ", 1) for line in (first / "state").read_text(encoding="utf-8").splitlines())
        new = dict(line.split(" ", 1) for line in (points[1] / "state").read_text(encoding="utf-8").splitlines())
        self.assertEqual(new["from-fingerprint"], old["to-fingerprint"])
        self.assertEqual(self.box.migrations(), ["1", "2", "3", "4", "5"])
        self.assertEqual(self.box.containers()["control"]["image"], image("local/waf-control:dev", "v3"))

    def test_a_failure_at_any_step_can_be_followed_by_a_second_run(self):
        cases = [
            ("pg_dump", 2, True),
            ("--profile setup build", 1, True),
            ("setup generate", 1, True),
            ("tester go mod download", 1, True),
            ("stop control", 1, False),
            ("--no-deps --quiet-pull tester go test", 1, True),
            ("--profile setup run --rm -T migrate", 1, False),
            ("up -d --wait --quiet-pull control", 1, False),
            ("--no-deps agent2", 1, False),
            ("--force-recreate apache", 1, False),
            ("--quiet-pull --remove-orphans", 1, False),
            ("run --rm -T --quiet-pull tester", 1, False),
        ]
        for fragment, dumps, old_version_serves in cases:
            with self.subTest(step=fragment):
                box = Sandbox()
                self.addCleanup(box.close)
                box.tree("v1", 2)
                box.tree("v2", 4, services={"mailbox": "local/waf-mailbox:dev"})
                box.install("v1")
                box.checkout("v2")
                volumes = box.volumes()
                first = box.run("upgrade.sh", "--from-tree", str(box.trees / "v1"), env={"FAKE_FAIL": fragment})
                self.assertNotEqual(first.returncode, 0, first.stdout[-600:])
                self.assertIn("upgrade error", first.stderr)
                if old_version_serves:
                    containers = box.containers()
                    self.assertEqual(containers["control"]["image"], image("local/waf-control:dev", "v1"))
                    self.assertEqual(containers["control"]["status"], "running")
                    self.assertEqual(box.migrations(), ["1", "2"])
                second = box.run("upgrade.sh", "--from-tree", str(box.trees / "v1"))
                self.assertEqual(second.returncode, 0, second.stdout[-2500:] + second.stderr[-2500:])
                self.box = box
                self.assert_upgraded()
                log = box.log()
                self.assertEqual(len([line for line in log if "pg_dump" in line]), dumps)
                self.assertEqual(destructive(log), [])
                self.assertEqual(box.volumes(), volumes)
                point = box.points()[0]
                recorded = {line.split(" ")[0]: line.split(" ")[1] for line in (point / "images").read_text(encoding="utf-8").splitlines()}
                self.assertEqual(recorded["control"], image("local/waf-control:dev", "v1"))
                self.assertEqual(recorded["agent"], image("local/waf-agent:dev", "v1"))
                if fragment != "pg_dump":
                    self.assertIn("Resuming the unfinished upgrade", second.stdout)

    def test_failed_enforcement_check_restarts_the_stopped_writers_and_migrates_nothing(self):
        proc = self.upgrade("--from-tree", self.previous, env={"FAKE_FAIL": "--no-deps --quiet-pull tester go test"})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("The database was not migrated", proc.stderr)
        log = self.box.log()
        ordered(self, log, ["stop control", "--no-deps --quiet-pull tester go test", "start web worker control"])
        self.assertEqual([line for line in log if " migrate" in line], [])
        containers = self.box.containers()
        for service in ("web", "worker", "control"):
            self.assertEqual(containers[service]["status"], "running", service)
            self.assertEqual(containers[service]["image"], image(BUILT[service], "v1"), service)

    def test_unfinished_upgrade_to_another_version_blocks_a_new_one(self):
        first = self.upgrade("--from-tree", self.previous, env={"FAKE_FAIL": "--profile setup run --rm -T migrate"})
        self.assertNotEqual(first.returncode, 0)
        self.box.tree("v3", 6)
        self.box.checkout("v3")
        self.box.forget()
        proc = self.upgrade("--from-tree", self.previous)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("an unfinished upgrade to another version", proc.stderr)
        self.assertIn("rollback.sh", proc.stderr)
        self.assertEqual(mutating(self.box.log()), [])

    def test_script_text_never_removes_volumes_or_stacks(self):
        text = (sandbox17.ROOT / "scripts" / "upgrade.sh").read_text(encoding="utf-8")
        for forbidden in ("volume rm", "--volumes", "prune", "restore.sh"):
            self.assertNotIn(forbidden, text)
        self.assertNotRegex(text, r"\bdown\b")


class Rollback(Base):
    def setUp(self):
        super().setUp()
        self.done()
        self.point = self.box.points()[0]
        self.box.write(AFTER)
        self.box.forget()
        self.copy = str(self.point / "rollback.sh")

    def back(self, *args, env=None, script=None):
        return self.box.run(script or self.copy, *args, env=env)

    def assert_rolled_back(self):
        containers = self.box.containers()
        for service, reference in BUILT.items():
            self.assertEqual(containers[service]["image"], image(reference, "v1"), service)
            self.assertEqual((containers[service]["status"], containers[service]["health"]), ("running", "healthy"), service)
        self.assertNotIn("mailbox", containers)
        self.assertEqual(self.box.migrations(), ["1", "2"])
        self.assertEqual(self.box.data(), BEFORE)

    def test_nothing_happens_without_the_confirmation_flag(self):
        self.box.checkout("v1")
        proc = self.back()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--confirm-data-loss", proc.stdout)
        self.assertIn("are lost", proc.stdout)
        self.assertEqual(self.box.log(), [])
        self.assertEqual(self.box.data(), AFTER)

    def test_upgraded_working_tree_is_refused(self):
        proc = self.back("--confirm-data-loss", script="rollback.sh")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("still holds the upgraded version", proc.stderr)
        self.assertIn(str(self.point) + "/rollback.sh --confirm-data-loss", proc.stderr)
        self.assertEqual(mutating(self.box.log()), [])
        self.assertEqual(self.box.data(), AFTER)

    def test_rollback_returns_images_and_database_and_keeps_the_rest(self):
        volumes = self.box.volumes()
        self.box.checkout("v1")
        self.assertFalse((self.box.root / "scripts" / "rollback.sh").exists())
        proc = self.back("--confirm-data-loss")
        self.assertEqual(proc.returncode, 0, proc.stdout[-2500:] + proc.stderr[-2500:])
        self.assert_rolled_back()
        log = self.box.log()
        ordered(
            self,
            log,
            [
                "stop web",
                "stop worker",
                "stop control",
                "--no-deps --quiet-pull tester",
                "tag local/waf-control:rollback-" + self.point.name + " local/waf-control:dev",
                "up -d --wait --quiet-pull postgres redis",
                "DROP SCHEMA IF EXISTS waf CASCADE",
                "pg_restore --no-password --exit-on-error --single-transaction",
                "--profile setup run --rm -T migrate",
                "--profile setup run --rm -T setup generate",
                "up -d --wait --quiet-pull control",
                "--no-deps agent2",
                "--no-deps agent ",
                "--force-recreate nginx",
                "up -d --wait --quiet-pull --remove-orphans",
                "run --rm -T --quiet-pull tester",
            ],
        )
        self.assertEqual([line for line in log if " build" in line], [])
        self.assertEqual(destructive(log), [])
        self.assertEqual(self.box.volumes(), volumes)
        self.assertEqual(self.box.checks()[0], "no-deps control=down agents=up tree=v1")
        self.assertIn("starter policy and the other derived files were written again by the previous version", proc.stdout)
        for needle in ("Rollback finished", "identical to the recorded ones", "Enforcement by agents   proven while the control plane was stopped", "Not rolled back         state store", "Lost                    every database row written after " + self.point.name, "2 migrations"):
            self.assertIn(needle, proc.stdout)
        self.assertIn("rolled-back", (self.point / "steps").read_text(encoding="utf-8").split())
        state = dict(line.split(" ", 1) for line in (self.point / "state").read_text(encoding="utf-8").splitlines())
        installed = dict(line.split(" ", 1) for line in (self.box.root / ".local" / "upgrade" / "installed").read_text(encoding="utf-8").splitlines())
        self.assertEqual(installed["fingerprint"], state["from-fingerprint"])

    def test_wrong_key_or_damaged_backup_changes_nothing(self):
        self.box.checkout("v1")
        other = self.box.base / "other-phrase"
        other.write_text("a different phrase\n", encoding="utf-8")
        other.chmod(0o600)
        proc = self.back("--confirm-data-loss", env={"BACKUP_PASSPHRASE_FILE": str(other)})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("could not be decrypted", proc.stderr)
        self.assertEqual(self.box.log(), [])
        state = dict(line.split(" ", 1) for line in (self.point / "state").read_text(encoding="utf-8").splitlines())
        dump = sandbox17.Path(state["backup"]) / "postgres.dump.enc"
        original = dump.read_bytes()
        dump.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        proc = self.back("--confirm-data-loss")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("does not match its recorded checksum", proc.stderr)
        self.assertEqual(self.box.log(), [])
        self.assertEqual(self.box.data(), AFTER)

    def test_tree_that_is_neither_version_needs_the_explicit_flag(self):
        self.box.tree("v1-edited", 2, extra={"deploy/nginx/extra.conf": "changed by hand\n", "MODULES": "v1\n"})
        self.box.checkout("v1-edited")
        proc = self.back("--confirm-data-loss")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("match neither", proc.stderr)
        self.assertEqual(mutating(self.box.log()), [])
        proc = self.back("--confirm-data-loss", "--tree-unverified")
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        self.assertIn("NOT verified", proc.stdout)
        self.assert_rolled_back()

    def test_missing_recorded_images_need_the_rebuild_flag(self):
        self.box.checkout("v1")
        images = self.box.images()
        del images["local/waf-agent:rollback-" + self.point.name]
        (self.box.top / "images.json").write_text(sandbox17.json.dumps(images), encoding="utf-8")
        proc = self.back("--confirm-data-loss")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("no longer on this host", proc.stderr)
        self.assertIn("local/waf-agent:dev", proc.stderr)
        self.assertEqual(mutating(self.box.log()), [])
        proc = self.back("--confirm-data-loss", "--rebuild-images")
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        self.assertIn("rebuilt from the working tree", proc.stdout)
        self.assert_rolled_back()

    def test_a_failed_rollback_can_be_run_again(self):
        self.box.checkout("v1")
        for fragment in ("pg_restore --no-password", "up -d --wait --quiet-pull control", "run --rm -T --quiet-pull tester"):
            with self.subTest(step=fragment):
                first = self.back("--confirm-data-loss", env={"FAKE_FAIL": fragment})
                self.assertNotEqual(first.returncode, 0)
                self.assertIn("rollback error", first.stderr)
                second = self.back("--confirm-data-loss")
                self.assertEqual(second.returncode, 0, second.stdout[-2000:] + second.stderr[-2000:])
                self.assert_rolled_back()
        self.assertEqual(destructive(self.box.log()), [])

    def test_agents_that_do_not_enforce_are_reported_and_the_rollback_continues(self):
        self.box.checkout("v1")
        proc = self.back("--confirm-data-loss", env={"FAKE_FAIL": "--no-deps --quiet-pull tester"})
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        self.assertIn("NOT PROVEN", proc.stdout)
        self.assertIn("WARNING", proc.stderr)


class Unfinished(Base):
    def test_upgrade_that_stopped_before_its_backup_has_nothing_to_roll_back(self):
        first = self.upgrade("--from-tree", self.previous, env={"FAKE_FAIL": "pg_dump"})
        self.assertNotEqual(first.returncode, 0)
        self.box.forget()
        proc = self.box.run("rollback.sh")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("changed nothing", proc.stdout)
        self.assertEqual(self.box.log(), [])
        self.assertFalse((self.box.root / ".local" / "upgrade" / "current").exists())

    def test_upgrade_that_failed_after_the_migration_can_be_rolled_back(self):
        first = self.upgrade("--from-tree", self.previous, env={"FAKE_FAIL": "up -d --wait --quiet-pull control"})
        self.assertNotEqual(first.returncode, 0)
        self.assertEqual(self.box.migrations(), ["1", "2", "3", "4"])
        point = self.box.points()[0]
        self.box.checkout("v1")
        proc = self.box.run(str(point / "rollback.sh"), "--confirm-data-loss")
        self.assertEqual(proc.returncode, 0, proc.stdout[-2500:] + proc.stderr[-2500:])
        self.assertEqual(self.box.migrations(), ["1", "2"])
        self.assertEqual(self.box.containers()["control"]["image"], image("local/waf-control:dev", "v1"))
        self.assertFalse((self.box.root / ".local" / "upgrade" / "current").exists())
        self.assertEqual(self.box.data(), BEFORE)

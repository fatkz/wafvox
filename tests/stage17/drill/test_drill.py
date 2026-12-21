import json
import subprocess
import unittest

import lib

ROOT = lib.ROOT
REPORTS = ROOT / "reports" / "drill"
STATE = ROOT / ".local" / "drill" / "state"
PASSED = set()


def docker(*args):
    proc = lib.sh(["docker", *args], timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(lib.INFRA_MARKER + " docker " + " ".join(args[:2]) + " failed " + proc.stderr[-300:])
    return sorted(proc.stdout.split())


def labelled(kind, project):
    return docker(kind, "ls", "-q", "--filter", "label=com.docker.compose.project=" + project)


def images(prefix):
    return docker("image", "ls", "--no-trunc", "--format", "{{.Repository}}:{{.Tag}}={{.ID}}", "--filter", "reference=" + prefix + "*")


def settings():
    proc = lib.sh(["sh", "scripts/drill.sh", "plan"], timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(lib.INFRA_MARKER + " the drill settings are not usable " + proc.stderr[-300:])
    projects = [line.split()[1] for line in proc.stdout.splitlines() if line.split()[:1] == ["project"] and len(line.split()) >= 2]
    return projects[0], projects[1]


def seed():
    return json.loads((STATE / "seed.json").read_text(encoding="utf-8"))


class Drill(unittest.TestCase):
    maxDiff = None

    def step(self, name, seconds, after=None):
        if after is not None and after not in PASSED:
            self.fail("the " + name + " step was not run because the " + after + " step did not pass")
        try:
            proc = lib.sh(["sh", "scripts/drill.sh", name], timeout=seconds)
        except subprocess.TimeoutExpired:
            raise RuntimeError(lib.INFRA_MARKER + " the " + name + " step did not finish within " + str(seconds) + " seconds")
        text = proc.stdout[-3000:] + "\n" + proc.stderr[-4000:]
        if proc.returncode != 0 and lib.INFRA_MARKER in text:
            raise RuntimeError(text)
        self.assertEqual(proc.returncode, 0, "the " + name + " step failed\n" + text)
        PASSED.add(name)
        return proc.stdout

    def result(self, name):
        path = REPORTS / (name + ".json")
        self.assertTrue(path.is_file(), "the " + name + " step wrote no result to " + str(path))
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["status"], "passed", data.get("message"))
        return data

    def nothing_left(self, project):
        for kind in ("volume", "network"):
            self.assertEqual(labelled(kind, project), [], kind)
        self.assertEqual(docker("ps", "-aq", "--filter", "label=com.docker.compose.project=" + project), [])
        self.assertEqual(images("local/" + project + "-"), [], "images of the temporary installation are left")
        self.assertFalse((ROOT / ".local" / "drill" / "install").exists())
        self.assertFalse((ROOT / ".local" / "drill" / "trees").exists())

    def test_1_disk_is_estimated_and_the_development_installation_is_parked(self):
        project, development = settings()
        self.assertNotEqual(project, development)
        before = labelled("volume", development)
        kept = images("local/waf-")
        output = self.step("park", 1200)
        self.assertIn("Disk estimate for the drill", output)
        self.assertTrue(json.loads((REPORTS / "disk.json").read_text(encoding="utf-8"))["enough"])
        self.assertEqual(labelled("volume", development), before)
        self.assertEqual(labelled("network", development), [])
        self.assertEqual(images("local/waf-"), kept)
        STATE.mkdir(parents=True, exist_ok=True)
        (STATE / "development.json").write_text(json.dumps({"volumes": before, "images": kept}), encoding="utf-8")

    def test_2_clean_installation_from_empty_volumes_runs_the_full_demo(self):
        project, _ = settings()
        self.step("clean", 5400, after="park")
        details = self.result("clean")["details"]["installation"]
        self.assertTrue(details["empty_data_store"])
        self.assertEqual(details["volumes_before"], 0)
        self.assertIn(project + "_gocache", details["volumes_created"])
        self.assertIn(project + "_pgdata", details["volumes_created"])
        self.assertEqual(sorted(details["entries"]), ["adapter", "agent", "apache", "nginx"])
        for name, answers in details["entries"].items():
            self.assertEqual((answers["valid"], answers["attack"]), (200, 403), name)
        self.assertEqual(details["migrations"], len(list((ROOT / "migrations").glob("*.sql"))))
        self.assertEqual(
            details["first_run"],
            {"link_points_at_panel": True, "setup_page": 200, "needed_before": True, "session_after_setup": True, "needed_after": False},
        )
        self.assertTrue(images("local/" + project + "-"), "the installation built no image under its own name")

    def test_3_clean_installation_is_removed_with_its_volumes_and_images(self):
        project, _ = settings()
        self.step("remove", 900)
        self.result("remove")
        self.nothing_left(project)
        self.assertIn("clean", PASSED, "the installation was removed, but the clean step before it did not pass")

    def test_4_starting_version_is_installed_and_holds_user_data(self):
        output = self.step("old", 5400, after="park")
        self.assertIn("Seeded on the starting version:", output)
        self.result("old")
        data = seed()
        for key in ("email", "organization_id", "site_id", "demo_site_id"):
            self.assertTrue(data[key], key)
        for kind in ("account", "organisation", "site", "policy version", "policy published to the agents of the demo site"):
            self.assertIn(kind, data["kinds"])
        self.assertRegex(data["published"]["checksum"], r"^[0-9a-f]{16,}$")
        self.assertTrue(data["published"]["agents"])
        self.assertTrue(data["member"]["registered"])
        if data["capabilities"]["usage_ledger"]:
            self.assertEqual(data["refusal"]["http_status"], 403)
        else:
            self.assertIsNone(data["refusal"])
            self.assertIn("refusal record", data["not_seeded"])
        roles = (STATE / "roles-before").read_text(encoding="utf-8")
        if data["member"]["role"] == "billing":
            invited = 1 + (data["pending"]["role"] == "billing")
            for line in ("memberships billing 1", "invitations billing " + str(invited), "platform_staff billing 1"):
                self.assertIn(line, roles)

    def test_5_upgrade_migrates_the_schema_and_keeps_data_roles_and_policy(self):
        self.step("upgrade", 5400, after="old")
        details = self.result("upgrade")["details"]
        data = details["user-data"]
        before = seed()
        self.assertEqual(data["migrations_after"], len(list((ROOT / "migrations").glob("*.sql"))))
        if not before["capabilities"]["usage_ledger"]:
            self.assertGreater(data["migrations_after"], data["migrations_before"], "the starting version had no usage ledger, yet no migration was applied")
        self.assertEqual(data["seeded_policy_running_on"], before["published"]["agents"])
        if before["member"]["role"] == "billing":
            self.assertEqual(data["roles"]["converted"], True)
            self.assertEqual(data["roles"]["member_role"], "read_only")
            self.assertEqual(data["roles"]["pending_invitation_role"], "read_only")
            self.assertTrue(data["roles"]["staff_converted"])
        self.assertNotIn(" billing ", (STATE / "roles-after").read_text(encoding="utf-8"))
        self.assertGreaterEqual(data["new_features"]["usage_requests"], 1)
        self.assertGreaterEqual(data["new_features"]["default_alert_rules"], 1)
        self.assertTrue(data["refusal_record_after_upgrade"])
        probe = details["enforcement"]
        self.assertEqual(probe["fail_open"], 0)
        self.assertGreaterEqual(probe["control_down_cycles"], 1)
        self.assertGreaterEqual(probe["proven_while_control_down"], 1)

    def test_6_rollback_returns_schema_roles_and_images_to_the_recorded_point(self):
        self.step("rollback", 3600, after="upgrade")
        details = self.result("rollback")["details"]
        before = seed()
        upgraded = json.loads((REPORTS / "upgrade.json").read_text(encoding="utf-8"))["details"]["user-data"]
        self.assertEqual(details["user-data"]["migrations"], upgraded["migrations_before"])
        self.assertEqual(details["user-data"]["member_role"], before["member"]["role"])
        self.assertEqual((STATE / "roles-rolled-back").read_text(encoding="utf-8"), (STATE / "roles-before").read_text(encoding="utf-8"))
        self.assertEqual(details["user-data"]["seeded_policy_running_on"], before["published"]["agents"])
        self.assertTrue(details["user-data"]["lost_as_announced"])
        probe = details["enforcement"]
        self.assertEqual(probe["fail_open"], 0)
        self.assertGreaterEqual(probe["proven_while_control_down"], 1)

    def test_7_temporary_installation_is_removed_and_development_data_is_untouched(self):
        project, development = settings()
        output = self.step("remove", 900)
        self.result("remove")
        self.nothing_left(project)
        recorded = STATE / "development.json"
        self.assertTrue(recorded.is_file(), "the park step did not record the development installation, so it cannot be compared")
        kept = json.loads(recorded.read_text(encoding="utf-8"))
        self.assertEqual(labelled("volume", development), kept["volumes"])
        self.assertEqual(images("local/waf-"), kept["images"])
        self.assertIn("the development images are unchanged", output)

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import lib

ROOT = lib.ROOT
SCRIPT = ROOT / "scripts" / "install.sh"
EXAMPLE = ROOT / "deploy" / "compose" / "install.env.example"
CONTROL_SERVICES = {"postgres", "redis", "control", "worker", "web"}
AGENT_SERVICES = {"agent", "agent2", "nginx"}
DEMO_AIDS = {"shop", "tester", "browser", "aisim", "hooksim", "wafsim", "labagent", "labworker", "labworker2", "adapter", "apache"}
FORBIDDEN_NAME = re.compile(r"DEMO|TEST_HOOKS|HOOKS_URL|HOOKS_LISTEN|HOOKSIM|SETUP_WITH_TEST|ATTEMPT_SCALE|^SHOP_|ALLOW_PRIVATE|ALERT_WEBHOOK_ALLOW")
LINK = "https://localhost:7442/setup?token=" + "_".join(["set", "stand", "in"])
FAKE = """#!/bin/sh
printf '%s\\n' "$*" >> "$FAKE_LOG"
case "$*" in
  "version --format"*) printf '29.1.0\\n' ;;
  "compose version --short") printf '2.40.0\\n' ;;
  *export-ca*|*"--entrypoint cat"*) printf '%s\\n' '-----BEGIN CERTIFICATE-----' 'stand-in' '-----END CERTIFICATE-----' ;;
  *setup-link*) printf '%s\\n' 'first administrator setup link (valid for 30 minutes, single use), open it in the panel:' "$FAKE_LINK" ;;
esac
case "$*" in *"up -d --wait --quiet-pull agent agent2 nginx") printf 'model %s %s %s\\n' "${MODEL_DECISION-unset}" "${MODEL_DECISION_THRESHOLD-unset}" "${MODEL_DECISION_FIELDS-unset}" >> "$FAKE_LOG" ;; esac
case "$*" in *"$FAKE_FAIL"*) [ -z "$FAKE_FAIL" ] || exit 9 ;; esac
exit 0
"""


def join_token():
    return "_".join(["wafj", "0123456789abcdef", "ab" * 32])


def environment_of(service):
    value = service.get("environment") or {}
    if isinstance(value, list):
        return dict(item.split("=", 1) if "=" in item else (item, "") for item in value)
    return {k: "" if v is None else str(v) for k, v in value.items()}


class Base(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="waf-install-test-"))
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.settings = self.folder / "state" / "install.env"
        self.log = self.folder / "docker.log"
        tools = self.folder / "bin"
        tools.mkdir()
        fake = tools / "docker"
        fake.write_text(FAKE, encoding="utf-8")
        fake.chmod(0o755)
        self.fake_path = str(tools) + os.pathsep + os.environ["PATH"]

    def run_script(self, *args, real=False, stdin=None, env=None):
        merged = {k: v for k, v in os.environ.items() if not k.startswith(("CONTROL_", "AGENT_", "WORKER_", "WAF_", "COMPOSE_", "INSTALL_", "ORIGIN_", "MODEL_"))}
        for name in ("PUBLISH_ADDRESS", "WEB_PORT", "ENTRY_PORT", "GATEWAY_PORT", "FEED_PORT", "PANEL_PUBLIC_URL", "PANEL_SUBNET", "MESH_SUBNET", "JOIN_TOKEN_DIR"):
            merged.pop(name, None)
        merged.update({"INSTALL_ENV": str(self.settings), "FAKE_LOG": str(self.log), "FAKE_LINK": LINK, "FAKE_FAIL": ""})
        if not real:
            merged["PATH"] = self.fake_path
        merged.update(env or {})
        return subprocess.run(["sh", str(SCRIPT), *args], capture_output=True, text=True, timeout=180, env=merged, input=stdin, cwd=str(self.folder))

    def commands(self):
        if not self.log.exists():
            return []
        return [line for line in self.log.read_text(encoding="utf-8").splitlines() if line.startswith("compose --project-name")]

    def set_value(self, name, value):
        lines = [line for line in self.settings.read_text(encoding="utf-8").splitlines() if not line.startswith(name + "=")]
        self.settings.write_text("\n".join(lines + [name + "=" + value]) + "\n", encoding="utf-8")

    def prepared(self):
        proc = self.run_script("env")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.set_value("JOIN_TOKEN_DIR", str(self.folder / "join"))
        self.set_value("ORIGIN_CA_DIR", str(self.folder / "origin-ca"))


class Settings(Base):
    def test_the_settings_file_is_created_private_and_is_never_overwritten(self):
        self.assertFalse(self.settings.exists())
        proc = self.run_script("env")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(str(self.settings), proc.stdout)
        self.assertEqual(stat.S_IMODE(self.settings.stat().st_mode), 0o600)
        self.assertEqual(self.settings.read_text(encoding="utf-8"), EXAMPLE.read_text(encoding="utf-8"))
        self.set_value("WEB_PORT", "17442")
        again = self.run_script("env")
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertIn("WEB_PORT=17442", self.settings.read_text(encoding="utf-8"))
        self.assertEqual(stat.S_IMODE(self.settings.stat().st_mode), 0o600)
        self.assertEqual(self.commands(), [], "creating the settings file must not touch Docker")

    def test_the_defaults_cannot_collide_with_the_demo_installation(self):
        install = dict(line.split("=", 1) for line in EXAMPLE.read_text(encoding="utf-8").splitlines() if "=" in line)
        demo = dict(line.split("=", 1) for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines() if "=" in line)
        self.assertEqual(install["COMPOSE_PROJECT_NAME"], "wafvox")
        self.assertNotIn(install["COMPOSE_PROJECT_NAME"], ("wafdemo", "waf", "waftools", "wafdrill", "wafprofiles"))
        ports = {name: value for name, value in install.items() if name.endswith("_PORT")}
        self.assertEqual(set(ports), {"WEB_PORT", "CONTROL_PORT", "ENTRY_PORT", "GATEWAY_PORT", "FEED_PORT", "AGENT_PROXY_PORT", "AGENT2_PROXY_PORT"})
        self.assertEqual((install["ENTRY_PUBLISH_ADDRESS"], install["ORIGIN_TRUST"], install["ORIGIN_CA_PATH"]), ("127.0.0.1", "installation", ""))
        self.assertEqual(len(set(ports.values())), len(ports))
        taken = {value for name, value in demo.items() if name.endswith("_PORT")}
        self.assertEqual(set(ports.values()) & taken, set(), "a port of the installation is a default port of the demo")
        self.assertEqual(install["PANEL_PUBLIC_URL"], "https://localhost:" + install["WEB_PORT"])
        self.assertEqual(install["CONTROL_PUBLIC_URL"], "https://localhost:" + install["CONTROL_PORT"])
        self.assertEqual(install["PUBLISH_ADDRESS"], "127.0.0.1")
        demo_compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8") + (ROOT / "deploy" / "compose" / "test.yml").read_text(encoding="utf-8")
        for name in ("PANEL_SUBNET", "MESH_SUBNET"):
            self.assertNotIn(install[name], demo_compose, name + " is a default subnet of the demo")
        for name, value in install.items():
            self.assertNotRegex(name, FORBIDDEN_NAME)
            self.assertNotIn("shop", value.lower(), name)

    def test_a_project_name_of_another_installation_is_refused_before_docker_is_used(self):
        for name in ("wafdemo", "waftools", "Bad Name", "-leading"):
            with self.subTest(name=name):
                self.run_script("env")
                self.set_value("COMPOSE_PROJECT_NAME", name)
                for command in ("up", "stop", "status", "remove", "agent", "admin"):
                    proc = self.run_script(command, stdin=name + "\n")
                    self.assertEqual(proc.returncode, 1, command + " " + proc.stdout + proc.stderr)
                    self.assertIn("install:", proc.stderr)
                self.assertEqual(self.commands(), [])


class Flow(Base):
    def test_one_command_builds_generates_migrates_starts_and_prints_the_setup_link(self):
        proc = self.run_script("up")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(stat.S_IMODE(self.settings.stat().st_mode), 0o600)
        commands = self.commands()
        needles = (
            "--profile setup build --quiet",
            "--profile setup run --rm -T setup generate",
            "--profile setup run --rm -T setup export-ca",
            "up -d --wait --quiet-pull postgres redis",
            "--profile setup run --rm -T migrate",
            "up -d --wait --quiet-pull control worker web",
            "run --rm -T --no-deps control setup-link",
        )
        at = 0
        for needle in needles:
            found = next((index for index in range(at, len(commands)) if commands[index].endswith(needle)), None)
            self.assertIsNotNone(found, needle + " is missing or out of order:\n" + "\n".join(commands))
            at = found + 1
        for line in commands:
            self.assertTrue(line.startswith("compose --project-name wafvox --project-directory " + str(ROOT) + " "), line)
            self.assertIn("-f " + str(ROOT / "deploy" / "compose" / "control.yml"), line)
            self.assertIn("--env-file " + str(self.settings), line)
            for forbidden in ("docker-compose.yml", "test.yml", "--profile test", "tester", "shop", "smoke", "--remove-orphans"):
                self.assertNotIn(forbidden, line)
        for wanted in ("https://localhost:7442/login", "https://localhost:7443/healthz", LINK, str(self.settings), "wafvox", "make install-agent", "make install-stop"):
            self.assertIn(wanted, proc.stdout)
        self.assertLess(proc.stdout.index("https://localhost:7442/login"), proc.stdout.index(LINK))
        self.assertNotRegex(proc.stdout, r"(?i)shop|demo site|9443")
        certificate = self.settings.parent / "pki" / "ca.crt"
        self.assertIn("BEGIN CERTIFICATE", certificate.read_text(encoding="utf-8"))
        self.assertEqual(stat.S_IMODE(certificate.stat().st_mode), 0o644)
        self.assertIn(str(certificate), proc.stdout)

    def test_a_failed_step_stops_the_installation_and_prints_no_link(self):
        proc = self.run_script("up", env={"FAKE_FAIL": "run --rm -T migrate"})
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn(LINK, proc.stdout)
        self.assertFalse(any("control worker web" in line for line in self.commands()))

    def test_existing_images_can_be_used_without_a_build(self):
        proc = self.run_script("up", env={"INSTALL_BUILD": "0"})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(any(" build" in line for line in self.commands()))
        self.assertIn(LINK, proc.stdout)

    def test_admin_prints_a_new_setup_link_for_the_installation(self):
        self.prepared()
        proc = self.run_script("admin")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(LINK, proc.stdout)
        self.assertEqual(len(self.commands()), 1)
        self.assertTrue(self.commands()[0].endswith("run --rm -T --no-deps control setup-link"))

    def test_confirm_runs_the_confirmation_of_the_control_plane_for_one_host_name(self):
        self.prepared()
        proc = self.run_script("confirm", "billing.internal")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(len(self.commands()), 1)
        self.assertTrue(self.commands()[0].endswith("run --rm -T --no-deps control confirm-site billing.internal"), self.commands()[0])
        self.assertIn("--project-name wafvox ", self.commands()[0])
        self.log.unlink()
        refused = self.run_script("confirm", "billing.internal", env={"FAKE_FAIL": "confirm-site"})
        self.assertEqual(refused.returncode, 9, "the exit code of the control plane must reach the caller: " + refused.stdout + refused.stderr)
        self.log.unlink()
        for args in (("confirm",), ("confirm", ""), ("confirm", "billing.internal", "extra")):
            missing = self.run_script(*args)
            self.assertEqual(missing.returncode, 2, str(args) + missing.stdout + missing.stderr)
            self.assertIn("usage: sh scripts/install.sh confirm <hostname>", missing.stderr)
        self.assertEqual(self.commands(), [], "a wrong call must not touch Docker")
        self.set_value("COMPOSE_PROJECT_NAME", "wafdemo")
        foreign = self.run_script("confirm", "billing.internal")
        self.assertEqual(foreign.returncode, 1, foreign.stdout + foreign.stderr)
        self.assertEqual(self.commands(), [])

    def test_the_installation_names_the_confirmation_among_its_next_steps(self):
        proc = self.run_script("up")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("make install-confirm HOST=", proc.stdout)
        usage = self.run_script("unknown")
        self.assertEqual(usage.returncode, 2)
        self.assertIn("|confirm|", usage.stdout)

    def test_stop_keeps_the_data_and_remove_needs_the_project_name(self):
        self.prepared()
        proc = self.run_script("stop")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(self.commands()[-1].endswith("--profile setup down --remove-orphans"), self.commands()[-1])
        self.assertNotIn("--volumes", "\n".join(self.commands()))
        self.assertIn("data kept", proc.stdout)
        refused = self.run_script("remove", stdin="yes\n")
        self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
        self.assertNotIn("--volumes", "\n".join(self.commands()))
        done = self.run_script("remove", stdin="wafvox\n")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue(self.commands()[-1].endswith("--profile setup down --volumes --remove-orphans"), self.commands()[-1])
        self.assertIn("-f " + str(ROOT / "deploy" / "compose" / "agent.yml"), self.commands()[-1])
        self.assertTrue(self.settings.exists(), "the settings file stays for the operator to delete")

    def test_status_lists_the_services_of_the_installation(self):
        self.prepared()
        proc = self.run_script("status")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(self.commands()[-1].endswith(" ps"), self.commands()[-1])


class Agents(Base):
    def test_the_join_token_is_read_from_standard_input_and_checked(self):
        self.prepared()
        target = self.folder / "join" / "token"
        for wrong in ("", "wafj_short", join_token() + "0", "token " + join_token()):
            proc = self.run_script("token", stdin=wrong + "\n")
            self.assertEqual(proc.returncode, 1, wrong + proc.stdout + proc.stderr)
            self.assertFalse(target.exists())
            self.assertNotIn(join_token(), proc.stdout + proc.stderr)
        proc = self.run_script("token", stdin="  " + join_token() + "\n")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(target.read_text(encoding="utf-8").strip(), join_token())
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(target.parent.stat().st_mode), 0o755)
        self.assertNotIn(join_token(), proc.stdout + proc.stderr)
        self.assertEqual(self.commands(), [])

    def test_agents_start_only_with_a_token_and_an_https_origin(self):
        self.prepared()
        missing = self.run_script("agent", env={"ORIGIN_URL": "https://app.internal:8443"})
        self.assertEqual(missing.returncode, 1, missing.stdout + missing.stderr)
        self.assertIn("sh scripts/install.sh token", missing.stderr)
        self.assertEqual(self.commands(), [])
        self.assertEqual(self.run_script("token", stdin=join_token() + "\n").returncode, 0)
        for wrong in ("", "http://app.internal:8080", "https://", "https://app.internal/path", "https://user@app.internal", "https://app.internal:8443 extra"):
            self.set_value("ORIGIN_URL", "")
            proc = self.run_script("agent", env={"ORIGIN_URL": wrong})
            self.assertEqual(proc.returncode, 1, wrong + proc.stdout + proc.stderr)
            self.assertIn("ORIGIN_URL", proc.stderr)
            self.assertEqual(self.commands(), [], wrong)
        named = self.run_script("agent", env={"ORIGIN_URL": "https://10.0.4.7:8443", "ORIGIN_SERVER_NAME": "app internal"})
        self.assertEqual(named.returncode, 1, named.stdout + named.stderr)
        self.assertIn("ORIGIN_SERVER_NAME", named.stderr)
        self.assertEqual(self.commands(), [])
        self.set_value("ORIGIN_URL", "")
        proc = self.run_script("agent", env={"ORIGIN_URL": "https://app.internal:8443", "ORIGIN_SERVER_NAME": "app.internal"})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("ORIGIN_URL=https://app.internal:8443", self.settings.read_text(encoding="utf-8").splitlines())
        self.assertIn("ORIGIN_SERVER_NAME=app.internal", self.settings.read_text(encoding="utf-8").splitlines())
        self.assertEqual(stat.S_IMODE(self.settings.stat().st_mode), 0o600)
        commands = self.commands()
        self.assertTrue(commands[-1].endswith("up -d --wait --quiet-pull agent agent2 nginx"), commands[-1])
        self.assertTrue(commands[-2].endswith(" stop nginx"), "the bundled NGINX entry must start again to load the trust of the agents' entry listener: " + commands[-2])
        for name in ("control.yml", "agent.yml", "install.yml"):
            self.assertIn("-f " + str(ROOT / "deploy" / "compose" / name), commands[-1])
        self.assertTrue(any(line.endswith("build --quiet agent") for line in commands))
        for wanted in ("https://localhost:7445", "https://localhost:7444", "app.internal"):
            self.assertIn(wanted, proc.stdout)
        self.assertNotIn(join_token(), proc.stdout + proc.stderr)
        self.log.unlink()
        again = self.run_script("agent")
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertTrue(self.commands()[-1].endswith("agent agent2 nginx"))
        self.assertTrue(self.commands()[-2].endswith(" stop nginx"), self.commands()[-2])


class OwnApplication(Base):
    def ready(self):
        self.prepared()
        self.assertEqual(self.run_script("token", stdin=join_token() + "\n").returncode, 0)

    def values(self):
        return dict(line.split("=", 1) for line in self.settings.read_text(encoding="utf-8").splitlines() if "=" in line)

    def test_a_plain_http_application_has_to_be_chosen_explicitly(self):
        self.ready()
        for env, needle in (
            ({"ORIGIN_URL": "http://10.0.4.7:8080"}, "ORIGIN_TRUST=plain"),
            ({"ORIGIN_URL": "http://10.0.4.7:8080", "ORIGIN_TRUST": "system"}, "ORIGIN_TRUST=plain"),
            ({"ORIGIN_URL": "https://app.internal:8443", "ORIGIN_TRUST": "plain"}, "http://"),
            ({"ORIGIN_URL": "http://10.0.4.7:8080", "ORIGIN_TRUST": "plain", "ORIGIN_SERVER_NAME": "app.internal"}, "ORIGIN_SERVER_NAME"),
            ({"ORIGIN_URL": "https://app.internal:8443", "ORIGIN_TRUST": "insecure"}, "ORIGIN_TRUST"),
        ):
            proc = self.run_script("agent", env=env)
            self.assertEqual(proc.returncode, 1, str(env) + proc.stdout + proc.stderr)
            self.assertIn(needle, proc.stderr, str(env))
            self.assertEqual(self.commands(), [], str(env))
            self.assertEqual(self.values()["ORIGIN_URL"], "", str(env))
        proc = self.run_script("agent", env={"ORIGIN_URL": "http://10.0.4.7:8080", "ORIGIN_TRUST": "plain"})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        values = self.values()
        self.assertEqual((values["ORIGIN_URL"], values["ORIGIN_TRUST"], values["ORIGIN_CA_PATH"]), ("http://10.0.4.7:8080", "plain", ""))
        self.assertIn("trust: plain", proc.stdout)
        self.log.unlink()
        again = self.run_script("agent")
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        changed = self.run_script("agent", env={"ORIGIN_URL": "https://app.example.org"})
        self.assertEqual(changed.returncode, 1, "an https address with the stored plain choice must be refused, not silently changed")
        public = self.run_script("agent", env={"ORIGIN_URL": "https://app.example.org", "ORIGIN_TRUST": "system"})
        self.assertEqual(public.returncode, 0, public.stdout + public.stderr)
        self.assertEqual(self.values()["ORIGIN_TRUST"], "system")

    def test_an_own_certificate_authority_is_copied_for_the_agents(self):
        self.ready()
        authority = self.folder / "own-ca.pem"
        authority.write_text("-----BEGIN CERTIFICATE-----\nstand-in\n-----END CERTIFICATE-----\n", encoding="utf-8")
        missing = self.run_script("agent", env={"ORIGIN_URL": "https://app.internal:8443", "ORIGIN_TRUST": "ca"})
        self.assertEqual(missing.returncode, 1)
        self.assertIn("ORIGIN_CA_FILE", missing.stderr)
        for trust in ("system", "installation"):
            mixed = self.run_script("agent", env={"ORIGIN_URL": "https://app.internal:8443", "ORIGIN_TRUST": trust, "ORIGIN_CA_FILE": str(authority)})
            self.assertEqual(mixed.returncode, 1, trust)
            self.assertIn("ORIGIN_TRUST=ca", mixed.stderr)
        wrong = self.run_script("agent", env={"ORIGIN_URL": "https://app.internal:8443", "ORIGIN_TRUST": "ca", "ORIGIN_CA_FILE": str(self.settings)})
        self.assertEqual(wrong.returncode, 1)
        self.assertEqual(self.commands(), [])
        proc = self.run_script("agent", env={"ORIGIN_URL": "https://app.internal:8443", "ORIGIN_TRUST": "ca", "ORIGIN_CA_FILE": str(authority)})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        copied = self.folder / "origin-ca" / "ca.crt"
        self.assertEqual(copied.read_text(encoding="utf-8"), authority.read_text(encoding="utf-8"))
        self.assertEqual(stat.S_IMODE(copied.stat().st_mode), 0o644)
        values = self.values()
        self.assertEqual((values["ORIGIN_TRUST"], values["ORIGIN_CA_PATH"]), ("ca", "/run/origin-ca/ca.crt"))

    def test_entry_files_are_written_private_for_the_chosen_server(self):
        self.prepared()
        home = self.folder / "home"
        home.mkdir()
        proc = self.run_script("entry-files", "nginx", env={"HOME": str(home)})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        target = home / "waf-entry" / "nginx"
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(target.parent.stat().st_mode), 0o700)
        self.assertEqual(sorted(item.name for item in target.iterdir()), ["agents-ca.crt", "client.crt", "client.key"])
        for item in target.iterdir():
            self.assertEqual(stat.S_IMODE(item.stat().st_mode), 0o600, item.name)
            self.assertIn("BEGIN", item.read_text(encoding="utf-8"))
        commands = self.commands()
        self.assertEqual(len(commands), 3)
        for line, source in zip(commands, ("nginx/upstream/tls.crt", "nginx/upstream/tls.key", "nginx/upstream/agents-ca.crt")):
            self.assertTrue(line.endswith("run --rm --no-deps -T --user 101:101 -v wafvox_secrets:/installation-secrets:ro --entrypoint cat nginx /installation-secrets/" + source), line)
        for wanted in ("/etc/waf/entry", str(target), "rm -r " + str(target), "127.0.0.1:7448", "127.0.0.1:7449"):
            self.assertIn(wanted, proc.stdout)
        self.log.unlink()
        chosen = self.folder / "handover"
        apache = self.run_script("entry-files", "apache", str(chosen), env={"HOME": str(home)})
        self.assertEqual(apache.returncode, 0, apache.stdout + apache.stderr)
        self.assertEqual(stat.S_IMODE(chosen.stat().st_mode), 0o700)
        self.assertEqual(sorted(item.name for item in chosen.iterdir()), ["agents-ca.crt", "client.pem"])
        self.assertFalse((home / "waf-entry" / "apache").exists())
        self.assertTrue(all("--user 82:82" in line and "/installation-secrets/apache/upstream/" in line for line in self.commands()))
        self.assertEqual([line.rsplit("/installation-secrets/", 1)[1] for line in self.commands()], ["apache/upstream/client.pem", "apache/upstream/agents-ca.crt"])
        self.log.unlink()
        for wrong in ("", "caddy"):
            refused = self.run_script("entry-files", wrong, env={"HOME": str(home)})
            self.assertEqual(refused.returncode, 1)
        self.assertEqual(self.commands(), [])

    def test_entry_files_never_land_in_the_installation_state_or_the_checkout(self):
        self.prepared()
        home = self.folder / "home"
        home.mkdir()
        proc = self.run_script("entry-files", "nginx", env={"HOME": str(home)})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        state = self.settings.parent
        self.assertFalse((state / "entry").exists())
        for path in state.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"BEGIN", path.read_bytes(), str(path))
                self.assertNotIn(path.suffix, (".key", ".pem", ".p12"), str(path))
        self.log.unlink()
        inside = ROOT / ".local" / ("entry-refused-" + self.folder.name)
        self.addCleanup(shutil.rmtree, inside, True)
        refused = self.run_script("entry-files", "nginx", str(inside), env={"HOME": str(home)})
        self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
        self.assertIn("outside", refused.stderr)
        self.assertEqual(self.commands(), [])
        self.assertFalse(inside.exists())
        without = self.run_script("entry-files", "nginx", env={"HOME": ""})
        self.assertEqual(without.returncode, 1)
        self.assertIn("directory", without.stderr)
        relative = self.run_script("entry-files", "nginx", "handover/nginx", env={"HOME": str(home)})
        self.assertEqual(relative.returncode, 1)
        self.assertIn("full path", relative.stderr)
        self.assertEqual(self.commands(), [])


class ModelDecision(Base):
    MODE = "MODEL_DECISION must be off, observe or enforce"
    THRESHOLD = "MODEL_DECISION_THRESHOLD must be a decimal from 0.50 to 0.99"
    FIELDS = "MODEL_DECISION_FIELDS must be all or offered"
    NAMES = ("MODEL_DECISION", "MODEL_DECISION_THRESHOLD", "MODEL_DECISION_FIELDS")

    def ready(self):
        self.prepared()
        self.assertEqual(self.run_script("token", stdin=join_token() + "\n").returncode, 0)

    def values(self):
        return dict(line.split("=", 1) for line in self.settings.read_text(encoding="utf-8").splitlines() if "=" in line)

    def passed(self):
        lines = [line for line in self.log.read_text(encoding="utf-8").splitlines() if line.startswith("model ")] if self.log.exists() else []
        self.assertTrue(lines, "the agents were not started")
        return tuple(lines[-1].split(" ")[1:])

    def start(self, **env):
        proc = self.run_script("agent", env={"ORIGIN_URL": "https://app.internal:8443", **env})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return proc

    def test_the_agents_let_the_model_check_every_parameter_when_nothing_is_chosen(self):
        self.ready()
        proc = self.start()
        self.assertEqual(self.passed(), ("enforce", "0.80", "all"))
        values = self.values()
        self.assertEqual(tuple(values[name] for name in self.NAMES), ("enforce", "0.80", "all"))
        self.assertIn("Model decision     enforce, threshold 0.80, fields all", proc.stdout)
        lines = [line for line in self.settings.read_text(encoding="utf-8").splitlines() if not line.startswith("MODEL_DECISION")]
        self.settings.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.log.unlink()
        older = self.start()
        self.assertEqual(self.passed(), ("enforce", "0.80", "all"), "a settings file written before these settings existed must get the same defaults")
        self.assertIn("Model decision     enforce, threshold 0.80, fields all", older.stdout)
        self.assertFalse(any(line.startswith("MODEL_DECISION") for line in self.settings.read_text(encoding="utf-8").splitlines()), "a default must not be written into an older settings file")

    def test_a_chosen_mode_threshold_and_fields_are_stored_kept_and_passed_to_the_agents(self):
        self.ready()
        proc = self.start(MODEL_DECISION="observe", MODEL_DECISION_THRESHOLD="0.9", MODEL_DECISION_FIELDS="offered")
        self.assertEqual(self.passed(), ("observe", "0.9", "offered"))
        values = self.values()
        self.assertEqual(tuple(values[name] for name in self.NAMES), ("observe", "0.9", "offered"))
        self.assertEqual(stat.S_IMODE(self.settings.stat().st_mode), 0o600)
        self.assertIn("Model decision     observe, threshold 0.9, fields offered", proc.stdout)
        self.log.unlink()
        again = self.run_script("agent")
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertEqual(self.passed(), ("observe", "0.9", "offered"), "a later run without the settings must keep the stored choice")
        self.start(MODEL_DECISION="enforce")
        self.assertEqual(self.passed(), ("enforce", "0.9", "offered"))
        self.assertEqual(self.values()["MODEL_DECISION"], "enforce")
        self.start(MODEL_DECISION_FIELDS="all")
        self.assertEqual(self.passed(), ("enforce", "0.9", "all"))
        self.assertEqual(self.values()["MODEL_DECISION_FIELDS"], "all")
        for threshold in ("0.50", "0.5", "0.99", "0.9900", "0.8125"):
            self.start(MODEL_DECISION_THRESHOLD=threshold)
            self.assertEqual(self.passed(), ("enforce", threshold, "all"))
            self.assertEqual(self.values()["MODEL_DECISION_THRESHOLD"], threshold)
        off = self.start(MODEL_DECISION="off")
        self.assertEqual(self.passed(), ("off", "0.8125", "all"))
        self.assertEqual(self.values()["MODEL_DECISION"], "off")
        self.assertIn("Model decision     off", off.stdout)
        self.log.unlink()
        kept = self.run_script("agent")
        self.assertEqual(kept.returncode, 0, kept.stdout + kept.stderr)
        self.assertEqual(self.passed(), ("off", "0.8125", "all"), "a stored off must survive later runs although the default is enforce")

    def test_an_invalid_mode_threshold_or_fields_choice_stops_the_command_before_docker(self):
        self.ready()
        self.start(MODEL_DECISION="observe", MODEL_DECISION_THRESHOLD="0.85", MODEL_DECISION_FIELDS="offered")
        self.log.unlink()
        before = self.settings.read_text(encoding="utf-8")
        cases = [({"MODEL_DECISION": mode}, self.MODE) for mode in ("on", "Enforce", "observe ", "true", "1")]
        cases += [({"MODEL_DECISION_THRESHOLD": value}, self.THRESHOLD) for value in ("0.49", "0.995", "0.9999", "1", "1.0", "0.12345", ".9", "0,9", "0.8a", "-0.8", "0.")]
        cases.append(({"MODEL_DECISION": "enforce", "MODEL_DECISION_THRESHOLD": "0.3"}, self.THRESHOLD))
        cases += [({"MODEL_DECISION_FIELDS": value}, self.FIELDS) for value in ("All", "allowed", "reviewed", "none", "all ")]
        for env, needle in cases:
            proc = self.run_script("agent", env={"ORIGIN_URL": "https://app.internal:8443", **env})
            self.assertEqual(proc.returncode, 1, str(env) + proc.stdout + proc.stderr)
            self.assertIn(needle, proc.stderr, str(env))
            self.assertEqual(self.commands(), [], str(env))
            self.assertEqual(self.settings.read_text(encoding="utf-8"), before, str(env))
        for name, value, needle in (("MODEL_DECISION", "on", self.MODE), ("MODEL_DECISION_THRESHOLD", "1", self.THRESHOLD), ("MODEL_DECISION_FIELDS", "some", self.FIELDS)):
            self.set_value(name, value)
            proc = self.run_script("agent")
            self.assertEqual(proc.returncode, 1, name + proc.stdout + proc.stderr)
            self.assertIn(needle, proc.stderr, name)
            self.assertEqual(self.commands(), [], name)
            self.settings.write_text(before, encoding="utf-8")


MAIL_FAKE = """#!/bin/sh
printf '%s\\n' "$*" >> "$FAKE_LOG"
case "$*" in
  *psql*) cat > "$FAKE_SQL"; [ -z "$FAKE_FAIL" ] || exit 2; printf '%s' "$FAKE_ROWS" ;;
esac
exit 0
"""
MAIL_ROWS = "2026-12-21 14:12:44 UTC  reset  owner@example.com\n  https://localhost:7442/reset-password?token=stand-in\n"


class Mail(Base):
    def setUp(self):
        super().setUp()
        (self.folder / "bin" / "docker").write_text(MAIL_FAKE, encoding="utf-8")
        self.sql = self.folder / "mail.sql"

    def read_mail(self, rows=MAIL_ROWS, fail=""):
        return self.run_script("mail", env={"FAKE_SQL": str(self.sql), "FAKE_ROWS": rows, "FAKE_FAIL": fail})

    def test_mail_prints_the_newest_stored_messages_with_their_links_read_only(self):
        self.prepared()
        proc = self.read_mail()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        commands = self.commands()
        self.assertEqual(len(commands), 1, commands)
        self.assertTrue(commands[0].startswith("compose --project-name wafvox "), commands[0])
        self.assertTrue(commands[0].endswith("exec -T --user postgres postgres psql --no-password -v ON_ERROR_STOP=1 -U postgres -d waf -q -At"), commands[0])
        query = self.sql.read_text(encoding="utf-8")
        self.assertIn("BEGIN TRANSACTION READ ONLY;", query)
        self.assertIn("FROM waf.mailbox", query)
        self.assertRegex(query, r"ORDER BY \w+\.id DESC LIMIT 10")
        for part in ("created_at", "recipient", "kind", "body"):
            self.assertIn(part, query)
        self.assertNotRegex(query, r"(?i)\b(insert|update|delete|drop|truncate|alter|create|grant)\b")
        self.assertIn("sends no e-mail", proc.stdout)
        self.assertIn(MAIL_ROWS.strip(), proc.stdout)
        self.assertNotIn("No messages", proc.stdout)

    def test_mail_says_when_there_is_no_message(self):
        self.prepared()
        proc = self.read_mail(rows="")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("No messages", proc.stdout)

    def test_mail_names_the_cause_when_the_database_cannot_be_read(self):
        self.prepared()
        proc = self.read_mail(fail="yes")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("install:", proc.stderr)
        self.assertIn("make install", proc.stderr)
        self.assertNotIn("sends no e-mail", proc.stdout)

    def test_mail_refuses_a_foreign_project_and_is_listed_in_the_usage(self):
        self.prepared()
        self.set_value("COMPOSE_PROJECT_NAME", "wafdemo")
        proc = self.read_mail()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertEqual(self.commands(), [])
        usage = self.run_script("unknown")
        self.assertEqual(usage.returncode, 2)
        self.assertIn("|mail|", usage.stdout)


class Render(Base):
    def render(self):
        if shutil.which("docker") is None:
            raise RuntimeError(lib.INFRA_MARKER + " docker executable not found, the installation files cannot be rendered")
        proc = self.run_script("env", real=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        done = self.run_script("config", "--format", "json", real=True)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        return json.loads(done.stdout)

    def test_the_installation_renders_under_its_own_name_without_any_demo_aid(self):
        rendered = self.render()
        self.assertEqual(rendered["name"], "wafvox")
        self.assertEqual(set(rendered["services"]), CONTROL_SERVICES | AGENT_SERVICES)
        self.assertEqual(set(rendered["services"]) & DEMO_AIDS, set())
        for name, service in rendered["services"].items():
            for key, value in environment_of(service).items():
                self.assertNotRegex(key, FORBIDDEN_NAME, name)
                self.assertNotIn("shop", value.lower(), name + " " + key)
            limits = service.get("deploy", {}).get("resources", {}).get("limits", {})
            self.assertTrue(limits.get("cpus") and limits.get("memory"), name + " has no resource limit")
        self.assertEqual(environment_of(rendered["services"]["agent"])["AGENT_BOOTSTRAP"], "off")
        for name in ("agent", "agent2"):
            self.assertEqual(environment_of(rendered["services"][name]).get("AGENT_PROXY_CERT_DIR"), "entry", name + " must present the entry listener certificate to entry servers")
        self.assertNotIn("AGENT_DEMO_ENROLL", environment_of(rendered["services"]["agent"]))
        for name in ("agent", "agent2"):
            env = environment_of(rendered["services"][name])
            self.assertEqual((env.get("AGENT_MODEL_DECISION"), env.get("AGENT_MODEL_DECISION_THRESHOLD"), env.get("AGENT_MODEL_DECISION_FIELDS")), ("enforce", "0.80", "all"), name + " must let the model check every parameter unless another choice is stored")
        control = environment_of(rendered["services"]["control"])
        self.assertEqual(control["CONTROL_LINK_URL"], "https://localhost:7442")
        self.assertEqual(control["CONTROL_PUBLIC_URL"], "https://localhost:7443")
        self.assertEqual(control.get("CONTROL_SIGNUP", "closed"), "closed", "the installation must not offer public sign-up")

    def test_only_the_demo_and_test_stack_open_sign_up(self):
        for path in (ROOT / "docker-compose.yml", ROOT / "deploy" / "compose" / "test.yml"):
            self.assertRegex(path.read_text(encoding="utf-8"), r"\n      CONTROL_SIGNUP: open\n", path.name)
        for path in (ROOT / "deploy" / "compose").glob("*.yml"):
            if path.name != "test.yml":
                self.assertNotIn("CONTROL_SIGNUP", path.read_text(encoding="utf-8"), path.name)

    def test_the_stored_model_decision_settings_reach_both_agents(self):
        self.render()
        self.set_value("MODEL_DECISION", "observe")
        self.set_value("MODEL_DECISION_THRESHOLD", "0.9")
        self.set_value("MODEL_DECISION_FIELDS", "offered")
        done = self.run_script("config", "--format", "json", real=True)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        services = json.loads(done.stdout)["services"]
        for name in ("agent", "agent2"):
            env = environment_of(services[name])
            self.assertEqual((env.get("AGENT_MODEL_DECISION"), env.get("AGENT_MODEL_DECISION_THRESHOLD"), env.get("AGENT_MODEL_DECISION_FIELDS")), ("observe", "0.9", "offered"), name)
        for name in set(services) - {"agent", "agent2"}:
            self.assertNotIn("AGENT_MODEL_DECISION", environment_of(services[name]), name)

    def test_published_ports_are_the_documented_ones_on_the_loopback_address(self):
        rendered = self.render()
        published = {}
        for name, service in rendered["services"].items():
            for port in service.get("ports", []):
                self.assertEqual(port.get("host_ip"), "127.0.0.1", name)
                published[(name, int(port["target"]))] = int(port["published"])
        self.assertEqual(published, {("web", 8443): 7442, ("control", 8443): 7443, ("nginx", 8443): 7444, ("agent", 8443): 7445, ("worker", 8447): 7447, ("agent", 8444): 7448, ("agent2", 8444): 7449})
        document = (ROOT / "docs" / "installation.md").read_text(encoding="utf-8")
        for (name, _), port in published.items():
            self.assertRegex(document, r"\| `[A-Z0-9_]+_PORT` \| " + str(port) + r" \| " + name + r" \|")

    def test_networks_do_not_reuse_the_fixed_subnets_of_the_demo(self):
        rendered = self.render()
        subnets = sorted(item["subnet"] for network in rendered["networks"].values() for item in (network.get("ipam") or {}).get("config") or [])
        self.assertEqual(subnets, ["172.31.240.0/28", "172.31.241.0/24"])


class Targets(unittest.TestCase):
    def dry(self, target):
        proc = subprocess.run(["make", "-n", target], capture_output=True, text=True, timeout=30, cwd=str(ROOT))
        self.assertEqual(proc.returncode, 0, target + " " + proc.stderr)
        return proc.stdout.strip()

    def test_make_targets_call_the_installation_script(self):
        expected = {"install": "up", "install-agent": "agent", "install-admin": "admin", "install-status": "status", "install-stop": "stop", "install-remove": "remove"}
        for target, command in expected.items():
            self.assertEqual(self.dry(target), "sh scripts/install.sh " + command, target)

    def test_the_confirm_target_passes_the_host_name_and_refuses_an_empty_one(self):
        self.assertEqual(self.dry("install-confirm"), 'test -n "$HOST" || { echo "usage: make install-confirm HOST=shop.example.org" >&2; exit 2; }; sh scripts/install.sh confirm "$HOST"')
        text = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn("install-confirm", next(line for line in text.splitlines() if line.startswith(".PHONY:")).split())
        folder = Path(tempfile.mkdtemp(prefix="waf-install-test-"))
        self.addCleanup(shutil.rmtree, folder, True)
        tools = folder / "bin"
        tools.mkdir()
        fake = tools / "docker"
        fake.write_text(FAKE, encoding="utf-8")
        fake.chmod(0o755)
        settings = folder / "state" / "install.env"
        log = folder / "docker.log"
        base = {k: v for k, v in os.environ.items() if k != "HOST" and not k.startswith(("CONTROL_", "AGENT_", "WORKER_", "WAF_", "COMPOSE_", "INSTALL_", "ORIGIN_", "MODEL_", "MAKE", "MFLAGS"))}
        base.update({"INSTALL_ENV": str(settings), "FAKE_LOG": str(log), "FAKE_LINK": LINK, "FAKE_FAIL": "", "PATH": str(tools) + os.pathsep + os.environ["PATH"]})
        made = subprocess.run(["sh", str(SCRIPT), "env"], capture_output=True, text=True, timeout=60, env=base, cwd=str(ROOT))
        self.assertEqual(made.returncode, 0, made.stdout + made.stderr)
        for extra in ([], ["HOST="]):
            empty = subprocess.run(["make", "install-confirm", *extra], capture_output=True, text=True, timeout=60, env=base, cwd=str(ROOT))
            self.assertNotEqual(empty.returncode, 0, str(extra))
            self.assertIn("usage: make install-confirm HOST=shop.example.org", empty.stderr)
            self.assertFalse(log.exists(), "an empty host name must not reach Docker")
        proc = subprocess.run(["make", "install-confirm", "HOST=billing.internal"], capture_output=True, text=True, timeout=60, env=base, cwd=str(ROOT))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        lines = [line for line in log.read_text(encoding="utf-8").splitlines() if line.startswith("compose --project-name")]
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].endswith("run --rm -T --no-deps control confirm-site billing.internal"), lines[0])
        log.unlink()
        odd = subprocess.run(["make", "install-confirm", "HOST=billing.internal; touch " + str(folder / "made")], capture_output=True, text=True, timeout=60, env=base, cwd=str(ROOT))
        self.assertFalse((folder / "made").exists(), "the host name was run as a command: " + odd.stdout + odd.stderr)

    def test_the_mail_target_prints_the_stored_messages(self):
        self.assertEqual(self.dry("install-mail"), "sh scripts/install.sh mail")
        text = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn("install-mail", next(line for line in text.splitlines() if line.startswith(".PHONY:")).split())

    def test_the_demo_targets_are_what_they_were(self):
        for target, command in {"demo": "demo", "up": "up", "down": "down", "build": "build", "admin": "admin"}.items():
            self.assertEqual(self.dry(target), "sh scripts/stack.sh " + command, target)
        body = (ROOT / "scripts" / "stack.sh").read_text(encoding="utf-8")
        self.assertNotIn("install.sh", body)
        self.assertIn('-f "$root/docker-compose.yml" -f "$root/deploy/compose/test.yml"', (ROOT / "scripts" / "compose.sh").read_text(encoding="utf-8"))

    def test_the_script_is_strict_and_quotes_its_variables(self):
        body = SCRIPT.read_text(encoding="utf-8")
        self.assertTrue(body.startswith("#!/bin/sh\nset -eu\n"))
        self.assertEqual(subprocess.run(["sh", "-n", str(SCRIPT)], capture_output=True, text=True, timeout=30).returncode, 0)
        for line in body.splitlines():
            stripped = re.sub(r'"(?:[^"\\]|\\.)*"', '""', line)
            stripped = re.sub(r"'[^']*'", "''", stripped)
            self.assertNotRegex(stripped, r"\$\{?[a-z_]+", "unquoted variable: " + line)


if __name__ == "__main__":
    unittest.main()

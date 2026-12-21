import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import lib
import scan

ROOT = lib.ROOT
SCRIPTS = ("upgrade.sh", "rollback.sh", "support.sh", "drill.sh")
WORKFLOWS = ROOT / ".github" / "workflows"
OWNED = (
    ["scripts/" + name for name in SCRIPTS]
    + ["tools/qa/evidence.py", "tests/stage17/stage.json", ".github/workflows/ci.yml", ".github/workflows/audit.yml"]
    + ["docs/installation.md", "docs/configuration.md", "docs/upgrade-and-rollback.md", "docs/operations.md", "docs/support.md", "CONTRIBUTING.md", "SECURITY.md"]
)
COMPONENTS = ("cmd/agent", "cmd/control", "cmd/adapter", "cmd/worker", "cmd/setup", "internal/buildinfo")
SETTING = re.compile(r'"((?:AGENT|CONTROL|WORKER|ADAPTER|SETUP|CELERIS|PRODUCT)_[A-Z0-9_]+|HEALTH_LISTEN|SECRETS_DIR|PGHOST|PGDATABASE|PGSUPERUSER)"')
WEB_SETTING = re.compile(r"process\.env\.([A-Z][A-Z0-9_]+)")
PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
ACTIONS = {"actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9"}


def text(relative):
    path = ROOT / relative
    if not path.is_file():
        raise AssertionError(relative + " does not exist")
    return path.read_text(encoding="utf-8")


def stand_in():
    folder = Path(tempfile.mkdtemp(prefix="waf-delivery-test-"))
    log = folder / "log"
    for name in ("docker", "git"):
        tool = folder / name
        tool.write_text("#!/bin/sh\nprintf '%s\\n' \"$0 $*\" >> '" + str(log) + "'\nexit 1\n", encoding="utf-8")
        tool.chmod(0o755)
    return folder, log


class Scripts(unittest.TestCase):
    def test_every_script_passes_the_shell_syntax_check(self):
        for path in sorted((ROOT / "scripts").glob("*.sh")):
            proc = subprocess.run(["sh", "-n", str(path)], capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, path.name + " " + proc.stderr)
        for name in SCRIPTS:
            self.assertTrue((ROOT / "scripts" / name).is_file(), name)

    def test_delivered_files_carry_no_comments_no_secrets_and_are_english(self):
        present = [name for name in OWNED if (ROOT / name).is_file()]
        self.assertEqual(sorted(present), sorted(OWNED), "missing: " + ", ".join(sorted(set(OWNED) - set(present))))
        extra = sorted(str(path.relative_to(ROOT)) for path in (ROOT / "tests" / "stage17").rglob("*") if path.is_file() and "__pycache__" not in path.parts)
        for name in present + extra:
            body = (ROOT / name).read_text(encoding="utf-8")
            self.assertEqual(scan.comment_lines(name, body), [], name)
            self.assertEqual(scan.language_findings_for(name, body), [], name)
        self.assertEqual(scan.secret_findings(ROOT, present + extra), [])

    def test_usage_is_printed_for_unknown_arguments_without_touching_docker(self):
        folder, log = stand_in()
        env = dict(os.environ, PATH=str(folder) + os.pathsep + os.environ["PATH"])
        for name in SCRIPTS:
            proc = subprocess.run(["sh", str(ROOT / "scripts" / name), "--no-such-option"], capture_output=True, text=True, timeout=30, env=env)
            self.assertEqual(proc.returncode, 2, name + " " + proc.stdout + proc.stderr)
            self.assertIn("usage: " + name, proc.stdout, name)
        self.assertFalse(log.exists(), log.read_text(encoding="utf-8") if log.exists() else "")

    def test_rollback_and_removal_are_the_only_places_that_delete_volumes(self):
        for name in ("upgrade.sh", "support.sh"):
            body = text("scripts/" + name)
            for forbidden in ("volume rm", "--volumes", " prune"):
                self.assertNotIn(forbidden, body, name)
            self.assertNotRegex(body, r"\bdown\b", name)
        rollback = text("scripts/rollback.sh")
        for forbidden in ("volume rm", "--volumes", " prune", "restore.sh"):
            self.assertNotIn(forbidden, rollback)
        self.assertIn("--confirm-data-loss", rollback)

    def test_drill_plan_uses_its_own_project_ports_and_directory(self):
        folder, log = stand_in()
        env = dict(os.environ, PATH=str(folder) + os.pathsep + os.environ["PATH"])
        for key in list(env):
            if key.startswith("DRILL_"):
                del env[key]
        proc = subprocess.run(["sh", str(ROOT / "scripts" / "drill.sh"), "plan"], capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(log.exists())
        self.assertRegex(proc.stdout, r"project\s+wafdrill\n")
        self.assertRegex(proc.stdout, r"project\s+wafdemo\n")
        self.assertIn(str(ROOT / ".local" / "drill"), proc.stdout)
        defaults = set(re.findall(r"=(\d{4,5})$", text(".env.example"), re.MULTILINE))
        chosen = set(re.findall(r"\b(1\d{4})\b", proc.stdout))
        self.assertEqual(len(chosen), 7, proc.stdout)
        self.assertEqual(chosen & defaults, set())
        self.assertRegex(proc.stdout, r"image names\s+local/wafdrill-\*, never local/waf-\*")
        self.assertRegex(proc.stdout, r"starting version\s+b00c464 \(Stage 11, last migration 0008\)")
        self.assertIn("reserve of 2048 MiB", proc.stdout)
        for settings in ({"DRILL_PROJECT": "wafdemo"}, {"DRILL_PROJECT": "waftools"}, {"DRILL_PROJECT": "waf"}, {"DRILL_PROJECT": "waf-second"}, {"DRILL_PROJECT": "Bad Name"}, {"DRILL_DIR": str(ROOT)}, {"DRILL_DIR": str(ROOT / ".local")}, {"DRILL_PORT_OFFSET": "0"}, {"DRILL_NET": "10"}, {"DRILL_PARK": "yes"}, {"DRILL_DISK_RESERVE_MB": "some"}, {"DRILL_DOCKER_DISK": "elsewhere"}):
            refused = subprocess.run(["sh", str(ROOT / "scripts" / "drill.sh"), "plan"], capture_output=True, text=True, timeout=30, env=dict(env, **settings))
            self.assertEqual(refused.returncode, 1, str(settings) + refused.stdout)
            self.assertIn("drill error", refused.stderr, str(settings))
        self.assertFalse(log.exists())

    def test_drill_removes_only_what_carries_its_own_name(self):
        body = text("scripts/drill.sh")
        self.assertEqual(re.findall(r"docker image rm [^\n]*", body), ['docker image rm "$name" >/dev/null 2>&1 || true ;; esac'])
        self.assertIn('case "$name" in "$own"*) docker image rm', body)
        for line in body.splitlines():
            if "volume rm" in line or "network rm" in line or "docker rm -f" in line:
                self.assertIn('"$project"', line, line)
        for forbidden in ("prune", "rmi", "--rmi", "stack.sh build"):
            self.assertNotIn(forbidden, body.replace("inside sh scripts/stack.sh build", ""))
        self.assertEqual(body.count("down --volumes"), 1)
        self.assertIn("inside sh scripts/compose.sh --profile setup --profile test down --volumes --remove-orphans", body)
        self.assertIn("go mod download", text("scripts/stack.sh"), "scripts/stack.sh no longer fills the module cache; the drill and its stand-in assume it does")

    def test_drill_reports_missing_infrastructure_with_the_marker(self):
        folder, log = stand_in()
        base = tempfile.mkdtemp(prefix="waf-delivery-test-")
        env = dict(os.environ, PATH=str(folder) + os.pathsep + os.environ["PATH"], DRILL_DIR=base)
        proc = subprocess.run(["sh", str(ROOT / "scripts" / "drill.sh"), "park"], capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertIn(lib.INFRA_MARKER, proc.stderr)

    def test_stage_manifest_uses_the_runner_structure_and_starts_no_loop(self):
        manifest = json.loads(text("tests/stage17/stage.json"))
        self.assertTrue(set(manifest) <= {"setup", "host", "go", "junit", "after", "stack", "inputs"})
        self.assertEqual(manifest["host"], ["tests/stage17/host"])
        self.assertEqual(manifest["after"], ["tests/stage17/drill", "tests/stage17/after"], "the drill parks the development stack, so it runs after the end-to-end and browser suites that need it")
        self.assertEqual([g["packages"] for g in manifest["go"]], [["./tests/stage17"]])
        self.assertEqual([j["argv"] for j in manifest["junit"]], [["sh", "tests/stage17/panel.sh"]])
        for folder in manifest["host"] + manifest["after"]:
            self.assertTrue(list((ROOT / folder).glob("test_*.py")), folder)
        body = text("tests/stage17/stage.json") + text("scripts/drill.sh") + text("tests/stage17/drill/test_drill.py")
        for forbidden in ("gate.py", "make demo", "make verify", "make qa-", "run.py"):
            self.assertNotIn(forbidden, body)


class Workflows(unittest.TestCase):
    def test_pipeline_runs_on_pull_requests_and_main_with_read_only_permissions(self):
        body = text(".github/workflows/ci.yml")
        self.assertRegex(body, r"(?m)^on:\n  pull_request:\n  push:\n    branches:\n      - main\n")
        self.assertRegex(body, r"(?m)^permissions:\n  contents: read\n(?!  )")
        self.assertNotRegex(body, r"(?m)^\s+permissions:")
        self.assertIn("persist-credentials: false", body)
        self.assertIn("fetch-depth: 0", body)
        self.assertRegex(body, r"(?m)^    timeout-minutes: \d+$")
        self.assertNotIn("pull_request_target", body)
        self.assertNotRegex(body, r"\{\{\s*secrets\b")
        self.assertNotIn("${{ github.event", body)

    def test_pipeline_runs_every_required_check(self):
        body = text(".github/workflows/ci.yml")
        needed = (
            "make preflight",
            "python3 quality/selftest.py",
            "gofmt -l cmd internal tools tests",
            "go vet ./...",
            "go build ./...",
            "go run ./tools/licenses",
            "node scripts/licenses.mjs",
            "npm run -s typecheck",
            "npm run -s lint",
            "npm run -s format:check",
            "make verify",
            "python3 tools/qa/evidence.py",
        )
        position = -1
        for needle in needed:
            found = body.find(needle)
            self.assertGreater(found, -1, needle)
            self.assertGreater(found, position, needle + " is out of order")
            position = found

    def test_no_step_swallows_a_failing_exit_code(self):
        for path in sorted(WORKFLOWS.glob("*.yml")):
            body = path.read_text(encoding="utf-8")
            for forbidden in ("continue-on-error", "|| true", "|| :", "set +e", "|| echo", "; true", "exit 0", "--ignore-pull-failures"):
                self.assertNotIn(forbidden, body, path.name)
            self.assertRegex(body, r"(?m)^defaults:\n  run:\n    shell: bash\n", path.name)
            for line in body.splitlines():
                if line.strip().startswith("run:") or line.strip().startswith("- run:"):
                    command = line.split("run:", 1)[1].strip()
                    if command not in ("|", ">"):
                        self.assertNotRegex(command, r"[^|]\|[^|]", path.name + " pipes inside " + command)

    def test_actions_are_pinned_to_verified_commits(self):
        for path in sorted(WORKFLOWS.glob("*.yml")):
            used = re.findall(r"(?m)^\s+(?:- )?uses: (\S+)$", path.read_text(encoding="utf-8"))
            self.assertTrue(used, path.name)
            for reference in used:
                self.assertRegex(reference, PINNED, path.name)
                name, _, commit = reference.partition("@")
                self.assertEqual(ACTIONS.get(name), commit, path.name + " " + name)

    def test_reports_are_uploaded_even_when_a_step_failed(self):
        body = text(".github/workflows/ci.yml")
        steps = re.split(r"(?m)^      - ", body)
        uploads = [step for step in steps if "actions/upload-artifact@" in step]
        self.assertGreaterEqual(len(uploads), 3)
        joined = "\n".join(uploads)
        for step in uploads:
            self.assertIn("if: always()", step)
        for needle in (".gate-local/", "reports/junit/", "web/test-results/", "reports/evidence.md", "reports/evidence.json", "reports/drill/"):
            self.assertIn(needle, joined)
        evidence = [step for step in steps if "tools/qa/evidence.py" in step]
        self.assertEqual(len(evidence), 1)
        self.assertIn("if: always()", evidence[0])

    def test_weekly_audit_needs_no_secret(self):
        body = text(".github/workflows/audit.yml")
        self.assertRegex(body, r"(?m)^  schedule:\n    - cron: \"\d+ \d+ \* \* \d\"$")
        self.assertRegex(body, r"(?m)^permissions:\n  contents: read\n(?!  )")
        self.assertNotRegex(body, r"\{\{\s*secrets\b")
        self.assertIn("govulncheck", body)
        self.assertIn("npm audit", body)


class Documents(unittest.TestCase):
    def test_installation_covers_prerequisites_first_start_secrets_name_key_ports_and_removal(self):
        body = text("docs/installation.md")
        for needle in ("## Prerequisites", "| Docker Engine |", "NOT MEASURED", "make preflight", "make demo", "setup link", "## Where secrets live", "secrets` volume", "PRODUCT_NAME", "CELERIS_API_KEY", "setup generate", "## Ports", "| `CONTROL_PORT` | 8443 |", "| `WEB_PORT` | 8442 |", "127.0.0.1", "## Removal", "down --volumes", "## Trusting the local certificate", "AGENT_UPLOADS", "COMPOSE_PROJECT_NAME", "configuration.md", "upgrade-and-rollback.md"):
            self.assertIn(needle, body)
        ports = dict(re.findall(r"(?m)^([A-Z]+_PORT)=(\d+)$", text(".env.example")))
        self.assertGreaterEqual(len(ports), 7)
        for name, value in ports.items():
            self.assertIn("| `" + name + "` | " + value + " |", body)

    def test_getting_started_takes_a_newcomer_from_nothing_to_a_protected_application(self):
        body = text("docs/getting-started.md")
        for needle in (
            "## Contents", "Docker Desktop", "Colima", "Docker Engine", "make preflight", "make install", "setup link",
            "make install-admin", ".local/install/pki/ca.crt", "Connect a site", "host.docker.internal", "make install-confirm HOST=",
            "Analyse first", "sh scripts/install.sh token", "ORIGIN_TRUST=plain", "ORIGIN_TRUST=system", "ORIGIN_TRUST=ca",
            "sh scripts/install.sh entry-files nginx", "/etc/waf/entry", "nginx -t", "httpd -t", "httpd -k graceful", "OpenSSL 1.1.1",
            "Protection test", "MODEL_DECISION", "MODEL_DECISION_THRESHOLD", "MODEL_DECISION_FIELDS", "K-152", "Monthly cap",
            "make install-status", "make install-stop", "make install-remove", "make install-mail", "ROUTE_UNKNOWN", "503",
            "TLSv1.3", "127.0.0.1", "no public sign-up", "CONTROL_SIGNUP", "invitation", "tools/sample-app/app.py", "shop.acme.test",
            "--resolve shop.acme.test:10443:127.0.0.1", "openssl req", "-c ", "installation.md",
        ):
            self.assertIn(needle, body)
        self.assertNotIn("billing", body)
        self.assertNotRegex(body, r"(?i)quota|subscription|paid plan|pricing")
        contents = body[body.index("## Contents") : body.index("\n## ", body.index("## Contents") + 3)]
        for heading in re.findall(r"(?m)^## (.+)$", body):
            if heading != "Contents":
                self.assertIn("[" + heading + "]", contents, heading)
        phony = next(line for line in text("Makefile").splitlines() if line.startswith(".PHONY:")).split()[1:]
        for target in sorted(set(re.findall(r"\bmake ([a-z][a-z-]*)", body))):
            self.assertIn(target, phony, "make " + target)
        usage = re.search(r"usage: install\.sh ([a-z|-]+)", text("scripts/install.sh")).group(1).split("|")
        for command in sorted(set(re.findall(r"sh scripts/install\.sh ([a-z-]+)", body))):
            self.assertIn(command, usage, command)
        settings = dict(line.split("=", 1) for line in text("deploy/compose/install.env.example").splitlines() if "=" in line)
        for name, value in settings.items():
            if name.endswith("_PORT"):
                self.assertIn("| " + value + " |", body, name)
        app = text("tools/sample-app/app.py")
        self.assertIn('("0.0.0.0", 8090)', app)
        for route in ('"/health"', '"/search"', "/products/", '"/login"'):
            self.assertIn(route, app)
        self.assertIn("docs/getting-started.md", text("README.md"))
        self.assertIn("getting-started.md", text("docs/installation.md"))

    def test_configuration_lists_every_setting_the_components_read(self):
        body = text("docs/configuration.md")
        self.assertRegex(body, r"read on \d{4}-\d{2}-\d{2}")
        listed = set(re.findall(r"(?m)^\| `([A-Z][A-Z0-9_]+)` \|", body))
        missing = []
        for folder in COMPONENTS:
            for path in sorted((ROOT / folder).glob("*.go")):
                if path.name.endswith("_test.go"):
                    continue
                for name in SETTING.findall(path.read_text(encoding="utf-8")):
                    if name not in listed:
                        missing.append(name + " (" + folder + "/" + path.name + ")")
        for path in [ROOT / "web" / "server.mjs", ROOT / "web" / "proxy.ts", *sorted((ROOT / "web" / "lib").rglob("*.ts"))]:
            if path.name.endswith(".test.ts") or not path.is_file():
                continue
            for name in WEB_SETTING.findall(path.read_text(encoding="utf-8")):
                if name not in listed:
                    missing.append(name + " (web/" + path.name + ")")
        self.assertEqual(sorted(set(missing)), [], "docs/configuration.md does not list these settings; add a row for each")
        read = set()
        for folder in COMPONENTS:
            for path in sorted((ROOT / folder).glob("*.go")):
                if not path.name.endswith("_test.go"):
                    read.update(SETTING.findall(path.read_text(encoding="utf-8")))
        for path in [ROOT / "web" / "server.mjs", ROOT / "web" / "proxy.ts", *sorted((ROOT / "web" / "lib").rglob("*.ts"))]:
            if path.is_file() and not path.name.endswith(".test.ts"):
                read.update(WEB_SETTING.findall(path.read_text(encoding="utf-8")))
        first = body[: body.index("## Settings of the Compose files")]
        obsolete = sorted(set(re.findall(r"(?m)^\| `([A-Z][A-Z0-9_]+)` \|", first)) - read)
        self.assertEqual(obsolete, [], "docs/configuration.md lists settings that the code no longer reads; remove their rows")
        for row in re.findall(r"(?m)^\| `[A-Z][A-Z0-9_]+` \|.*$", body):
            self.assertEqual(row.count("|"), 5, row)

    def test_upgrade_document_says_what_is_and_is_not_rolled_back(self):
        body = text("docs/upgrade-and-rollback.md")
        for needle in ("sh scripts/upgrade.sh", "--from", "--from-tree", "rollback point", "--confirm-data-loss", "is lost", "## What a rollback returns", "## What a rollback does not return", "state store", "secrets volume", "agents keep enforcing", "How this is verified", "scripts/drill.sh", "never deletes a volume", "re-run", "forward-only", "NOT RUN", "local/waf-", "PostgreSQL major version"):
            self.assertIn(needle, body)
        for needle in ("b00c464", "last migration is 0008", "0012_roles", "`read_only`", "`support`", "reads 200 or 404", "local/wafdrill-", "DRILL_DISK_RESERVE_MB", "2048 MiB", "upper bound", "not a measurement", "docker builder prune", "empty module cache", "usage-and-alerts.md", "scaling-and-resilience.md", "backup-and-restore.md", "sends no request that reaches the origin"):
            self.assertIn(needle, body)

    def test_documents_do_not_describe_removed_product_concepts(self):
        for name in ("docs/installation.md", "docs/configuration.md", "docs/operations.md", "docs/support.md", "docs/upgrade-and-rollback.md", "CONTRIBUTING.md", "SECURITY.md"):
            body = text(name).replace("AGENT_API_QUOTAS", "")
            self.assertNotRegex(body, r"(?i)quota|subscription|paid plan|pricing|usage limit|limit profile|LIMIT_PROFILES", name)
            if name != "docs/upgrade-and-rollback.md":
                self.assertNotIn("billing", body, name)
        helper = text("tests/stage17/drill/drilltool.py")
        self.assertNotRegex(helper, r"(?i)quota|limit profile|subscription")

    def test_operations_document_covers_checks_endpoints_metrics_logs_and_outages(self):
        body = text("docs/operations.md")
        for needle in ("## Daily checks", "/healthz", "/readyz", "HEALTH_LISTEN", "waf_requests_total", "waf_state_store_up", "waf_adapter_requests_total", "## Logs", "compose.sh logs", "## Certificates", "825 days", "30 days", "## Backup schedule", "scripts/backup.sh", "## When the control plane is down", "## When the database is down", "## When the state store is down", "STORE_UNAVAILABLE", "support.md"):
            self.assertIn(needle, body)
        for needle in ("GET /api/v1/platform/health", "waf_usage_minutes_total", "waf_usage_identity_changes_total", "waf_events_total", "waf_inflight_requests", "waf_review_samples_total", "process_cpu_seconds_total", "process_resident_memory_bytes", "usage-and-alerts.md", "scaling-and-resilience.md", "backup-and-restore.md", "performance.md", "ai-review.md"):
            self.assertIn(needle, body)
        code = ""
        for folder in ("cmd", "internal"):
            for path in sorted((ROOT / folder).rglob("*.go")):
                if not path.name.endswith("_test.go"):
                    code += path.read_text(encoding="utf-8")
        named = sorted(set(re.findall(r"`((?:waf|process)_[a-z0-9_]+)`", body)))
        self.assertGreater(len(named), 60)
        adapter = set(re.findall(r'\{"([a-z_]+)", m\.[A-Za-z]+\}', (ROOT / "cmd" / "adapter" / "main.go").read_text(encoding="utf-8")))
        self.assertGreater(len(adapter), 5)
        unknown = [name for name in named if name not in code and not (name.startswith("waf_adapter_") and name[len("waf_adapter_") : -len("_total")] in adapter)]
        self.assertEqual(unknown, [], "docs/operations.md names metrics that the code does not export")
        for name in sorted(adapter):
            self.assertIn("`waf_adapter_" + name + "_total`", body)
        for name in sorted(set(re.findall(r"\b(waf_(?:usage|event|events|state_store|review|inflight)[a-z0-9_]*)", code))):
            self.assertIn("`" + name + "`", body, name)

    def test_support_document_describes_the_bundle_and_its_limits(self):
        body = text("docs/support.md")
        for needle in ("sh scripts/support.sh", "--include", "refuses", "masked", "[ipv4]", "[token]", "versions.txt", "config.txt", "health.txt", "logs/", "MANIFEST", "Read the files", "SECURITY.md", "not collected"):
            self.assertIn(needle, body)

    def test_contribution_and_security_documents_exist_with_their_rules(self):
        contributing = text("CONTRIBUTING.md")
        for needle in ("Apache", "test first", "No comment lines", "English", "quality/gate.py", "make verify", "secrets", "sh scripts/tools.sh"):
            self.assertIn(needle, contributing)
        security = text("SECURITY.md")
        for needle in ("## Reporting", "privately", "Do not open a public issue", "## Supported versions", "## Scope", "Out of scope", "90 days"):
            self.assertIn(needle, security)
        self.assertNotRegex(security, r"[A-Za-z0-9._%+-]+@(?!example\.)[A-Za-z0-9.-]+\.[a-z]{2,}")

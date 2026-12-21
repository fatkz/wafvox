import os
import re
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

import lib


def version_tuple(text):
    match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text)
    if not match:
        return (0, 0, 0)
    return tuple(int(part or 0) for part in match.groups())


def fake_path(docker_script):
    folder = tempfile.mkdtemp(prefix="preflight-")
    for name in ("cut", "tr", "head", "make"):
        real = shutil.which(name)
        os.symlink(real, os.path.join(folder, name))
    if docker_script is not None:
        target = Path(folder) / "docker"
        target.write_text(docker_script, encoding="utf-8")
        target.chmod(target.stat().st_mode | stat.S_IXUSR)
    return folder


def preflight(folder):
    env = {"PATH": folder, "HOME": os.environ.get("HOME", "/")}
    return lib.sh([shutil.which("sh"), "scripts/preflight.sh"], env=env)


class Prerequisites(unittest.TestCase):
    def test_docker_engine_is_reachable_and_recent(self):
        proc = lib.sh(["docker", "version", "--format", "{{.Server.Version}}"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertGreaterEqual(version_tuple(proc.stdout), (28, 0, 0))

    def test_compose_plugin_is_recent(self):
        proc = lib.sh(["docker", "compose", "version", "--short"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertGreaterEqual(version_tuple(proc.stdout), (2, 26, 0))

    def test_gnu_make_is_available(self):
        proc = lib.sh(["make", "--version"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(proc.stdout.startswith("GNU Make"), proc.stdout[:80])
        self.assertGreaterEqual(version_tuple(proc.stdout), (3, 81, 0))

    def test_python_supports_the_gate(self):
        self.assertGreaterEqual(sys.version_info[:2], (3, 10))

    def test_preflight_reports_real_versions(self):
        engine = lib.sh(["docker", "version", "--format", "{{.Server.Version}}"]).stdout.strip()
        compose = lib.sh(["docker", "compose", "version", "--short"]).stdout.strip().lstrip("v")
        proc = lib.sh(["sh", "scripts/preflight.sh"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("OK: Docker Engine " + engine, proc.stdout)
        self.assertIn("OK: Docker Compose " + compose, proc.stdout)
        self.assertIn("OK: GNU Make", proc.stdout)
        self.assertNotIn("MISSING", proc.stdout)

    def test_preflight_names_missing_docker(self):
        proc = preflight(fake_path(None))
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("MISSING: Docker Engine (docker command not found)", proc.stdout)
        self.assertIn("OK: GNU Make", proc.stdout)
        self.assertEqual(proc.stdout.count("MISSING"), 1, proc.stdout)

    def test_preflight_reports_stopped_engine(self):
        proc = preflight(fake_path("#!/bin/sh\nexit 1\n"))
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("MISSING: Docker Engine is not running", proc.stdout)

    def test_preflight_names_missing_compose_plugin(self):
        script = '#!/bin/sh\nif [ "$1" = version ]; then echo 29.0.0; exit 0; fi\nexit 1\n'
        proc = preflight(fake_path(script))
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("OK: Docker Engine 29.0.0", proc.stdout)
        self.assertIn("MISSING: Docker Compose plugin", proc.stdout)
        self.assertEqual(proc.stdout.count("MISSING"), 1, proc.stdout)

    def test_preflight_rejects_outdated_versions(self):
        script = '#!/bin/sh\nif [ "$1" = version ]; then echo 20.10.5; exit 0; fi\nif [ "$1" = compose ]; then echo v2.10.2; exit 0; fi\nexit 1\n'
        proc = preflight(fake_path(script))
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("MISSING: Docker Engine 20.10.5 is too old", proc.stdout)
        self.assertIn("MISSING: Docker Compose 2.10.2 is too old", proc.stdout)

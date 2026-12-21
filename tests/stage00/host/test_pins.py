import json
import re
import unittest

import lib

ROOT = lib.ROOT
PIN = re.compile(r"^[a-z0-9./-]+:v?\d[A-Za-z0-9._-]*@sha256:[a-f0-9]{64}$|^[a-z0-9./-]+:nonroot@sha256:[a-f0-9]{64}$")


def tag_version(image):
    return re.search(r":v?(\d+\.\d+\.\d+)", image).group(1)


def version_key(text):
    return tuple(int(part) for part in text.split("."))


class Pins(unittest.TestCase):
    def test_images_are_pinned_by_tag_and_digest(self):
        pins = lib.versions()
        for name in ("GO_IMAGE", "NODE_IMAGE", "RUNTIME_IMAGE", "POSTGRES_IMAGE", "VALKEY_IMAGE", "NGINX_IMAGE", "HTTPD_IMAGE", "PLAYWRIGHT_IMAGE"):
            self.assertIn(name, pins)
        for name, image in pins.items():
            self.assertRegex(image, PIN, name)
            self.assertNotIn(":latest", image, name)

    def test_compose_files_reference_pins_only(self):
        pins = lib.versions()
        files = list(ROOT.glob("docker-compose*.yml")) + list((ROOT / "deploy" / "compose").glob("*.yml"))
        self.assertTrue(files)
        for path in files:
            for line in path.read_text(encoding="utf-8").splitlines():
                match = re.match(r"\s*image:\s*(\S+)\s*$", line)
                if not match:
                    continue
                value = match.group(1).strip("\"'")
                reference = re.fullmatch(r"\$\{([A-Z_]+)\}", value)
                local = re.fullmatch(r"local/[a-z0-9-]+:[a-z0-9.-]+", value)
                self.assertTrue(reference or local, f"{path.name} unpinned image {value}")
                if reference:
                    self.assertIn(reference.group(1), pins, path.name)

    def test_dockerfiles_use_pinned_bases(self):
        pins = lib.versions()
        for path in sorted((ROOT / "deploy" / "docker").glob("*Dockerfile*")):
            stages = set()
            for line in path.read_text(encoding="utf-8").splitlines():
                match = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", line, re.IGNORECASE)
                if not match:
                    continue
                base = match.group(1)
                reference = re.fullmatch(r"\$\{([A-Z_]+)\}", base)
                self.assertTrue(reference or base in stages or base == "scratch", f"{path.name} unpinned base {base}")
                if reference:
                    self.assertIn(reference.group(1), pins, path.name)
                if match.group(2):
                    stages.add(match.group(2))

    def test_go_toolchain_matches_pin(self):
        pinned = tag_version(lib.versions()["GO_IMAGE"])
        proc = lib.tool("gotools", "go", "version")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("go" + pinned + " ", proc.stdout)
        directive = re.search(r"^go (\d+\.\d+(?:\.\d+)?)$", (ROOT / "go.mod").read_text(encoding="utf-8"), re.MULTILINE)
        self.assertIsNotNone(directive)
        self.assertLessEqual(version_key(directive.group(1)), version_key(pinned))

    def test_node_runtime_matches_pin(self):
        pinned = tag_version(lib.versions()["NODE_IMAGE"])
        proc = lib.tool("webtools", "node", "--version")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "v" + pinned)

    def test_go_modules_verify(self):
        proc = lib.tool("gotools", "go", "mod", "verify")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_npm_dependencies_are_exact_and_locked(self):
        package = json.loads((ROOT / "web" / "package.json").read_text(encoding="utf-8"))
        lock = json.loads((ROOT / "web" / "package-lock.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(lock["lockfileVersion"], 3)
        direct = {}
        for section in ("dependencies", "devDependencies"):
            for name, version in package.get(section, {}).items():
                self.assertRegex(version, r"^\d+\.\d+\.\d+$", name)
                direct[name] = version
            self.assertEqual(lock["packages"][""].get(section, {}), package.get(section, {}))
        self.assertTrue(direct)
        for name, version in direct.items():
            entry = lock["packages"]["node_modules/" + name]
            self.assertEqual(entry["version"], version, name)
            self.assertTrue(entry.get("integrity", "").startswith("sha512-"), name)

    def test_installed_web_packages_match_lock(self):
        package = json.loads((ROOT / "web" / "package.json").read_text(encoding="utf-8"))
        proc = lib.tool("webtools", "npm", "ls", "--json", "--depth=0")
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        installed = json.loads(proc.stdout)["dependencies"]
        for section in ("dependencies", "devDependencies"):
            for name, version in package.get(section, {}).items():
                self.assertEqual(installed[name]["version"], version, name)

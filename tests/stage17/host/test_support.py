import os
import stat
import tarfile
import unittest

from sandbox17 import SERVICES, Sandbox

SESSION = "ses_" + "A1b2C3d4" * 5
MANAGEMENT = "wafk_" + "live" + "_" + "Zx9Yw8Vu7T" * 3
PROVIDER = "provider-" + "k3y-" * 6 + "end"
BEARER = "Qm9" + "va2VuVmFsdWU" * 3
MAIL = "owner.person@customer.example"
CLIENT_V4 = "203.0.113.77"
INTERNAL_V4 = "172.31.251.11"
CLIENT_V6 = "2001:db8:85a3:0:0:8a2e:370:7334"
SHORT_V6 = "2001:db8::7"
PEM_OPEN = "-----BEGIN " + "PRIVATE KEY-----"
PEM_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
PEM_CLOSE = "-----END " + "PRIVATE KEY-----"
SENSITIVE = (SESSION, MANAGEMENT, PROVIDER, BEARER, MAIL, CLIENT_V4, INTERNAL_V4, CLIENT_V6, SHORT_V6, PEM_BODY, "PRIVATE KEY", "hunter2-long-value")
CONTROL_LOG = "\n".join(
    [
        "2026-12-18T10:15:00.000000001Z control listening :8443 :8444",
        "2026-12-18T10:15:01.000000001Z login accepted email=" + MAIL + " client=" + CLIENT_V4 + " session=" + SESSION,
        "2026-12-18T10:15:02.000000001Z request_id=req_01HZX0000000000000000000AB route=search-v1 status=403 client=" + CLIENT_V6,
        "2026-12-18T10:15:03.000000001Z Authorization: Bearer " + BEARER,
        '2026-12-18T10:15:04.000000001Z {"password":"hunter2-long-value","user":"x"}',
        "2026-12-18T10:15:05.000000001Z provider rejected key " + PROVIDER,
        "2026-12-18T10:15:06.000000001Z management key " + MANAGEMENT + " created from " + SHORT_V6,
        "2026-12-18T10:15:06.500000001Z upstream answered with bearer " + BEARER + " in the body",
        PEM_OPEN,
        PEM_BODY,
        PEM_CLOSE,
        "2026-12-18T10:15:07.000000001Z ready",
    ]
) + "\n"


class Base(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        self.addCleanup(self.box.close)
        self.box.tree("v1", 3)
        self.box.install("v1")
        (self.box.state / "logs" / "control").write_text(CONTROL_LOG, encoding="utf-8")
        (self.box.state / "logs" / "agent").write_text("2026-12-18T10:16:00.000000001Z blocked client=" + CLIENT_V4 + " upstream=" + INTERNAL_V4 + ":8443\n", encoding="utf-8")
        (self.box.root / ".env").write_text("PRODUCT_NAME=wafvox\nCONTROL_PORT=8443\nCELERIS_API_KEY=" + PROVIDER + "\n", encoding="utf-8")
        self.out = self.box.base / "bundles"
        self.extra = "    environment:\n      CELERIS_API_KEY: " + PROVIDER + "\n      CONTROL_TRUSTED_PROXIES: 172.31.248.0/28\n"

    def support(self, *args, env=None):
        merged = {"FAKE_CONFIG_EXTRA": self.extra}
        merged.update(env or {})
        return self.box.run("support.sh", "--output", str(self.out), *args, env=merged)

    def bundle(self):
        made = sorted(p for p in self.out.iterdir() if p.is_dir())
        self.assertEqual(len(made), 1, [p.name for p in self.out.iterdir()])
        return made[0]

    def files(self, folder):
        return {str(p.relative_to(folder)): p.read_text(encoding="utf-8") for p in sorted(folder.rglob("*")) if p.is_file()}


class Bundle(Base):
    def test_bundle_holds_versions_configuration_health_and_logs(self):
        proc = self.support()
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        files = self.files(self.bundle())
        expected = {"versions.txt", "config.txt", "services.txt", "health.txt", "migrations.txt", "MANIFEST"} | {"logs/" + name + ".log" for name in SERVICES}
        self.assertEqual(set(files), expected)
        self.assertIn("docker engine 28.0.4", files["versions.txt"])
        self.assertIn("docker compose 2.32.4", files["versions.txt"])
        self.assertIn("POSTGRES_IMAGE=", files["versions.txt"])
        self.assertIn("control binary: wafvox control", files["versions.txt"])
        self.assertIn("name: wafdemo", files["config.txt"])
        self.assertIn("control state=running health=healthy", files["health.txt"])
        self.assertIn("3 step_3", files["migrations.txt"])
        self.assertIn("request_id=req_01HZX0000000000000000000AB route=search-v1 status=403", files["logs/control.log"])
        self.assertIn("ready", files["logs/control.log"])

    def test_secrets_addresses_and_mail_are_masked_everywhere(self):
        proc = self.support()
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        files = self.files(self.bundle())
        for name, text in files.items():
            for value in SENSITIVE:
                self.assertNotIn(value, text, name)
        for value in SENSITIVE:
            self.assertNotIn(value, proc.stdout + proc.stderr)
        log = files["logs/control.log"]
        for marker in ("email=[email]", "client=[ipv4]", "client=[ipv6]", "session=[token]", "Authorization: [redacted]", "with bearer [redacted] in the body", '"password":[redacted]', "created from [ipv6]"):
            self.assertIn(marker, log)
        self.assertIn("CELERIS_API_KEY: [redacted]", files["config.txt"])
        self.assertIn("[ipv4]/28", files["config.txt"])
        self.assertIn("upstream=[ipv4]:8443", files["logs/agent.log"])
        with tarfile.open(sorted(self.out.glob("support-*.tar.gz"))[0]) as archive:
            for member in archive.getmembers():
                if member.isfile():
                    text = archive.extractfile(member).read().decode("utf-8")
                    for value in SENSITIVE:
                        self.assertNotIn(value, text, member.name)

    def test_what_was_collected_is_shown_and_files_are_private(self):
        proc = self.support()
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        folder = self.bundle()
        files = self.files(folder)
        for name in files:
            if name != "MANIFEST":
                self.assertIn("  " + name + "\n", proc.stdout, name)
                self.assertIn(" " + name + "\n", files["MANIFEST"], name)
        self.assertIn("Not collected: secret files, the secrets volume", proc.stdout)
        self.assertIn("This script sends nothing", proc.stdout)
        archive = sorted(self.out.glob("support-*.tar.gz"))[0]
        self.assertEqual(stat.S_IMODE(archive.stat().st_mode) & 0o077, 0)
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode) & 0o077, 0)
        for path in folder.rglob("*"):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o077, 0, str(path))

    def test_secret_stores_are_never_read(self):
        proc = self.support()
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        for line in self.box.log():
            command = line.split(" [control=")[0]
            for forbidden in ("audit", "/run/secrets", "volume", "setup", "pg_dump", "valkey-cli", " run ", " cp "):
                self.assertNotIn(forbidden, command, line)
            if " exec " in command:
                self.assertTrue(command.endswith(" version") or "schema_migrations" in command, line)

    def test_stopped_installation_still_gives_a_bundle(self):
        self.box.run("compose.sh", "down")
        proc = self.support()
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        files = self.files(self.bundle())
        self.assertIn("not available: the postgres service is not running", files["migrations.txt"])
        self.assertIn("control binary: not available", files["versions.txt"])

    def test_failing_commands_are_recorded_and_do_not_stop_the_collection(self):
        proc = self.support(env={"FAKE_FAIL": " logs "})
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        files = self.files(self.bundle())
        self.assertIn("not available: the command failed", files["logs/control.log"])
        self.assertIn("name: wafdemo", files["config.txt"])

    def test_line_limit_is_validated_and_passed_on(self):
        for bad in ("0", "abc", "5001", "-3"):
            proc = self.support("--lines", bad)
            self.assertNotEqual(proc.returncode, 0, bad)
            self.assertFalse(self.out.exists() and list(self.out.iterdir()), bad)
        proc = self.support("--lines", "25")
        self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
        self.assertTrue([line for line in self.box.log() if "logs --no-color --no-log-prefix --timestamps --tail 25 control" in line])


class Includes(Base):
    def refused(self, path, reason=None):
        self.box.forget()
        proc = self.support("--include", str(path))
        self.assertNotEqual(proc.returncode, 0, str(path))
        self.assertIn("refusing to include", proc.stderr, str(path))
        self.assertIn("Nothing was collected", proc.stderr, str(path))
        if reason:
            self.assertIn(reason, proc.stderr, str(path))
        self.assertEqual(self.box.log(), [], str(path))
        self.assertFalse(self.out.exists() and list(self.out.iterdir()), str(path))

    def test_secret_files_are_refused_before_anything_is_collected(self):
        folder = self.box.base / "operator"
        folder.mkdir()
        named = []
        for name in (".env", ".env.production", "server.pem", "tls.key", "store.p12", "id_ed25519", "database-password.txt", "api-token", "backup.tar.enc", "MANIFEST"):
            path = folder / name
            path.write_text("harmless text\n", encoding="utf-8")
            named.append(path)
        for path in named:
            self.refused(path)
        self.refused(self.box.root / ".env", "hold secrets")
        self.refused(self.box.passphrase)
        local = self.box.root / ".local" / "notes.txt"
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_text("harmless text\n", encoding="utf-8")
        self.refused(local, "under .local/")
        disguised = folder / "notes.txt"
        disguised.write_text("first line\n" + PEM_OPEN + "\n" + PEM_BODY + "\n" + PEM_CLOSE + "\n", encoding="utf-8")
        self.refused(disguised, "contains a private key")
        link = folder / "innocent.txt"
        os.symlink(self.box.root / ".env", link)
        self.refused(link, "symbolic link")
        renamed = folder / "renamed.txt"
        os.link(self.box.passphrase, renamed)
        self.refused(renamed, "key of the backups")
        self.refused(folder / "absent.txt", "does not exist")
        binary = folder / "image.bin"
        binary.write_bytes(bytes(range(256)) * 8)
        self.refused(binary, "not a text file")

    def test_one_refused_file_stops_the_whole_run(self):
        good = self.box.base / "nginx-site.conf"
        good.write_text("server_name shop.example.com;\n", encoding="utf-8")
        bad = self.box.base / "tls.key"
        bad.write_text("x\n", encoding="utf-8")
        self.box.forget()
        proc = self.support("--include", str(good), "--include", str(bad))
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.box.log(), [])
        self.assertFalse(self.out.exists() and list(self.out.iterdir()))

    def test_plain_text_file_is_added_masked(self):
        good = self.box.base / "nginx site.conf"
        good.write_text("server_name shop.example.com;\nset_real_ip_from " + CLIENT_V4 + ";\nproxy_set_header X-Admin-Mail " + MAIL + ";\n", encoding="utf-8")
        proc = self.support("--include", str(good))
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        files = self.files(self.bundle())
        text = files["included/1-nginx_site.conf"]
        self.assertIn("server_name shop.example.com;", text)
        self.assertIn("set_real_ip_from [ipv4];", text)
        self.assertNotIn(MAIL, text)
        self.assertIn("included/1-nginx_site.conf", proc.stdout)

import json
import ssl
import stat
import unittest
import urllib.error
import urllib.request

import lib
import stack

ROOT = lib.ROOT
AUTHORITY = ROOT / ".local" / "pki" / "ca.crt"


def fetch(path, context, scheme="https"):
    url = f"{scheme}://localhost:{stack.control_port()}{path}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    with opener.open(url, timeout=10) as response:
        return response.status, response.read()


class Https(unittest.TestCase):
    def trusted(self):
        return ssl.create_default_context(cafile=str(AUTHORITY))

    def test_control_health_is_served_with_local_authority(self):
        status, body = fetch("/healthz", self.trusted())
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["product"], stack.settings().get("PRODUCT_NAME") or "WAF Console")

    def test_control_readiness_reflects_database(self):
        status, body = fetch("/readyz", self.trusted())
        self.assertEqual((status, json.loads(body)["status"]), (200, "ok"))

    def test_control_certificate_is_not_publicly_trusted(self):
        with self.assertRaises(urllib.error.URLError) as caught:
            fetch("/healthz", ssl.create_default_context())
        self.assertIsInstance(caught.exception.reason, ssl.SSLCertVerificationError)

    def test_control_port_refuses_plain_http(self):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            fetch("/healthz", None, scheme="http")
        self.assertEqual(caught.exception.code, 400)

    def test_exported_authority_is_public_certificate_only(self):
        text = AUTHORITY.read_text(encoding="ascii")
        self.assertEqual(text.count("-----BEGIN CERTIFICATE-----"), 1)
        self.assertNotIn("PRIVATE KEY", text)
        self.assertEqual(stat.S_IMODE(AUTHORITY.stat().st_mode), 0o644)
        exported = sorted(p.name for p in (ROOT / ".local" / "pki").rglob("*") if p.is_file())
        self.assertEqual(exported, ["ca.crt"])
        for path in (ROOT / ".local").rglob("*"):
            if not path.is_file() or "worktrees" in path.parts or path.stat().st_size > 1 << 20:
                continue
            self.assertNotIn(b"PRIVATE KEY", path.read_bytes(), str(path.relative_to(ROOT)))
            self.assertNotIn(path.suffix, (".key", ".pem", ".p12"), str(path.relative_to(ROOT)))
        parsed = ssl.create_default_context(cafile=str(AUTHORITY)).get_ca_certs()
        self.assertEqual(len(parsed), 1)

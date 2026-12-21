import json
import unittest
from unittest.mock import patch
import preview as p

class TestPreview(unittest.TestCase):
    def setUp(self):
        self.c=json.loads((p.EXAMPLES/"custom-waf.json").read_text())
        self.e=json.loads((p.EXAMPLES/"restriction.json").read_text())

    def render(self,at=None):
        with patch("socket.socket",side_effect=AssertionError("Network access")):
            return p.preview(self.c,self.e,at)

    def invalid(self):
        with self.assertRaises(ValueError):
            self.render()

    def test_catalog(self):
        items=json.loads((p.ROOT/"connectors/providers.json").read_text())
        self.assertEqual(len(set(v["id"] for v in items)),13)
        for i in items:
            self.assertEqual(i["mode"],"dry_run")
            self.assertIs(i["verified_live"],False)
            self.assertTrue(all(i[k] for k in ("add","remove","read","config","docs","constraint")))

    def test_fixture(self):
        self.assertEqual(self.render(),json.loads((p.EXAMPLES/"http-preview.json").read_text()))

    def test_custom(self):
        a=self.render()["custom"]
        self.assertEqual([i["method"] for i in a],["POST","GET","DELETE","GET"])
        self.assertEqual(a[0]["body"]["address"],self.e["ip"])
        self.assertTrue(a[1]["url"].endswith("/"+self.e["remote_id"]))
        self.assertEqual(a[2]["url"],a[3]["url"])
        self.assertEqual(a[0]["headers"]["Idempotency-Key"],self.render()["custom"][0]["headers"]["Idempotency-Key"])
        self.assertNotEqual(a[0]["headers"]["Idempotency-Key"],a[2]["headers"]["Idempotency-Key"])
        self.assertNotIn(self.c["auth"]["secret_ref"],json.dumps(a))

    def test_cf(self):
        a=self.render()["cloudflare"]
        self.assertEqual([i["method"] for i in a],["GET","POST","GET","GET","DELETE","GET","GET"])
        self.assertEqual(a[1]["body"],[{"ip":self.e["ip"]}])
        self.assertEqual(a[4]["body"],{"items":[{"id":"{owned_item_id}"}]})
        self.assertIn("bulk_operations",a[2]["url"])
        self.assertEqual(a[5]["url"],a[2]["url"])
        self.assertEqual(a[6]["url"],a[0]["url"])

    def test_ipv6(self):
        self.e["ip"]="2001:0db8::c"
        self.assertTrue(self.render()["cloudflare"][0]["url"].endswith("2001%3Adb8%3A%3Ac"))

    def test_remaining(self):
        self.assertEqual(self.render("2026-12-17T18:05:00Z")["custom"][0]["body"]["ttl_seconds"],300)

    def test_expiry(self):
        with self.assertRaises(ValueError):
            self.render(self.e["expires_at"])

    def test_scope(self):
        self.e["path"]="/other"
        self.invalid()

    def test_host(self):
        self.c["base_url"]="https://localhost"
        self.invalid()

    def test_secret(self):
        self.c["auth"]["token"]="test"
        self.invalid()

    def test_path(self):
        self.c["operations"]["ban"]["path"]="/api/../admin"
        self.invalid()

    def test_macro(self):
        self.c["operations"]["ban"]["body"]["fake"]="{token}"
        self.invalid()

    def test_ip(self):
        self.e["ip"]="127.0.0.1"
        self.invalid()

    def test_missing_method(self):
        self.c["operations"]["ban"]["body"].pop("method")
        self.invalid()

    def test_ambiguous_status(self):
        self.c["operations"]["status"]["removed"]=["active"]
        self.invalid()

    def test_invalid_mode(self):
        self.c["mode"]="live"
        self.invalid()

if __name__=="__main__":
    unittest.main()

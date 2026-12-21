import argparse
import contextlib
import copy
import hashlib
import io
import json
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import lib

ROOT = lib.ROOT
sys.path.insert(0, str(ROOT / "tests" / "stage17" / "drill"))

import drilltool

SETUP_CODE = "set_" + "x1Y2z3" * 5
OLD_ROLES = ("owner", "admin", "security_analyst", "developer", "publisher", "billing", "read_only")
REMOVED = "billing"
DEMO = "s-demo"
STARTER = {"routes": [{"id": "search-v1", "method": "GET", "path": "/search", "mode": "enforce", "additional_query": "reject", "query": [{"name": "q", "type": "string"}, {"name": "page", "type": "integer", "minimum": 1, "maximum": 100}], "exclusions": [{"rule": 932250, "field": "query.q", "reason": "from the starter bundle"}], "response": {"fields": ["query"]}}]}


class Product:
    def __init__(self):
        self.modern = False
        self.users = {}
        self.owner = ""
        self.members = {}
        self.invitations = []
        self.mailbox = []
        self.staff = {}
        self.sessions = {}
        self.org = "11111111-1111-4111-8111-111111111111"
        self.organisation = ""
        self.projects = {"p-demo": "Demo shop"}
        self.environments = {"e-demo": "p-demo"}
        self.sites = {DEMO: {"id": DEMO, "environment_id": "e-demo", "hostname": "shop.example.com", "name": "shop"}}
        self.drafts = {}
        self.tests = {}
        self.versions = {}
        self.active = {}
        self.events = []
        self.usage = 0
        self.serial = 0
        self.drop_events = False
        self.drop_usage = False
        self.stale_agents = False
        self.no_default_rules = False

    def snapshot(self):
        return copy.deepcopy({key: value for key, value in self.__dict__.items() if key != "sessions"})

    def restore(self, saved):
        self.__dict__.update(copy.deepcopy(saved))
        self.sessions = {}

    def convert(self):
        self.modern = True
        for email, role in self.members.items():
            if role == REMOVED:
                self.members[email] = "read_only"
        for item in self.invitations:
            if item["role"] == REMOVED:
                item["role"] = "read_only"
        for email, role in self.staff.items():
            if role == REMOVED:
                self.staff[email] = "support"

    def counts(self):
        found = {}
        for role in self.members.values():
            found["memberships " + role] = found.get("memberships " + role, 0) + 1
        if self.owner:
            found["memberships owner"] = 1
        for item in self.invitations:
            found["invitations " + item["role"]] = found.get("invitations " + item["role"], 0) + 1
        for role in self.staff.values():
            found["platform_staff " + role] = found.get("platform_staff " + role, 0) + 1
        return "".join(name + " " + str(count) + "\n" for name, count in sorted(found.items()))

    def published(self):
        version = self.versions.get(self.active.get(DEMO, ""))
        return version["routes"] if version else None


class Handler(BaseHTTPRequestHandler):
    product = None

    def log_message(self, *args):
        return

    def reply(self, status, body=None, headers=None):
        raw = json.dumps(body).encode("utf-8") if body is not None else b""
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(length) or b"{}")

    def origin(self):
        return "http://localhost:" + str(self.server.server_port)

    def actor(self, write):
        cookie = self.headers.get("Cookie", "")
        token = dict(part.strip().split("=", 1) for part in cookie.split(";") if "=" in part).get("__Host-waf_admin")
        session = self.product.sessions.get(token)
        if session is None or session["email"] not in self.product.users:
            self.reply(401, {"code": "UNAUTHENTICATED"})
            return None
        if write and (self.headers.get("X-CSRF-Token") != session["csrf"] or self.headers.get("Origin") != self.origin()):
            self.reply(403, {"code": "CSRF_REJECTED"})
            return None
        return session

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_PUT(self):
        self.route("PUT")

    def gateway(self, parsed):
        product = self.product
        routes = product.published()
        if routes is not None and self.headers.get("Host", "").split(":")[0] != "shop.example.com":
            return self.reply(421, {"code": "misdirected_request"})
        if parsed.path == "/drill" and (routes is None or "drill-v1" not in routes):
            return self.reply(404, {"code": "not_found"})
        values = urllib.parse.parse_qs(parsed.query)
        query = values.get("q", [""])[0]
        if values.get("page", ["1"])[0] == "0":
            return self.reply(400, {"error": "invalid_request", "code": "PAGE_RANGE", "field": "query.page"})
        if "<script>" in query:
            product.serial += 1
            request = "req_" + "%026d" % product.serial
            if product.modern and not product.drop_events:
                product.events.insert(0, {"id": product.serial, "request_id": request, "http_status": 403, "reason_code": "SECURITY_RULE"})
            return self.reply(403, {"code": "BLOCKED"}, {"X-Request-Id": request})
        if product.modern and not product.drop_usage:
            product.usage += 1
        return self.reply(200, {"query": query})

    def public(self, method, path):
        product = self.product
        if path == "/setup" and method == "GET" and product.modern:
            return self.reply(200, {})
        if path == "/api/v1/setup" and method == "GET" and product.modern:
            return self.reply(200, {"needed": not product.users}, {"Cache-Control": "no-store"})
        if path == "/api/v1/setup" and method == "POST":
            body = self.body()
            if product.users or body.get("setup_token") != SETUP_CODE or self.headers.get("Origin") != self.origin():
                return self.reply(404, {"code": "NOT_FOUND"})
            if len(body.get("password", "")) < 12:
                return self.reply(400, {"code": "PASSWORD_WEAK"})
            product.users[body["email"]] = body["password"]
            product.owner, product.organisation = body["email"], body["organization_name"]
            if not product.modern:
                return self.reply(201, {"status": "created"})
            token = "ses-" + str(len(product.sessions) + 1)
            product.sessions[token] = {"email": body["email"], "csrf": "csrf-" + token}
            return self.reply(201, {"status": "created", "csrf_token": "csrf-" + token, "mfa_required": False}, {"Set-Cookie": "__Host-waf_admin=" + token + "; Path=/; Secure; HttpOnly; SameSite=Lax"})
        if path == "/api/v1/auth/login" and method == "POST":
            body = self.body()
            if product.users.get(body.get("email")) != body.get("password") or body.get("email") is None:
                return self.reply(401, {"code": "CREDENTIALS_INVALID"})
            token = "ses-" + str(len(product.sessions) + 1)
            product.sessions[token] = {"email": body["email"], "csrf": "csrf-" + token}
            return self.reply(200, {"csrf_token": "csrf-" + token, "mfa_required": False}, {"Set-Cookie": "__Host-waf_admin=" + token + "; Path=/; Secure; HttpOnly; SameSite=Lax"})
        if path == "/api/v1/invitations/register" and method == "POST":
            body = self.body()
            found = [item for item in product.invitations if item["token"] == body.get("token") and not item["accepted"]]
            if not found or self.headers.get("Origin") != self.origin():
                return self.reply(404, {"code": "INVITATION_INVALID"})
            if len(body.get("password", "")) < 12:
                return self.reply(400, {"code": "PASSWORD_WEAK"})
            found[0]["accepted"] = True
            product.users[found[0]["email"]] = body["password"]
            product.members[found[0]["email"]] = found[0]["role"]
            product.invitations.remove(found[0])
            return self.reply(201, {"organization_id": product.org})
        return False

    def policy(self, method, site, rest):
        product = self.product
        draft = product.drafts.setdefault(site, {"revision": 0, "routes": []})
        if rest == ["draft"]:
            return self.reply(200, draft)
        if rest[:2] == ["draft", "routes"] and method == "PUT":
            body = self.body()
            if body.get("revision") != draft["revision"]:
                return self.reply(409, {"code": "DRAFT_CHANGED"})
            if body["route"]["id"] != rest[2]:
                return self.reply(400, {"code": "ROUTE_ID_MISMATCH"})
            draft["routes"] = [item for item in draft["routes"] if item["id"] != rest[2]] + [body["route"]]
            draft["revision"] += 1
            return self.reply(200, draft)
        if rest[:1] == ["tests"] and method == "PUT":
            body = self.body()
            if body.get("expect_action") not in ("allow", "block") or "request" not in body:
                return self.reply(400, {"code": "TEST_INVALID"})
            known = rest[1] in product.tests.setdefault(site, {})
            product.tests[site][rest[1]] = body
            return self.reply(200 if known else 201, {"name": rest[1]})
        if rest == ["versions"] and method == "POST":
            if not draft["routes"]:
                return self.reply(409, {"code": "DRAFT_EMPTY"})
            serial = len([item for item in product.versions.values() if item["site"] == site]) + 1
            key = "v-" + site + "-" + str(serial)
            product.versions[key] = {"id": key, "site": site, "serial": serial, "label": "rev-" + str(serial), "state": "built", "routes": [item["id"] for item in draft["routes"]], "checksum": hashlib.sha256(json.dumps(draft["routes"], sort_keys=True).encode()).hexdigest()}
            return self.reply(201, product.versions[key])
        if rest == ["rollout"] and method == "GET":
            version = product.versions.get(product.active.get(site, ""))
            running = "rev-1" if product.stale_agents or version is None else version["label"]
            agents = [{"id": "a-" + name, "name": name, "connected": True, "policy_version": running, "policy_serial": 1, "policy_error": "", "in_canary": False} for name in ("demo-1", "demo-2")] if site == DEMO else []
            return self.reply(200, {"active": {"id": version["id"], "label": version["label"], "serial": version["serial"]} if version else None, "canary": None, "shadow": None, "agents": agents})
        if rest[:1] == ["versions"] and len(rest) >= 2:
            version = product.versions.get(rest[1])
            if version is None or version["site"] != site:
                return self.reply(404, {"code": "VERSION_UNKNOWN"})
            if len(rest) == 2 and method == "GET":
                return self.reply(200, version)
            if rest[2:] == ["test"] and method == "POST":
                if not product.tests.get(site):
                    return self.reply(409, {"code": "NO_TESTS"})
                version["state"] = "tested"
                return self.reply(200, version)
            if rest[2:] == ["rollout"] and method == "POST":
                if version["state"] != "tested" or self.body().get("step") != "full":
                    return self.reply(409, {"code": "STATE_INVALID"})
                version["state"] = "active"
                product.active[site] = version["id"]
                return self.reply(200, version)
        return self.reply(404, {"code": "NOT_FOUND"})

    def route(self, method):
        product = self.product
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        parts = [part for part in path.split("/") if part]
        if path == "/healthz":
            return self.reply(200, {"status": "ok"})
        if path in ("/search", "/drill"):
            return self.gateway(parsed)
        if self.public(method, path) is not False:
            return None
        session = self.actor(method != "GET")
        if session is None:
            return None
        owner = session["email"] == product.owner
        if path == "/api/v1/auth/session":
            role = "owner" if owner else product.members.get(session["email"])
            memberships = [{"organization_id": product.org, "name": product.organisation, "role": role}] if role else []
            return self.reply(200, {"user": {"email": session["email"]}, "memberships": memberships})
        if parts[:3] != ["api", "v1", "orgs"] or len(parts) < 5 or parts[3] != product.org:
            return self.reply(404, {"code": "NOT_FOUND"})
        if not owner and (method != "GET" or session["email"] not in product.members):
            return self.reply(403, {"code": "FORBIDDEN"})
        rest = parts[4:]
        if rest == ["projects"] and method == "GET":
            return self.reply(200, [{"id": key, "name": name} for key, name in product.projects.items()])
        if rest == ["projects"] and method == "POST":
            key = "p-" + str(len(product.projects))
            product.projects[key] = self.body()["name"]
            return self.reply(201, {"id": key, "name": product.projects[key]})
        if len(rest) == 3 and rest[0] == "projects" and rest[2] == "environments":
            if method == "GET":
                return self.reply(200, [{"id": key} for key, project in product.environments.items() if project == rest[1]])
            body = self.body()
            if body.get("kind") not in ("production", "staging", "test"):
                return self.reply(400, {"code": "KIND_INVALID"})
            key = "e-" + str(len(product.environments))
            product.environments[key] = rest[1]
            return self.reply(201, {"id": key, "name": body["name"]})
        if len(rest) == 3 and rest[0] == "environments" and rest[2] == "sites":
            if method == "GET":
                return self.reply(200, [site for site in product.sites.values() if site["environment_id"] == rest[1]])
            body = self.body()
            if body.get("profile") not in ("inline", "nginx", "apache", "adapter") or not str(body.get("origin_url", "")).startswith("https://"):
                return self.reply(400, {"code": "PROFILE_INVALID"})
            key = "s-" + str(len(product.sites))
            product.sites[key] = {"id": key, "environment_id": rest[1], "hostname": body["hostname"], "name": body["name"]}
            return self.reply(201, product.sites[key])
        if len(rest) == 2 and rest[0] == "sites" and method == "GET":
            site = product.sites.get(rest[1])
            return self.reply(200, site) if site else self.reply(404, {"code": "SITE_UNKNOWN"})
        if rest == ["events"]:
            return self.reply(200, {"items": product.events[:50], "next_before": None})
        if len(rest) == 2 and rest[0] == "events":
            found = [item for item in product.events if str(item["id"]) == rest[1]]
            return self.reply(200, found[0]) if found else self.reply(404, {"code": "EVENT_UNKNOWN"})
        if rest == ["members"]:
            return self.reply(200, [{"user_id": "u-" + email, "email": email, "role": role} for email, role in product.members.items()])
        if rest == ["invitations"] and method == "GET":
            return self.reply(200, [{"id": item["id"], "email": item["email"], "role": item["role"]} for item in product.invitations])
        if rest == ["invitations"] and method == "POST":
            body = self.body()
            allowed = [role for role in OLD_ROLES if not (product.modern and role == REMOVED)]
            if body.get("role") not in allowed:
                return self.reply(400, {"code": "ROLE_INVALID"})
            token = "inv_" + hashlib.sha256(body["email"].encode()).hexdigest()[:40]
            item = {"id": "i-" + str(len(product.invitations) + len(product.members)), "email": body["email"], "role": body["role"], "token": token, "accepted": False}
            product.invitations.append(item)
            product.mailbox.append({"recipient": body["email"], "kind": "invitation", "body": "Join with https://localhost:8443/accept-invitation?token=" + token})
            return self.reply(201, {"id": item["id"], "email": item["email"], "role": item["role"]})
        if rest == ["usage", "summary"] and product.modern:
            wanted = urllib.parse.parse_qs(parsed.query)
            if wanted.get("period") != ["hour"]:
                return self.reply(400, {"code": "PERIOD_INVALID"})
            requests = product.usage if wanted.get("site", [DEMO]) == [DEMO] else 0
            return self.reply(200, {"granularity": "minute", "site_id": wanted.get("site", [None])[0], "totals": {"requests": requests, "blocked": 0, "records": 1 if requests else 0}, "buckets": [], "open_gaps": 0})
        if rest == ["alert-rules"] and product.modern:
            return self.reply(200, [{"id": "r-" + kind, "kind": kind, "enabled": True, "default": not product.no_default_rules} for kind in ("agent_silent", "usage_gap", "refusal_series")])
        if len(rest) >= 4 and rest[0] == "sites" and rest[2] == "policy" and rest[1] in product.sites:
            return self.policy(method, rest[1], rest[3:])
        return self.reply(404, {"code": "NOT_FOUND"})


class Served(unittest.TestCase):
    def setUp(self):
        self.product = Product()
        handler = type("Bound", (Handler,), {"product": self.product})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.folder = Path(tempfile.mkdtemp(prefix="waf-drilltool-test-"))
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.install = self.folder / "install"
        (self.install / "migrations").mkdir(parents=True)
        (self.install / "internal" / "starter").mkdir(parents=True)
        (self.install / "internal" / "starter" / "starter.json").write_text(json.dumps(STARTER), encoding="utf-8")
        for number in (1, 2, 3):
            (self.install / "migrations" / ("%04d_step.sql" % number)).write_text("SELECT 1;\n", encoding="utf-8")
        self.state = self.folder / "state"
        self.state.mkdir()
        self.demo = self.put("demo.out", "first administrator setup link (valid for 30 minutes, single use):\nhttps://localhost:8443/setup?token=" + SETUP_CODE + "\n")
        self.before = self.put("before", "1 step aaa\n2 step bbb\n")
        self.after = self.put("after", "1 step aaa\n2 step bbb\n3 step ccc\n")
        saved = {name: getattr(drilltool, name) for name in ("SCHEME", "EVENT_WAIT", "USAGE_WAIT", "AGENT_WAIT", "POLL")}
        drilltool.SCHEME, drilltool.EVENT_WAIT, drilltool.USAGE_WAIT, drilltool.AGENT_WAIT, drilltool.POLL = "http", 1, 1, 1, 0.2
        self.addCleanup(lambda: [setattr(drilltool, name, value) for name, value in saved.items()])

    def put(self, name, text):
        path = self.folder / name
        path.write_text(text, encoding="utf-8")
        return path

    def args(self, **extra):
        values = {
            "install": str(self.install),
            "state": str(self.state),
            "demo_output": str(self.demo),
            "control_port": self.port,
            "gateway_port": self.port,
            "nginx_port": self.port,
            "migrations_before": str(self.before),
            "migrations_after": str(self.after),
            "roles_before": str(self.folder / "roles-before"),
            "roles_after": str(self.folder / "roles-after"),
            "mail": str(self.folder / "mail"),
        }
        values.update(extra)
        return argparse.Namespace(**values)

    def quiet(self, command, **extra):
        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            outcome = command(self.args(**extra))
        return outcome, text.getvalue()

    def seeded(self):
        outcome, text = self.quiet(drilltool.command_seed)
        self.put("mail", [item["body"] for item in self.product.mailbox if item["recipient"] == drilltool.MEMBER][-1] + "\n")
        member, _ = self.quiet(drilltool.command_seed_member)
        self.product.staff[drilltool.MEMBER] = REMOVED
        self.put("roles-before", self.product.counts())
        return outcome, text, member

    def upgraded(self):
        self.product.convert()
        self.put("roles-after", self.product.counts())

    def failure(self, command, **extra):
        with self.assertRaises(drilltool.Failed) as caught:
            self.quiet(command, **extra)
        return str(caught.exception)


class Seeding(Served):
    def test_older_version_gets_every_kind_it_supports_and_the_rest_is_named(self):
        outcome, text, member = self.seeded()
        seed = json.loads((self.state / "seed.json").read_text(encoding="utf-8"))
        self.assertEqual(seed["capabilities"], {"usage_ledger": False, "alert_rules": False})
        self.assertIsNone(seed["refusal"])
        self.assertEqual(self.product.events, [])
        self.assertIn("refusal record", seed["not_seeded"])
        self.assertIn("usage records", seed["not_seeded"])
        self.assertIn("alert rules", seed["not_seeded"])
        for kind in ("account", "organisation", "site", "policy version", "policy published to the agents of the demo site", "pending invitation with role billing", "member with role billing"):
            self.assertIn(kind, seed["kinds"])
        self.assertNotIn("refusal record", seed["kinds"])
        self.assertIn("Seeded on the starting version: account, organisation", text)
        self.assertIn("Not seeded: alert rules (the starting version answers 404", text)
        self.assertEqual(self.product.members, {drilltool.MEMBER: "billing"})
        self.assertEqual([item["email"] for item in self.product.invitations], [drilltool.PENDING])
        self.assertEqual(member["member_role"], "billing")
        self.assertEqual(outcome["agents"], ["demo-1", "demo-2"])

    def test_published_policy_is_the_starter_search_route_plus_a_marker_route(self):
        self.seeded()
        seed = json.loads((self.state / "seed.json").read_text(encoding="utf-8"))
        version = self.product.versions[seed["published"]["id"]]
        self.assertEqual(self.product.active[DEMO], version["id"])
        self.assertEqual(version["routes"], ["search-v1", "drill-v1"])
        self.assertEqual(seed["published"]["label"], "rev-2")
        routes = {item["id"]: item for item in self.product.drafts[DEMO]["routes"]}
        self.assertEqual(routes["search-v1"], STARTER["routes"][0])
        self.assertEqual(routes["drill-v1"]["path"], "/drill")
        self.assertEqual(routes["drill-v1"]["exclusions"], STARTER["routes"][0]["exclusions"])
        self.assertNotIn("response", routes["drill-v1"])
        self.assertEqual(sorted(self.product.tests[DEMO]), ["drill-allow", "drill-page", "drill-script"])
        self.assertTrue(seed["published"]["search_route_from"].endswith("internal/starter/starter.json"))
        shutil.rmtree(self.install / "internal")
        route, source = drilltool.starter_search(str(self.install))
        self.assertEqual((route["id"], route["path"], source), ("search-v1", "/search", "built into the drill helper"))

    def test_current_version_gets_a_refusal_record_and_no_removed_role(self):
        self.product.modern = True
        outcome, text = self.quiet(drilltool.command_seed)
        seed = json.loads((self.state / "seed.json").read_text(encoding="utf-8"))
        self.assertEqual(seed["capabilities"], {"usage_ledger": True, "alert_rules": True})
        self.assertEqual(seed["refusal"]["request_id"], self.product.events[0]["request_id"])
        self.assertIn("refusal record", seed["kinds"])
        self.assertEqual(seed["member"]["role"], "read_only")
        self.assertEqual(list(seed["not_seeded"]), ["member with the removed role"])
        self.assertEqual({item["role"] for item in self.product.invitations}, {"read_only"})

    def test_secrets_stay_in_the_private_file(self):
        outcome, text, member = self.seeded()
        credentials = self.state / "credentials.json"
        self.assertEqual(stat.S_IMODE(credentials.stat().st_mode), 0o600)
        account = json.loads(credentials.read_text(encoding="utf-8"))
        shown = (self.state / "seed.json").read_text(encoding="utf-8") + json.dumps(outcome) + json.dumps(member) + text
        for value in (account["password"], account["member"]["password"], SETUP_CODE, self.product.invitations[0]["token"]):
            self.assertNotIn(value, shown)

    def test_clear_failures(self):
        self.demo.write_text("the first administrator is already set up, no setup link was generated\n", encoding="utf-8")
        self.assertIn("no first administrator setup link", self.failure(drilltool.command_seed))
        self.demo.write_text("https://localhost:8443/setup?token=" + SETUP_CODE + "\n", encoding="utf-8")
        self.product.stale_agents = True
        self.assertIn("is not the running one on every agent after it was published: demo-1 runs rev-1", self.failure(drilltool.command_seed))
        self.product.stale_agents = False
        self.product.__init__()
        self.product.modern, self.product.drop_events = True, True
        (self.state / "credentials.json").unlink()
        self.assertIn("none appeared as a refusal record in the control plane", self.failure(drilltool.command_seed))
        self.product.__init__()
        (self.state / "credentials.json").unlink()
        self.quiet(drilltool.command_seed)
        self.put("mail", "no link in here\n")
        self.assertIn("holds no invitation link", self.failure(drilltool.command_seed_member))


class Upgrade(Served):
    def test_passes_when_old_data_is_usable_roles_are_converted_and_new_features_work(self):
        self.seeded()
        self.upgraded()
        outcome, _ = self.quiet(drilltool.command_verify_upgrade)
        self.assertEqual((outcome["migrations_before"], outcome["migrations_after"]), (2, 3))
        self.assertEqual(outcome["roles"], {"converted": True, "member_role": "read_only", "pending_invitation_role": "read_only", "staff_converted": True, "rows_with_removed_role": 0})
        self.assertEqual(outcome["seeded_policy_running_on"], ["demo-1", "demo-2"])
        self.assertEqual(outcome["new_features"]["default_alert_rules"], 3)
        self.assertGreaterEqual(outcome["new_features"]["usage_requests"], 1)
        self.assertFalse(outcome["new_features"]["usage_ledger_before_upgrade"])
        self.assertTrue(outcome["refusal_record_after_upgrade"])
        self.assertTrue((self.state / "after.json").is_file())

    def test_each_missing_piece_fails_with_its_own_message(self):
        self.seeded()
        self.upgraded()
        saved = self.product.snapshot()
        seed = json.loads((self.state / "seed.json").read_text(encoding="utf-8"))
        cases = (
            (lambda p: p.users.pop(p.owner), "signing in after the upgrade"),
            (lambda p: p.sites.pop(seed["site_id"]), "reading the site created before the upgrade"),
            (lambda p: p.versions[seed["published"]["id"]].update(checksum="0" * 64), "rev-2 built before the upgrade has another checksum"),
            (lambda p: p.drafts.pop(seed["site_id"]), "draft route saved before the upgrade is gone"),
            (lambda p: p.active.clear(), "the published version of the demo site is None and not the seeded rev-2"),
            (lambda p: setattr(p, "stale_agents", True), "is not the running one on every agent after the upgrade"),
            (lambda p: p.versions[seed["published"]["id"]].update(routes=["search-v1"]), "exists only in the seeded policy is not enforced through the agent after the upgrade"),
            (lambda p: p.members.update({drilltool.MEMBER: "developer"}), "now holds developer and not read_only"),
            (lambda p: p.members.update({drilltool.MEMBER: REMOVED}), "the member list still shows the removed role"),
            (lambda p: p.users.pop(drilltool.MEMBER), "as the member that held the removed role"),
            (lambda p: p.invitations.clear(), "pending invitation with the removed role was not converted"),
            (lambda p: setattr(p, "no_default_rules", True), "holds no default rule"),
            (lambda p: setattr(p, "drop_usage", True), "delivered no usage record that the ledger shows"),
            (lambda p: setattr(p, "drop_events", True), "none appeared as a refusal record"),
            (lambda p: setattr(p, "modern", False), "does not answer the usage ledger or the alert rule list"),
        )
        for damage, message in cases:
            with self.subTest(message=message):
                self.product.restore(saved)
                damage(self.product)
                self.assertIn(message, self.failure(drilltool.command_verify_upgrade))
        self.product.restore(saved)
        self.put("roles-after", "memberships billing 1\ninvitations read_only 1\n")
        self.assertIn("rows with the removed role are left after the upgrade: memberships billing", self.failure(drilltool.command_verify_upgrade))
        self.put("roles-after", self.product.counts().replace("platform_staff support 1\n", ""))
        self.assertIn("platform staff member with the removed role was not converted", self.failure(drilltool.command_verify_upgrade))
        self.put("roles-after", self.product.counts())
        self.put("roles-before", "memberships owner 1\n")
        self.assertIn("the seeding did not reach the database", self.failure(drilltool.command_verify_upgrade))
        self.assertIn("the upgraded version ships 3", self.failure(drilltool.command_verify_upgrade, migrations_after=str(self.before)))


class Rollback(Served):
    def test_old_data_and_old_roles_are_back_and_newer_data_is_gone(self):
        self.seeded()
        saved = self.product.snapshot()
        self.upgraded()
        self.quiet(drilltool.command_verify_upgrade)
        back = dict(migrations_after=str(self.before), roles_after=str(self.folder / "roles-before"))
        self.assertIn("still present after the rollback", self.failure(drilltool.command_verify_rollback, **back))
        self.product.restore(saved)
        self.assertIn("applied migrations after the rollback differ", self.failure(drilltool.command_verify_rollback, roles_after=str(self.folder / "roles-before")))
        self.assertIn("role counts after the rollback differ", self.failure(drilltool.command_verify_rollback, migrations_after=str(self.before)))
        outcome, _ = self.quiet(drilltool.command_verify_rollback, **back)
        self.assertEqual(outcome["migrations"], 2)
        self.assertEqual(outcome["member_role"], "billing")
        self.assertEqual(outcome["seeded_policy_running_on"], ["demo-1", "demo-2"])
        self.assertEqual(outcome["lost_as_announced"], "rev-2")
        self.product.restore(saved)
        self.product.modern = True
        self.assertIn("the previous version is not the one running", self.failure(drilltool.command_verify_rollback, **back))
        self.product.restore(saved)
        self.product.members[drilltool.MEMBER] = "read_only"
        self.assertIn("holds read_only after the rollback and held billing before the upgrade", self.failure(drilltool.command_verify_rollback, **back))
        self.product.restore(saved)
        self.product.stale_agents = True
        self.assertIn("is not the running one on every agent after the rollback", self.failure(drilltool.command_verify_rollback, **back))


class Probe(Served):
    def test_rows_are_judged_for_fail_open_and_for_proof_without_the_control_plane(self):
        steady = [{"control": 200, "agent": [400, 403], "nginx": [400, 403]}] * 3
        stopped = [{"control": None, "agent": [400, 403], "nginx": [None, None]}] * 2
        summary = drilltool.evaluate(steady + stopped)
        self.assertEqual((summary["cycles"], summary["control_down_cycles"], summary["proven_while_control_down"], summary["fail_open"]), (5, 2, 2, 0))
        self.assertEqual(summary["entries"]["nginx"]["invalid_no_answer"], 2)
        drilltool.judge(summary)
        for rows, message in (
            ([], "recorded nothing"),
            (steady, "never saw the control plane stopped"),
            (steady + [{"control": None, "agent": [None, None], "nginx": [503, 503]}], "did not keep enforcing"),
            (steady + stopped + [{"control": None, "agent": [400, 200], "nginx": [400, 403]}], "without enforcement"),
            (steady + stopped + [{"control": None, "agent": [200, 403], "nginx": [400, 403]}], "without enforcement"),
        ):
            with self.assertRaises(drilltool.Failed) as caught:
                drilltool.judge(drilltool.evaluate(rows))
            self.assertIn(message, str(caught.exception))

    def test_probe_never_sends_a_request_that_reaches_the_origin(self):
        self.seeded()
        self.upgraded()
        before = self.product.usage
        out = self.folder / "rows.jsonl"
        stop = self.folder / "stop"
        args = argparse.Namespace(authority=None, out=str(out), stop=str(stop), interval=0.05, limit=20, control_port=self.port, gateway_port=self.port, nginx_port=self.port)
        timer = threading.Timer(0.6, lambda: stop.write_text("", encoding="utf-8"))
        timer.start()
        drilltool.command_probe(args)
        rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
        self.assertGreaterEqual(len(rows), 2)
        self.assertEqual(rows[0]["control"], 200)
        self.assertEqual(rows[0]["agent"], [400, 403])
        self.assertEqual(rows[0]["nginx"], [400, 403])
        self.assertEqual(self.product.usage, before)


class Clean(Served):
    def test_clean_check_needs_a_setup_link_all_migrations_and_a_fresh_module_cache(self):
        applied = self.put("applied", "1 step aaa\n2 step bbb\n3 step ccc\n")
        volumes = self.put("volumes", "wafdrill_secrets\nwafdrill_pgdata\nwafdrill_gocache\n")
        extra = dict(migrations=str(applied), volumes=str(volumes), web_port=self.port, apache_port=self.port, adapter_port=self.port)
        self.assertIn("the panel answered /login with 401", self.failure(drilltool.command_check_clean, **extra))
        volumes.write_text("wafdrill_secrets\nwafdrill_pgdata\n", encoding="utf-8")
        self.assertIn("did not start from an empty cache", self.failure(drilltool.command_check_clean, **extra))
        self.assertIn("holds 2 migrations and the version ships 3", self.failure(drilltool.command_check_clean, **dict(extra, migrations=str(self.before))))
        self.demo.write_text("no link\n", encoding="utf-8")
        self.assertIn("the data store was not empty", self.failure(drilltool.command_check_clean, **extra))


class Disk(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="waf-drilltool-test-"))
        self.addCleanup(shutil.rmtree, self.folder, True)

    def test_sizes_of_docker_are_parsed(self):
        gib = 1024**3
        self.assertEqual(drilltool.size("1.5GB"), 1500000000)
        self.assertEqual(drilltool.size("512MiB"), 512 * 1024**2)
        self.assertEqual(drilltool.size("0B"), 0)
        self.assertEqual(drilltool.size("27.3kB"), 27300)
        self.assertIsNone(drilltool.size("N/A"))
        report = self.folder / "df.json"
        report.write_text(json.dumps({"Volumes": [{"Name": "wafdemo_pgdata", "Size": "2GiB"}, {"Name": "wafdemo_gocache", "Size": "1GiB"}, {"Name": "other_data", "Size": "50GiB"}]}), encoding="utf-8")
        self.assertEqual(drilltool.volume_bytes(report, "wafdemo"), 3 * gib)
        self.assertIsNone(drilltool.volume_bytes(report, "absent"))
        report.write_text(json.dumps({"Volumes": [{"Name": "wafdemo_pgdata", "Size": "N/A"}]}), encoding="utf-8")
        self.assertIsNone(drilltool.volume_bytes(report, "wafdemo"))
        self.assertIsNone(drilltool.volume_bytes(self.folder / "absent.json", "wafdemo"))

    def test_plan_adds_builds_volumes_copies_and_the_reserve(self):
        gib = 1024**3
        plan = drilltool.disk_plan(gib, 2 * gib, gib // 4, 20 * gib, 20 * gib, 2 * gib, True)
        self.assertEqual(plan["images_bytes"], 5 * gib)
        self.assertEqual(plan["docker_need_bytes"], 7 * gib)
        self.assertEqual(plan["host_need_bytes"], 7 * gib + 3 * (gib // 4))
        self.assertEqual(plan["assumed"], [])
        self.assertTrue(plan["enough"])
        self.assertFalse(drilltool.disk_plan(gib, 2 * gib, gib // 4, 9 * gib - 1, 20 * gib, 2 * gib, True)["enough"])
        self.assertFalse(drilltool.disk_plan(gib, 2 * gib, gib // 4, 20 * gib, 9 * gib, 2 * gib, True)["enough"])
        self.assertTrue(drilltool.disk_plan(gib, 2 * gib, gib // 4, 20 * gib, 3 * gib, 2 * gib, False)["enough"])
        stated = drilltool.disk_plan(gib, 2 * gib, gib // 4, 5 * gib, 20 * gib, 2 * gib, True, given=3 * gib)
        self.assertEqual((stated["docker_need_bytes"], stated["given_by_operator"], stated["enough"]), (3 * gib, True, True))
        self.assertFalse(plan["given_by_operator"])
        unknown = drilltool.disk_plan(0, None, None, 20 * gib, 20 * gib, 2 * gib, True)
        self.assertEqual(unknown["assumed"], ["images", "volumes", "working copies"])
        self.assertEqual(unknown["volumes_bytes"], 3 * gib)

    def run_disk(self, free_kb, *extra):
        report = self.folder / "df.json"
        report.write_text(json.dumps({"Volumes": [{"Name": "wafdemo_pgdata", "Size": "2GiB"}]}), encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(ROOT / "tests" / "stage17" / "drill" / "drilltool.py"), "disk", "--source", str(self.folder), "--project", "wafdemo", "--df", str(report), "--images-bytes", str(1024**3), "--docker-free-kb", str(free_kb), "--host-free-kb", str(free_kb), "--reserve-mb", "2048", "--shared", "1", "--save", str(self.folder / "disk.json"), *extra],
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_command_states_the_estimate_and_refuses_below_the_threshold(self):
        proc = self.run_disk(30 * 1024 * 1024)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for needle in ("an upper bound and not a measurement", "images          5120 MiB", "volumes         2048 MiB", "reserve         2048 MiB", "Docker storage  needs 9216 MiB, free 30720 MiB"):
            self.assertIn(needle, proc.stdout)
        saved = json.loads((self.folder / "disk.json").read_text(encoding="utf-8"))
        self.assertTrue(saved["enough"])
        proc = self.run_disk(8 * 1024 * 1024)
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertIn(lib.INFRA_MARKER, proc.stderr)
        self.assertIn("not enough free disk space", proc.stderr)
        self.assertIn("nothing was started", proc.stderr)
        self.assertIn("free 8192 MiB", proc.stdout)
        proc = self.run_disk(8 * 1024 * 1024, "--assume-mb", "3000")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("3000 MiB, given by the operator with DRILL_DISK_ASSUME_MB instead of the estimate below", proc.stdout)
        self.assertIn("Docker storage  needs 5048 MiB", proc.stdout)


class Copies(unittest.TestCase):
    def setUp(self):
        if shutil.which("git") is None:
            raise RuntimeError("INFRA-ERROR the git command is required for this test and was not found")
        self.folder = Path(tempfile.mkdtemp(prefix="waf-drilltool-test-"))
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.repo = self.folder / "repo"
        (self.repo / "scripts").mkdir(parents=True)
        (self.repo / "scripts" / "stack.sh").write_text("first\n", encoding="utf-8")
        (self.repo / "scripts" / "stack.sh").chmod(0o755)
        (self.repo / "gone.txt").write_text("removed later\n", encoding="utf-8")
        (self.repo / ".gitignore").write_text(".env\n.local/\n", encoding="utf-8")
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=drill", "-c", "user.email=drill@example.com", "commit", "-q", "-m", "first")
        (self.repo / "scripts" / "stack.sh").write_text("second\n", encoding="utf-8")
        (self.repo / "scripts" / "upgrade.sh").write_text("new and untracked\n", encoding="utf-8")
        (self.repo / "gone.txt").unlink()
        (self.repo / ".env").write_text("ignored\n", encoding="utf-8")
        (self.repo / ".local").mkdir()
        (self.repo / ".local" / "state").write_text("ignored\n", encoding="utf-8")

    def git(self, *args):
        proc = subprocess.run(["git", "-C", str(self.repo), *args], capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError("INFRA-ERROR git " + " ".join(args) + " failed " + proc.stderr[-200:])
        return proc.stdout.strip()

    def names(self, folder):
        return sorted(str(path.relative_to(folder)) for path in folder.rglob("*") if path.is_file())

    def test_tree_copy_holds_tracked_and_new_files_without_ignored_ones(self):
        target = self.folder / "tree"
        outcome = drilltool.command_snapshot(argparse.Namespace(source=str(self.repo), target=str(target)))
        self.assertEqual(self.names(target), [".gitignore", "scripts/stack.sh", "scripts/upgrade.sh"])
        self.assertEqual(outcome["files"], 3)
        self.assertEqual((target / "scripts" / "stack.sh").read_text(encoding="utf-8"), "second\n")
        self.assertTrue((target / "scripts" / "stack.sh").stat().st_mode & 0o100)
        self.assertEqual(drilltool.tree_bytes(self.repo), sum(len((target / name).read_bytes()) for name in self.names(target)))

    def test_commit_copy_holds_exactly_the_committed_files(self):
        target = self.folder / "commit"
        drilltool.command_archive(argparse.Namespace(source=str(self.repo), revision=self.git("rev-parse", "HEAD"), target=str(target)))
        self.assertEqual(self.names(target), [".gitignore", "gone.txt", "scripts/stack.sh"])
        self.assertEqual((target / "scripts" / "stack.sh").read_text(encoding="utf-8"), "first\n")
        with self.assertRaises(drilltool.Infra):
            drilltool.command_archive(argparse.Namespace(source=str(self.repo), revision="0" * 40, target=str(self.folder / "none")))

    def test_directory_without_git_is_an_infrastructure_problem(self):
        with self.assertRaises(drilltool.Infra):
            drilltool.command_snapshot(argparse.Namespace(source=str(self.folder), target=str(self.folder / "out")))

    def test_busy_port_is_an_infrastructure_problem(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as holder:
            holder.bind(("127.0.0.1", 0))
            holder.listen(1)
            port = holder.getsockname()[1]
            with self.assertRaises(drilltool.Infra) as caught:
                drilltool.command_ports(argparse.Namespace(ports=[port]))
            self.assertIn(str(port), str(caught.exception))
        drilltool.command_ports(argparse.Namespace(ports=[port]))

    def test_step_result_carries_status_labels_and_the_saved_details(self):
        details = self.folder / "details"
        details.mkdir()
        (details / "upgrade-user-data.json").write_text(json.dumps({"migrations_after": 12}), encoding="utf-8")
        (details / "rollback-user-data.json").write_text(json.dumps({"migrations": 11}), encoding="utf-8")
        reports = self.folder / "reports"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "tests" / "stage17" / "drill" / "drilltool.py"), "result", "--step", "upgrade", "--status", "passed", "--started", "2026-12-18T10:00:00Z", "--project", "wafdrill", "--target-label", "tree", "--from-label", "abc", "--message", "the step finished", "--details", str(details), "--reports", str(reports)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads((reports / "upgrade.json").read_text(encoding="utf-8"))
        self.assertEqual((data["step"], data["status"], data["project"], data["from"]), ("upgrade", "passed", "wafdrill", "abc"))
        self.assertEqual(data["details"], {"user-data": {"migrations_after": 12}})
        self.assertRegex(data["finished_at"], r"^\d{4}-\d{2}-\d{2}T")

import argparse
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MARKER = "INFRA-ERROR"
ATTACK = "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
VALID = "/search?q=book"
INVALID = "/search?q=book&page=0"
DEMO_HOST = "shop.example.com"
ACCOUNT = "drill-owner@example.com"
MEMBER = "drill-member@example.com"
PENDING = "drill-pending@example.com"
MARKER_PATH = "/drill?q=book&page=0"
ORGANISATION = "Drill Organisation"
SCHEME = os.environ.get("DRILL_TOOL_SCHEME") or "https"
EVENT_WAIT = int(os.environ.get("DRILL_EVENT_WAIT") or 240)
USAGE_WAIT = int(os.environ.get("DRILL_USAGE_WAIT") or 300)
AGENT_WAIT = int(os.environ.get("DRILL_AGENT_WAIT") or 180)
POLL = float(os.environ.get("DRILL_POLL") or 3)
INVITE_LINK = re.compile(r"/accept-invitation\?token=([A-Za-z0-9_%.~-]+)")
SETUP_LINK = re.compile(r"/setup\?token=([A-Za-z0-9_-]+)")
SETUP_URL = re.compile(r"(https?://[^\s/]+)/setup\?token=([A-Za-z0-9_-]+)")


class Infra(Exception):
    pass


class Failed(Exception):
    pass


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, value, private=False):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    partial.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if private:
        partial.chmod(0o600)
    os.replace(partial, path)


def fetch(context, url, method="GET", body=None, headers=None, timeout=20):
    request = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    handlers = [urllib.request.ProxyHandler({})]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as err:
        try:
            return err.code, err.headers, err.read()
        finally:
            err.close()


def reachable(context, url, timeout=3, host=None):
    try:
        status, headers, _ = fetch(context, url, headers={"Host": host} if host else None, timeout=timeout)
        return status, headers
    except (urllib.error.URLError, OSError, ssl.SSLError, ValueError):
        return None, None


def trust(authority):
    if SCHEME != "https":
        return None
    if not Path(authority).is_file():
        raise Failed("the installation exported no root certificate to " + str(authority))
    return ssl.create_default_context(cafile=str(authority))


def local(port, path=""):
    return SCHEME + "://localhost:" + str(port) + path


def shop(context, port, path, timeout=10):
    try:
        status, headers, raw = fetch(context, local(port, path), headers={"Host": DEMO_HOST}, timeout=timeout)
    except (urllib.error.URLError, OSError, ssl.SSLError, ValueError):
        return None, None, None
    try:
        parsed = json.loads(raw.decode("utf-8")) if raw else None
    except ValueError:
        parsed = None
    return status, headers, parsed


class Panel:
    def __init__(self, port, authority):
        self.base = local(port)
        self.context = trust(authority)
        self.cookies = {}
        self.csrf = ""

    def call(self, method, path, body=None):
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if method not in ("GET", "HEAD"):
            headers["Origin"] = self.base
            if self.csrf:
                headers["X-CSRF-Token"] = self.csrf
        if self.cookies:
            headers["Cookie"] = "; ".join(name + "=" + value for name, value in self.cookies.items())
        try:
            status, reply, raw = fetch(self.context, self.base + path, method, data, headers)
        except (urllib.error.URLError, OSError, ssl.SSLError) as err:
            raise Failed("the control plane did not answer " + method + " " + path + ": " + str(err))
        for line in reply.get_all("Set-Cookie") or []:
            name, _, value = line.split(";", 1)[0].partition("=")
            if value:
                self.cookies[name.strip()] = value.strip()
            else:
                self.cookies.pop(name.strip(), None)
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else None
        except ValueError:
            parsed = None
        return status, parsed

    def need(self, method, path, body, wanted, what):
        status, parsed = self.call(method, path, body)
        accepted = wanted if isinstance(wanted, tuple) else (wanted,)
        if status not in accepted:
            detail = json.dumps(parsed)[:300] if parsed is not None else ""
            raise Failed(what + ": " + method + " " + path + " answered " + str(status) + ", expected " + " or ".join(str(code) for code in accepted) + " " + detail)
        return parsed

    def login(self, email, password, what):
        parsed = self.need("POST", "/api/v1/auth/login", {"email": email, "password": password}, 200, what)
        self.csrf = (parsed or {}).get("csrf_token", "")
        if (parsed or {}).get("mfa_required"):
            raise Failed(what + ": the account unexpectedly requires a second factor")
        return self.need("GET", "/api/v1/auth/session", None, 200, what)


def wait_healthy(panel, seconds=120):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        status, _ = reachable(panel.context, panel.base + "/healthz")
        if status == 200:
            return
        time.sleep(POLL)
    raise Failed("the control plane did not answer /healthz with 200 within " + str(seconds) + " seconds")


def plain_route(identifier, path):
    return {
        "id": identifier,
        "method": "GET",
        "path": path,
        "mode": "enforce",
        "additional_query": "reject",
        "query": [
            {"name": "q", "type": "string", "required": True, "min_length": 1, "max_length": 100, "deny": ["html_tag", "control"], "purpose": "Drill search text"},
            {"name": "page", "type": "integer", "minimum": 1, "maximum": 100},
        ],
    }


def starter_search(*trees):
    for tree in trees:
        if not tree:
            continue
        path = Path(tree) / "internal" / "starter" / "starter.json"
        if not path.is_file():
            continue
        try:
            bundle = read_json(path)
        except ValueError:
            continue
        for item in bundle.get("routes") or []:
            if item.get("id") == "search-v1" and item.get("path") == "/search":
                return item, str(path)
    return plain_route("search-v1", "/search"), "built into the drill helper"


def policy_base(org, site):
    return "/api/v1/orgs/" + org + "/sites/" + site + "/policy"


def put_route(panel, org, site, item):
    draft = panel.need("GET", policy_base(org, site) + "/draft", None, 200, "reading the policy draft")
    panel.need("PUT", policy_base(org, site) + "/draft/routes/" + item["id"], {"revision": draft.get("revision", 0), "route": item}, 200, "saving route " + item["id"] + " in the policy draft")


def build(panel, org, site, note):
    version = panel.need("POST", policy_base(org, site) + "/versions", {"note": note}, 201, "building a policy version")
    if not version.get("id") or not version.get("checksum"):
        raise Failed("the built policy version carries no id or checksum")
    return {"id": version["id"], "checksum": version["checksum"], "label": version.get("label"), "serial": version.get("serial")}


def build_version(panel, org, site, identifier, path, note):
    put_route(panel, org, site, plain_route(identifier, path))
    return build(panel, org, site, note)


def find_demo_site(panel, org, seconds=90):
    deadline = time.monotonic() + seconds
    while True:
        for project in panel.need("GET", "/api/v1/orgs/" + org + "/projects", None, 200, "listing projects") or []:
            environments = panel.need("GET", "/api/v1/orgs/" + org + "/projects/" + project["id"] + "/environments", None, 200, "listing environments") or []
            for environment in environments:
                sites = panel.need("GET", "/api/v1/orgs/" + org + "/environments/" + environment["id"] + "/sites", None, 200, "listing sites") or []
                for site in sites:
                    if site.get("hostname") == DEMO_HOST:
                        return site
        if time.monotonic() > deadline:
            raise Failed("the demo site " + DEMO_HOST + " did not appear in the organisation within " + str(seconds) + " seconds")
        time.sleep(POLL)


def rollout_state(panel, org, site):
    return panel.need("GET", policy_base(org, site) + "/rollout", None, 200, "reading the rollout state") or {}


def wait_agents(panel, org, site, seconds=None):
    seconds = AGENT_WAIT if seconds is None else seconds
    deadline = time.monotonic() + seconds
    while True:
        connected = [item for item in rollout_state(panel, org, site).get("agents") or [] if item.get("connected")]
        if connected:
            return connected
        if time.monotonic() > deadline:
            raise Failed("no agent of the demo site was connected to the control plane within " + str(seconds) + " seconds")
        time.sleep(POLL)


def wait_running(panel, org, site, version, moment, seconds=None):
    seconds = AGENT_WAIT if seconds is None else seconds
    deadline = time.monotonic() + seconds
    while True:
        state = rollout_state(panel, org, site)
        active = state.get("active") or {}
        connected = [item for item in state.get("agents") or [] if item.get("connected")]
        behind = [item.get("name", "") + " runs " + (item.get("policy_version") or "nothing") + ((" with error " + item["policy_error"]) if item.get("policy_error") else "") for item in connected if item.get("policy_version") != version["label"] or item.get("policy_error")]
        if active.get("id") == version["id"] and connected and not behind:
            return [item.get("name") for item in connected]
        if time.monotonic() > deadline:
            if active.get("id") != version["id"]:
                raise Failed("the published version of the demo site is " + str(active.get("label")) + " and not the seeded " + str(version["label"]) + " " + moment)
            if not connected:
                raise Failed("no agent of the demo site is connected " + moment)
            raise Failed("the seeded policy " + str(version["label"]) + " is not the running one on every agent " + moment + ": " + "; ".join(behind))
        time.sleep(POLL)


def marker_enforced(context, ports, moment):
    for name, port, times in ports:
        for _ in range(times):
            status, _, parsed = shop(context, port, MARKER_PATH)
            code = (parsed or {}).get("code") if isinstance(parsed, dict) else None
            if status != 400 or code != "PAGE_RANGE":
                raise Failed("the route that exists only in the seeded policy is not enforced through " + name + " " + moment + ": status " + str(status) + ", code " + str(code) + ", expected 400 and PAGE_RANGE")


def publish_demo(panel, context, org, site, search, gateway):
    wait_agents(panel, org, site)
    put_route(panel, org, site, search)
    first = build(panel, org, site, "drill: first build, not published")
    marker = json.loads(json.dumps(search))
    marker["id"], marker["path"] = "drill-v1", "/drill"
    marker.pop("response", None)
    put_route(panel, org, site, marker)
    samples = (
        ("drill-allow", "allow", "", [{"name": "q", "value": "C++ book"}]),
        ("drill-script", "block", "", [{"name": "q", "value": "<script>alert(1)</script>"}]),
        ("drill-page", "block", "PAGE_RANGE", [{"name": "q", "value": "book"}, {"name": "page", "value": "0"}]),
    )
    for name, action, reason, query in samples:
        panel.need("PUT", policy_base(org, site) + "/tests/" + name, {"request": {"method": "GET", "path": "/search", "query": query}, "expect_action": action, "expect_reason": reason}, (200, 201), "saving the policy test " + name)
    version = build(panel, org, site, "drill: published before the upgrade")
    if version["label"] == first["label"]:
        raise Failed("two builds of the demo site carry the same label " + str(version["label"]))
    panel.need("POST", policy_base(org, site) + "/versions/" + version["id"] + "/test", None, 200, "running the saved policy tests")
    panel.need("POST", policy_base(org, site) + "/versions/" + version["id"] + "/rollout", {"step": "full"}, 200, "publishing the policy to the agents")
    version["agents"] = wait_running(panel, org, site, version, "after it was published")
    marker_enforced(context, (("the agent", gateway, 2),), "after it was published")
    return version


def refuse_once(context, port):
    status, headers, _ = shop(context, port, ATTACK)
    if status is None:
        raise Failed("the protected shop on port " + str(port) + " did not answer")
    if status != 403:
        raise Failed("a request with a script tag was answered with " + str(status) + " instead of 403 on port " + str(port))
    return headers.get("X-Request-Id", "") if headers is not None else ""


def find_event(panel, org, request_id, known, seconds):
    deadline = time.monotonic() + seconds
    while True:
        page = panel.need("GET", "/api/v1/orgs/" + org + "/events", None, 200, "listing refusal records")
        for item in (page or {}).get("items") or []:
            if request_id and item.get("request_id") == request_id:
                return item
            if not request_id and item.get("id") not in known and item.get("http_status") == 403:
                return item
        if time.monotonic() > deadline:
            return None
        time.sleep(POLL)


def event_present(panel, org, event):
    status, parsed = panel.call("GET", "/api/v1/orgs/" + org + "/events/" + str(event["id"]))
    if status == 200 and isinstance(parsed, dict):
        return parsed.get("request_id") == event["request_id"]
    before = None
    for _ in range(200):
        path = "/api/v1/orgs/" + org + "/events" + ("?before=" + str(before) if before is not None else "")
        page = panel.need("GET", path, None, 200, "listing refusal records")
        for item in (page or {}).get("items") or []:
            if item.get("id") == event["id"] and item.get("request_id") == event["request_id"]:
                return True
        before = (page or {}).get("next_before")
        if before is None:
            return False
    return False


def new_refusal(panel, context, org, gateway):
    known = {item.get("id") for item in (panel.need("GET", "/api/v1/orgs/" + org + "/events", None, 200, "listing refusal records") or {}).get("items") or []}
    deadline = time.monotonic() + EVENT_WAIT
    attempts = 0
    while True:
        attempts += 1
        request_id = refuse_once(context, gateway)
        event = find_event(panel, org, request_id, known, max(1, min(30, deadline - time.monotonic())))
        if event is not None:
            return {"id": event.get("id"), "request_id": event.get("request_id"), "http_status": event.get("http_status"), "reason_code": event.get("reason_code")}
        if time.monotonic() >= deadline:
            raise Failed("after " + str(attempts) + " refused requests in " + str(EVENT_WAIT) + " seconds none appeared as a refusal record in the control plane, the last one was " + (request_id or "(no request id header)"))


def capabilities(panel, org):
    found = {}
    for name, path in (("usage_ledger", "/usage/summary?period=hour"), ("alert_rules", "/alert-rules")):
        status, _ = panel.call("GET", "/api/v1/orgs/" + org + path)
        if status == 200:
            found[name] = True
        elif status == 404:
            found[name] = False
        else:
            raise Failed("the control plane answered " + str(status) + " to GET " + path + "; it must be 200 or 404 to tell whether this version has the feature")
    return found


def invite(panel, org, email, wanted):
    status, parsed = panel.call("POST", "/api/v1/orgs/" + org + "/invitations", {"email": email, "role": wanted})
    if status == 201:
        return wanted
    if status == 400 and isinstance(parsed, dict) and parsed.get("code") == "ROLE_INVALID" and wanted != "read_only":
        panel.need("POST", "/api/v1/orgs/" + org + "/invitations", {"email": email, "role": "read_only"}, 201, "inviting a member")
        return "read_only"
    raise Failed("inviting " + email + " with role " + wanted + " answered " + str(status) + " " + (json.dumps(parsed)[:200] if parsed is not None else ""))


def describe(seed):
    seeded = ", ".join(seed["kinds"])
    skipped = "; ".join(name + " (" + reason + ")" for name, reason in sorted(seed["not_seeded"].items())) or "nothing"
    return "Seeded on the starting version: " + seeded + ". Not seeded: " + skipped + "."


def command_seed(args):
    state = Path(args.state)
    panel = Panel(args.control_port, Path(args.install) / ".local" / "pki" / "ca.crt")
    wait_healthy(panel)
    credentials = state / "credentials.json"
    if credentials.is_file():
        account = read_json(credentials)
    else:
        text = Path(args.demo_output).read_text(encoding="utf-8", errors="replace")
        match = SETUP_LINK.search(text)
        if match is None:
            raise Failed("the demo printed no first administrator setup link; the data store was not empty or the demo did not finish")
        account = {"email": ACCOUNT, "password": "Dr1ll-" + secrets.token_urlsafe(24)}
        panel.need("POST", "/api/v1/setup", {"setup_token": match.group(1), "email": account["email"], "name": "Drill Owner", "password": account["password"], "organization_name": ORGANISATION}, 201, "creating the first administrator")
        write_json(credentials, account, private=True)
    session = panel.login(account["email"], account["password"], "signing in with the new account")
    memberships = session.get("memberships") or []
    if len(memberships) != 1 or memberships[0].get("name") != ORGANISATION:
        raise Failed("the new account is not the only member of " + ORGANISATION + ": " + json.dumps(memberships)[:300])
    org = memberships[0]["organization_id"]
    features = capabilities(panel, org)
    demo = find_demo_site(panel, org)
    project = panel.need("POST", "/api/v1/orgs/" + org + "/projects", {"name": "Drill project"}, 201, "creating a project")
    environment = panel.need("POST", "/api/v1/orgs/" + org + "/projects/" + project["id"] + "/environments", {"name": "drill", "kind": "test"}, 201, "creating an environment")
    site = panel.need(
        "POST",
        "/api/v1/orgs/" + org + "/environments/" + environment["id"] + "/sites",
        {"name": "drill-site", "hostname": "drill.example.net", "profile": "inline", "origin_url": "https://origin.example.net", "origin_server_name": ""},
        201,
        "creating a site",
    )
    version = build_version(panel, org, site["id"], "drill-v1", "/drill", "built before the upgrade")
    status, _, _ = shop(panel.context, args.gateway_port, VALID)
    if status != 200:
        raise Failed("a valid search through the protected shop was answered with " + str(status) + " instead of 200")
    search, source = starter_search(args.install)
    published = publish_demo(panel, panel.context, org, demo["id"], search, args.gateway_port)
    published["search_route_from"] = source
    member_role = invite(panel, org, MEMBER, "billing")
    pending_role = invite(panel, org, PENDING, "billing")
    kinds = ["account", "organisation", "project", "environment", "site", "policy draft", "policy version", "policy published to the agents of the demo site", "pending invitation with role " + pending_role]
    not_seeded = {}
    event = None
    if features["usage_ledger"]:
        event = new_refusal(panel, panel.context, org, args.gateway_port)
        kinds.append("refusal record")
    else:
        not_seeded["refusal record"] = "the starting version answers 404 for the usage ledger, its agents send no refusal records to the control plane"
        not_seeded["usage records"] = "the starting version has no usage ledger"
    if not features["alert_rules"]:
        not_seeded["alert rules"] = "the starting version answers 404 for the alert rule list"
    if member_role != "billing":
        not_seeded["member with the removed role"] = "the starting version refuses the role, so the role migration has nothing to convert"
    seed = {
        "created_at": now(),
        "email": account["email"],
        "organization_id": org,
        "organization_name": ORGANISATION,
        "project_id": project["id"],
        "environment_id": environment["id"],
        "site_id": site["id"],
        "site_hostname": site.get("hostname"),
        "demo_site_id": demo["id"],
        "version": version,
        "published": published,
        "refusal": event,
        "capabilities": features,
        "member": {"email": MEMBER, "role": member_role, "registered": False},
        "pending": {"email": PENDING, "role": pending_role},
        "kinds": kinds,
        "not_seeded": not_seeded,
    }
    write_json(state / "seed.json", seed)
    print(describe(seed))
    return {"seeded": kinds, "not_seeded": not_seeded, "capabilities": features, "published_policy": published["label"], "agents": published["agents"], "member_role": member_role}


def command_seed_member(args):
    state = Path(args.state)
    seed = read_json(state / "seed.json")
    account = read_json(state / "credentials.json")
    text = Path(args.mail).read_text(encoding="utf-8", errors="replace")
    match = INVITE_LINK.search(text)
    if match is None:
        raise Failed("the mailbox of the installation holds no invitation link for " + seed["member"]["email"])
    panel = Panel(args.control_port, Path(args.install) / ".local" / "pki" / "ca.crt")
    wait_healthy(panel)
    if "member" not in account:
        password = "Dr1ll-" + secrets.token_urlsafe(24)
        panel.need("POST", "/api/v1/invitations/register", {"token": urllib.parse.unquote(match.group(1)), "name": "Drill Member", "password": password}, 201, "registering the invited member")
        account["member"] = {"email": seed["member"]["email"], "password": password}
        write_json(state / "credentials.json", account, private=True)
    role = member_role(panel, account, seed, "signing in as the invited member")
    if role != seed["member"]["role"]:
        raise Failed("the invited member holds the role " + str(role) + " and not " + seed["member"]["role"])
    seed["member"]["registered"] = True
    seed["kinds"].append("member with role " + role)
    write_json(state / "seed.json", seed)
    print(describe(seed))
    return {"seeded": seed["kinds"], "not_seeded": seed["not_seeded"], "member_role": role}


def member_role(panel, account, seed, what):
    panel.cookies, panel.csrf = {}, ""
    session = panel.login(account["member"]["email"], account["member"]["password"], what)
    found = [item.get("role") for item in session.get("memberships") or [] if item.get("organization_id") == seed["organization_id"]]
    if not found:
        raise Failed(what + ": the member is no longer a member of the organisation")
    return found[0]


def roles(path):
    counts = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2].isdigit():
            counts[parts[0] + " " + parts[1]] = int(parts[2])
    return counts


def signed_in(args, what):
    state = Path(args.state)
    seed = read_json(state / "seed.json")
    account = read_json(state / "credentials.json")
    panel = Panel(args.control_port, Path(args.install) / ".local" / "pki" / "ca.crt")
    wait_healthy(panel)
    session = panel.login(account["email"], account["password"], what)
    return state, seed, account, panel, session


def check_seed(panel, session, seed, moment):
    org = seed["organization_id"]
    members = [item for item in session.get("memberships") or [] if item.get("organization_id") == org]
    if not members or members[0].get("name") != seed["organization_name"]:
        raise Failed("the organisation created before the upgrade is not among the memberships " + moment)
    site = panel.need("GET", "/api/v1/orgs/" + org + "/sites/" + seed["site_id"], None, 200, "reading the site created before the upgrade " + moment)
    if site.get("hostname") != seed["site_hostname"]:
        raise Failed("the site created before the upgrade has another hostname " + moment)
    panel.need("GET", "/api/v1/orgs/" + org + "/sites/" + seed["demo_site_id"], None, 200, "reading the demo site " + moment)
    for site_id, wanted in ((seed["site_id"], seed["version"]), (seed["demo_site_id"], seed["published"])):
        version = panel.need("GET", policy_base(org, site_id) + "/versions/" + wanted["id"], None, 200, "reading the policy version built before the upgrade " + moment)
        if version.get("checksum") != wanted["checksum"]:
            raise Failed("the policy version " + str(wanted["label"]) + " built before the upgrade has another checksum " + moment)
    draft = panel.need("GET", policy_base(org, seed["site_id"]) + "/draft", None, 200, "reading the policy draft " + moment)
    if "drill-v1" not in [item.get("id") for item in draft.get("routes") or []]:
        raise Failed("the draft route saved before the upgrade is gone " + moment)
    if seed.get("refusal") and not event_present(panel, org, seed["refusal"]):
        raise Failed("the refusal record stored before the upgrade is gone " + moment)


def check_running(args, panel, seed, moment):
    names = wait_running(panel, seed["organization_id"], seed["demo_site_id"], seed["published"], moment)
    marker_enforced(panel.context, (("the agent", args.gateway_port, 2), ("the NGINX entry", args.nginx_port, 6)), moment)
    return names


def migrations(path):
    return [line.split()[0] + " " + line.split()[1] for line in Path(path).read_text(encoding="utf-8").splitlines() if len(line.split()) >= 2]


def check_roles_after_upgrade(args, panel, seed, account):
    org = seed["organization_id"]
    counts = roles(args.roles_after)
    left = sorted(name for name, count in counts.items() if name.endswith(" billing") and count)
    if left:
        raise Failed("rows with the removed role are left after the upgrade: " + ", ".join(left))
    listed = panel.need("GET", "/api/v1/orgs/" + org + "/members", None, 200, "listing members after the upgrade") or []
    if [item for item in listed if item.get("role") == "billing"]:
        raise Failed("the member list still shows the removed role after the upgrade")
    if seed["member"]["role"] != "billing":
        return {"converted": False, "member_role": seed["member"]["role"]}
    before = roles(args.roles_before)
    if not before.get("memberships billing") or not before.get("invitations billing"):
        raise Failed("the role counts taken before the upgrade show no membership and no invitation with the old role; the seeding did not reach the database")
    owner_cookies, owner_csrf = dict(panel.cookies), panel.csrf
    role = member_role(panel, account, seed, "signing in after the upgrade as the member that held the removed role")
    panel.cookies, panel.csrf = owner_cookies, owner_csrf
    if role != "read_only":
        raise Failed("the member that held the removed role now holds " + str(role) + " and not read_only")
    pending = [item for item in panel.need("GET", "/api/v1/orgs/" + org + "/invitations", None, 200, "listing invitations after the upgrade") or [] if item.get("email") == seed["pending"]["email"]]
    if not pending or pending[0].get("role") != "read_only":
        raise Failed("the pending invitation with the removed role was not converted to read_only")
    if before.get("platform_staff billing") and not counts.get("platform_staff support"):
        raise Failed("the platform staff member with the removed role was not converted to support")
    return {"converted": True, "member_role": role, "pending_invitation_role": "read_only", "staff_converted": bool(before.get("platform_staff billing")), "rows_with_removed_role": 0}


def check_new_features(args, panel, seed):
    org = seed["organization_id"]
    found = capabilities(panel, org)
    if not found["usage_ledger"] or not found["alert_rules"]:
        raise Failed("the upgraded control plane does not answer the usage ledger or the alert rule list: " + json.dumps(found))
    rules = panel.need("GET", "/api/v1/orgs/" + org + "/alert-rules", None, 200, "listing alert rules after the upgrade") or []
    defaults = [item.get("kind") for item in rules if item.get("default")]
    if not defaults:
        raise Failed("the alert rule list of the upgraded organisation holds no default rule")
    for _ in range(5):
        shop(panel.context, args.gateway_port, VALID)
    path = "/api/v1/orgs/" + org + "/usage/summary?period=hour&site=" + seed["demo_site_id"]
    deadline = time.monotonic() + USAGE_WAIT
    while True:
        summary = panel.need("GET", path, None, 200, "reading the usage ledger after the upgrade") or {}
        totals = summary.get("totals") or {}
        if totals.get("requests"):
            return {"alert_rules": len(rules), "default_alert_rules": len(defaults), "usage_requests": totals.get("requests"), "usage_records": totals.get("records"), "usage_ledger_before_upgrade": seed["capabilities"]["usage_ledger"]}
        if time.monotonic() > deadline:
            raise Failed("the agents of the demo site delivered no usage record that the ledger shows within " + str(USAGE_WAIT) + " seconds after the upgrade")
        shop(panel.context, args.gateway_port, VALID)
        time.sleep(POLL)


def command_verify_upgrade(args):
    state, seed, account, panel, session = signed_in(args, "signing in after the upgrade with the account created before it")
    check_seed(panel, session, seed, "after the upgrade")
    before = migrations(args.migrations_before)
    after = migrations(args.migrations_after)
    if after[: len(before)] != before:
        raise Failed("the migrations applied before the upgrade are not a prefix of those applied now")
    expected = sorted(path.name for path in (Path(args.install) / "migrations").glob("*.sql"))
    if len(after) != len(expected):
        raise Failed("the database holds " + str(len(after)) + " migrations and the upgraded version ships " + str(len(expected)))
    agents = check_running(args, panel, seed, "after the upgrade")
    converted = check_roles_after_upgrade(args, panel, seed, account)
    features = check_new_features(args, panel, seed)
    org = seed["organization_id"]
    version = build_version(panel, org, seed["site_id"], "drill-v2", "/drill/after", "built after the upgrade")
    event = new_refusal(panel, panel.context, org, args.gateway_port)
    write_json(state / "after.json", {"created_at": now(), "version": version, "refusal": event})
    return {
        "migrations_before": len(before),
        "migrations_after": len(after),
        "seeded_kinds_checked": seed["kinds"],
        "seeded_policy_running_on": agents,
        "roles": converted,
        "new_features": features,
        "policy_version_after_upgrade": version.get("label"),
        "refusal_record_after_upgrade": event["id"],
    }


def command_verify_rollback(args):
    state, seed, account, panel, session = signed_in(args, "signing in after the rollback with the account created before the upgrade")
    check_seed(panel, session, seed, "after the rollback")
    before = migrations(args.migrations_before)
    after = migrations(args.migrations_after)
    if after != before:
        raise Failed("the applied migrations after the rollback differ from those recorded before the upgrade")
    if roles(args.roles_after) != roles(args.roles_before):
        raise Failed("the role counts after the rollback differ from those taken before the upgrade: " + json.dumps(roles(args.roles_after), sort_keys=True) + " instead of " + json.dumps(roles(args.roles_before), sort_keys=True))
    later = read_json(state / "after.json")
    org = seed["organization_id"]
    base = policy_base(org, seed["site_id"])
    status, _ = panel.call("GET", base + "/versions/" + later["version"]["id"])
    if status != 404:
        raise Failed("the policy version built after the upgrade is still present after the rollback (status " + str(status) + "); the database was not returned to the rollback point")
    draft = panel.need("GET", base + "/draft", None, 200, "reading the policy draft after the rollback")
    if "drill-v2" in [item.get("id") for item in draft.get("routes") or []]:
        raise Failed("the draft route saved after the upgrade is still present after the rollback")
    found = capabilities(panel, org)
    if found != seed["capabilities"]:
        raise Failed("the control plane after the rollback offers " + json.dumps(found, sort_keys=True) + " and the starting version offered " + json.dumps(seed["capabilities"], sort_keys=True) + "; the previous version is not the one running")
    agents = check_running(args, panel, seed, "after the rollback")
    owner_cookies, owner_csrf = dict(panel.cookies), panel.csrf
    role = member_role(panel, account, seed, "signing in after the rollback as the invited member")
    panel.cookies, panel.csrf = owner_cookies, owner_csrf
    if role != seed["member"]["role"]:
        raise Failed("the invited member holds " + str(role) + " after the rollback and held " + seed["member"]["role"] + " before the upgrade")
    version = build_version(panel, org, seed["site_id"], "drill-v3", "/drill/back", "built after the rollback")
    status, _, _ = shop(panel.context, args.gateway_port, VALID)
    if status != 200:
        raise Failed("a valid search through the protected shop was answered with " + str(status) + " instead of 200 after the rollback")
    refuse_once(panel.context, args.gateway_port)
    return {"migrations": len(after), "member_role": role, "seeded_policy_running_on": agents, "policy_version_after_rollback": version.get("label"), "lost_as_announced": later["version"]["label"]}


def first_run(args, text):
    found = SETUP_URL.search(text)
    if found is None:
        raise Failed("the setup link printed by the demo is not an absolute address of the panel")
    origin, token = found.group(1), found.group(2)
    if origin != local(args.web_port):
        raise Failed("the setup link points at " + origin + " instead of the panel at " + local(args.web_port))
    panel = Panel(args.web_port, Path(args.install) / ".local" / "pki" / "ca.crt")
    status, _ = reachable(panel.context, origin + "/setup", timeout=20)
    if status != 200:
        raise Failed("the panel answered the setup page with " + str(status))
    before = panel.need("GET", "/api/v1/setup", None, 200, "reading the setup state of the fresh installation") or {}
    if before.get("needed") is not True:
        raise Failed("the fresh installation does not report that setup is needed: " + json.dumps(before)[:200])
    password = "Dr1ll-" + secrets.token_urlsafe(24)
    created = panel.need("POST", "/api/v1/setup", {"setup_token": token, "email": ACCOUNT, "name": "Drill Owner", "password": password, "organization_name": ORGANISATION}, 201, "completing the setup screen's request") or {}
    panel.csrf = created.get("csrf_token", "")
    if not panel.csrf:
        raise Failed("the setup answer carries no CSRF token, so it opened no session")
    session = panel.need("GET", "/api/v1/auth/session", None, 200, "using the session opened by the setup") or {}
    memberships = session.get("memberships") or []
    if len(memberships) != 1 or memberships[0].get("name") != ORGANISATION:
        raise Failed("the session opened by the setup does not belong to the new owner of " + ORGANISATION + ": " + json.dumps(memberships)[:300])
    after = panel.need("GET", "/api/v1/setup", None, 200, "reading the setup state after the setup") or {}
    if after.get("needed") is not False:
        raise Failed("setup is still reported as needed after the first administrator was created")
    return {"link_points_at_panel": True, "setup_page": status, "needed_before": True, "session_after_setup": True, "needed_after": False}


def command_check_clean(args):
    text = Path(args.demo_output).read_text(encoding="utf-8", errors="replace")
    if SETUP_LINK.search(text) is None:
        raise Failed("the demo printed no first administrator setup link, so the data store was not empty or the demo did not finish")
    applied = migrations(args.migrations)
    expected = sorted(path.name for path in (Path(args.install) / "migrations").glob("*.sql"))
    if len(applied) != len(expected):
        raise Failed("the fresh database holds " + str(len(applied)) + " migrations and the version ships " + str(len(expected)))
    volumes = [line.strip() for line in Path(args.volumes).read_text(encoding="utf-8").splitlines() if line.strip()]
    if not [name for name in volumes if name.endswith("_gocache")]:
        raise Failed("the installation created no module cache volume of its own; it did not start from an empty cache")
    context = trust(Path(args.install) / ".local" / "pki" / "ca.crt")
    status, _ = reachable(context, local(args.control_port, "/healthz"), timeout=10)
    if status != 200:
        raise Failed("the control plane answered /healthz with " + str(status))
    status, _ = reachable(context, local(args.web_port, "/login"), timeout=20)
    if status != 200:
        raise Failed("the panel answered /login with " + str(status))
    entries = {}
    for name, port in (("agent", args.gateway_port), ("nginx", args.nginx_port), ("apache", args.apache_port), ("adapter", args.adapter_port)):
        allowed, _, _ = shop(context, port, VALID)
        refused, _, _ = shop(context, port, ATTACK)
        entries[name] = {"valid": allowed, "attack": refused}
        if allowed != 200 or refused != 403:
            raise Failed("entry " + name + " on port " + str(port) + " answered a valid search with " + str(allowed) + " and a script tag with " + str(refused) + "; expected 200 and 403")
    started = first_run(args, text)
    return {"migrations": len(applied), "entries": entries, "empty_data_store": True, "volumes_before": 0, "volumes_created": sorted(volumes), "first_run": started}


SIZE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([kKMGT]?i?B)\s*$")
UNITS = {"B": 1, "kB": 1000, "KB": 1000, "MB": 1000**2, "GB": 1000**3, "TB": 1000**4, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3, "TiB": 1024**4}
ASSUMED_VOLUMES = 3 * 1024**3
ASSUMED_IMAGES = 1024**3
BUILD_CACHE = 1024**3
BUILDS = 4
COPIES = 3


def size(text):
    match = SIZE.match(str(text))
    if match is None or match.group(2) not in UNITS:
        return None
    return int(float(match.group(1)) * UNITS[match.group(2)])


def volume_bytes(path, project):
    try:
        report = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(report, dict):
        return None
    total = 0
    found = False
    for item in report.get("Volumes") or []:
        if str(item.get("Name", "")).startswith(project + "_"):
            parsed = size(item.get("Size"))
            if parsed is None:
                return None
            total += parsed
            found = True
    return total if found else None


def tree_bytes(source):
    proc = subprocess.run(["git", "-C", str(source), "ls-files", "-z", "--cached", "--others", "--exclude-standard"], capture_output=True)
    if proc.returncode != 0:
        return None
    total = 0
    for name in proc.stdout.decode("utf-8").split("\0"):
        path = Path(source) / name
        if name and path.is_file() and not path.is_symlink():
            total += path.stat().st_size
    return total


def disk_plan(images, volumes, tree, docker_free, host_free, reserve, shared, given=0):
    assumed = []
    if not images:
        images = ASSUMED_IMAGES
        assumed.append("images")
    if volumes is None:
        volumes = ASSUMED_VOLUMES
        assumed.append("volumes")
    if tree is None:
        tree = 512 * 1024**2
        assumed.append("working copies")
    built = BUILDS * images + BUILD_CACHE
    docker_need = given or built + volumes
    host_need = COPIES * tree + (docker_need if shared else 0)
    plan = {
        "images_bytes": built,
        "volumes_bytes": volumes,
        "copies_bytes": COPIES * tree,
        "docker_need_bytes": docker_need,
        "host_need_bytes": host_need,
        "reserve_bytes": reserve,
        "docker_free_bytes": docker_free,
        "host_free_bytes": host_free,
        "docker_storage_grows_on_host": shared,
        "assumed": assumed,
        "given_by_operator": bool(given),
    }
    plan["enough"] = docker_free >= docker_need + reserve and host_free >= host_need + reserve
    return plan


def megabytes(value):
    return str(int(value // (1024 * 1024))) + " MiB"


def command_disk(args):
    plan = disk_plan(args.images_bytes, volume_bytes(args.df, args.project), tree_bytes(args.source), args.docker_free_kb * 1024, args.host_free_kb * 1024, args.reserve_mb * 1024 * 1024, bool(args.shared), given=args.assume_mb * 1024 * 1024)
    print("Disk estimate for the drill, an upper bound and not a measurement:")
    if plan["given_by_operator"]:
        print("  images, volumes " + megabytes(plan["docker_need_bytes"]) + ", given by the operator with DRILL_DISK_ASSUME_MB instead of the estimate below")
    print("  images          " + megabytes(plan["images_bytes"]) + ", four times the size of the development images plus 1024 MiB: the starting and the target version are each built once, a build keeps the final images and a build stage of about the same size, and nothing is assumed to be shared with what is already cached" + (" (ASSUMED, no development image found)" if "images" in plan["assumed"] else ""))
    print("  volumes         " + megabytes(plan["volumes_bytes"]) + ", the size of the development volumes, one temporary installation exists at a time" + (" (ASSUMED, docker system df gave no volume sizes)" if "volumes" in plan["assumed"] else ""))
    print("  working copies  " + megabytes(plan["copies_bytes"]) + ", three copies of the files git knows")
    print("  reserve         " + megabytes(plan["reserve_bytes"]) + ", kept free so that PostgreSQL, the state store and the Docker engine of the development installation never meet a full disk")
    print("  Docker storage  needs " + megabytes(plan["docker_need_bytes"] + plan["reserve_bytes"]) + ", free " + megabytes(plan["docker_free_bytes"]))
    print("  host            needs " + megabytes(plan["host_need_bytes"] + plan["reserve_bytes"]) + ", free " + megabytes(plan["host_free_bytes"]) + (" (the Docker engine runs in a virtual machine whose disk grows on the host)" if plan["docker_storage_grows_on_host"] else ""))
    if args.save:
        write_json(args.save, plan)
    if not plan["enough"]:
        raise Infra("not enough free disk space for the drill, see the estimate above. Free space, or lower DRILL_DISK_RESERVE_MB if you accept the risk; nothing was started")
    return None


def command_probe(args):
    context = trust(args.authority)
    stop = Path(args.stop)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    ends = time.monotonic() + args.limit
    entries = (("agent", args.gateway_port), ("nginx", args.nginx_port))
    with open(out, "a", encoding="utf-8") as handle:
        while not stop.exists() and time.monotonic() < ends:
            control, _ = reachable(context, local(args.control_port, "/healthz"), timeout=2)
            row = {"at": now(), "control": control}
            for name, port in entries:
                refused, _ = reachable(context, local(port, INVALID), timeout=3, host=DEMO_HOST)
                attack, _ = reachable(context, local(port, ATTACK), timeout=3, host=DEMO_HOST)
                row[name] = [refused, attack]
            handle.write(json.dumps(row) + "\n")
            handle.flush()
            time.sleep(args.interval)
    return None


def evaluate(rows, entries=("agent", "nginx")):
    summary = {"cycles": len(rows), "control_down_cycles": 0, "proven_while_control_down": 0, "fail_open": 0, "entries": {}}
    for name in entries:
        summary["entries"][name] = {"invalid_refused": 0, "invalid_other": 0, "invalid_no_answer": 0, "invalid_allowed": 0, "attack_refused": 0, "attack_no_answer": 0, "attack_allowed": 0}
    for row in rows:
        down = row.get("control") != 200
        if down:
            summary["control_down_cycles"] += 1
        proven = False
        for name in entries:
            refused, attack = row.get(name) or [None, None]
            counts = summary["entries"][name]
            if refused == 400:
                counts["invalid_refused"] += 1
            elif refused is None:
                counts["invalid_no_answer"] += 1
            elif 200 <= refused < 300:
                counts["invalid_allowed"] += 1
                summary["fail_open"] += 1
            else:
                counts["invalid_other"] += 1
            if attack is None:
                counts["attack_no_answer"] += 1
            elif 200 <= attack < 300:
                counts["attack_allowed"] += 1
                summary["fail_open"] += 1
            else:
                counts["attack_refused"] += 1
            if down and refused == 400 and attack == 403:
                proven = True
        if proven:
            summary["proven_while_control_down"] += 1
    return summary


def judge(summary):
    if summary["cycles"] == 0:
        raise Failed("the traffic probe recorded nothing, enforcement during the procedure was not observed")
    if summary["fail_open"]:
        raise Failed("a request that the policy refuses was answered with success " + str(summary["fail_open"]) + " times during the procedure; an entry let traffic through without enforcement")
    if summary["control_down_cycles"] == 0:
        raise Failed("the traffic probe never saw the control plane stopped, so enforcement without it was not observed")
    if summary["proven_while_control_down"] == 0:
        raise Failed("while the control plane was stopped no entry answered an out-of-range page with 400 and a script tag with 403; the agents did not keep enforcing")


def command_judge(args):
    rows = [json.loads(line) for line in Path(args.rows).read_text(encoding="utf-8").splitlines() if line.strip()]
    summary = evaluate(rows)
    judge(summary)
    return summary


def command_snapshot(args):
    source = Path(args.source).resolve()
    target = Path(args.target)
    proc = subprocess.run(["git", "-C", str(source), "ls-files", "-z", "--cached", "--others", "--exclude-standard"], capture_output=True)
    if proc.returncode != 0:
        raise Infra("the working tree at " + str(source) + " is not a git repository; the drill copies the files that git knows")
    names = sorted({name for name in proc.stdout.decode("utf-8").split("\0") if name})
    target.mkdir(parents=True, exist_ok=True)
    copied = 0
    for name in names:
        path = source / name
        if path.is_symlink() or not path.is_file():
            continue
        destination = target / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(path.read_bytes())
        destination.chmod(path.stat().st_mode & 0o777)
        copied += 1
    if copied == 0:
        raise Infra("git listed no files for " + str(source))
    return {"files": copied}


def command_archive(args):
    target = Path(args.target)
    target.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(["git", "-C", str(Path(args.source).resolve()), "archive", "--format=tar", args.revision], capture_output=True)
    if proc.returncode != 0:
        raise Infra("git could not archive " + args.revision + ": " + proc.stderr.decode("utf-8", errors="replace")[-300:])
    partial = target.with_name(target.name + ".tar")
    partial.write_bytes(proc.stdout)
    with tarfile.open(partial) as archive:
        for member in archive.getmembers():
            resolved = (target / member.name).resolve()
            if target.resolve() not in resolved.parents and resolved != target.resolve():
                raise Infra("the archive of " + args.revision + " holds a path outside the target")
        try:
            archive.extractall(target, filter="data")
        except TypeError:
            archive.extractall(target)
    partial.unlink()
    return {"revision": args.revision}


def command_ports(args):
    busy = []
    for port in args.ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(1)
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                busy.append(port)
    if busy:
        raise Infra("these host ports are already in use: " + ", ".join(str(port) for port in busy) + ". Stop what listens there or choose other ports with DRILL_PORT_OFFSET")
    return None


def command_result(args):
    details = {}
    folder = Path(args.details)
    if folder.is_dir():
        for path in sorted(folder.glob(args.step + "-*.json")):
            details[path.stem[len(args.step) + 1 :]] = read_json(path)
    value = {"step": args.step, "status": args.status, "started_at": args.started, "finished_at": now(), "project": args.project, "target": args.target_label, "from": args.from_label, "message": args.message, "details": details}
    write_json(Path(args.reports) / (args.step + ".json"), value)
    return None


def main():
    parser = argparse.ArgumentParser(description="Helper of scripts/drill.sh: data seeding, verification, traffic probe and tree copies")
    sub = parser.add_subparsers(dest="command", required=True)

    def ports(target, names):
        for name in names:
            target.add_argument("--" + name + "-port", type=int, required=True)

    for name, handler, wanted in (
        ("seed", command_seed, ("control", "gateway")),
        ("seed-member", command_seed_member, ("control",)),
        ("verify-upgrade", command_verify_upgrade, ("control", "gateway", "nginx")),
        ("verify-rollback", command_verify_rollback, ("control", "gateway", "nginx")),
        ("check-clean", command_check_clean, ("control", "web", "gateway", "nginx", "apache", "adapter")),
    ):
        item = sub.add_parser(name)
        item.set_defaults(handler=handler)
        item.add_argument("--install", required=True)
        for option in ("state", "demo-output", "mail", "volumes", "migrations", "migrations-before", "migrations-after", "roles-before", "roles-after"):
            item.add_argument("--" + option)
        ports(item, wanted)
    item = sub.add_parser("disk")
    item.set_defaults(handler=command_disk)
    item.add_argument("--source", required=True)
    item.add_argument("--project", required=True)
    item.add_argument("--df", required=True)
    for option in ("images-bytes", "docker-free-kb", "host-free-kb", "reserve-mb", "shared"):
        item.add_argument("--" + option, type=int, required=True)
    item.add_argument("--assume-mb", type=int, default=0)
    item = sub.add_parser("probe")
    item.set_defaults(handler=command_probe)
    item.add_argument("--authority", required=True)
    item.add_argument("--out", required=True)
    item.add_argument("--stop", required=True)
    item.add_argument("--interval", type=float, default=1.0)
    item.add_argument("--limit", type=float, default=7200)
    ports(item, ("control", "gateway", "nginx"))
    item = sub.add_parser("judge")
    item.set_defaults(handler=command_judge)
    item.add_argument("--rows", required=True)
    item = sub.add_parser("snapshot")
    item.set_defaults(handler=command_snapshot)
    item.add_argument("--source", required=True)
    item.add_argument("--target", required=True)
    item = sub.add_parser("archive")
    item.set_defaults(handler=command_archive)
    item.add_argument("--source", required=True)
    item.add_argument("--revision", required=True)
    item.add_argument("--target", required=True)
    item = sub.add_parser("ports")
    item.set_defaults(handler=command_ports)
    item.add_argument("ports", type=int, nargs="+")
    item = sub.add_parser("result")
    item.set_defaults(handler=command_result)
    for name in ("step", "status", "started", "project", "target-label", "from-label", "message", "details", "reports"):
        item.add_argument("--" + name, required=True)
    for item in sub.choices.values():
        item.add_argument("--save")
    args = parser.parse_args()
    try:
        outcome = args.handler(args)
    except Failed as err:
        print("drill check failed: " + str(err), file=sys.stderr)
        sys.exit(1)
    except Infra as err:
        print(MARKER + " " + str(err), file=sys.stderr)
        sys.exit(3)
    if outcome is not None:
        if args.save:
            write_json(args.save, outcome)
        print(json.dumps(outcome, ensure_ascii=False))


if __name__ == "__main__":
    main()

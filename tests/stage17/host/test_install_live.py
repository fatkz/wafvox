import http.cookiejar
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import lib

ROOT = lib.ROOT
SCRIPT = ROOT / "scripts" / "install.sh"
EXAMPLE = ROOT / "deploy" / "compose" / "install.env.example"
PROJECT = "wafinstalltest"
FOLDER = ROOT / ".local" / "install-test"
SETTINGS = FOLDER / "install.env"
CONTROL_SERVICES = {"postgres", "redis", "control", "worker", "web"}
AGENT_SERVICES = {"agent", "agent2", "nginx"}
ORIGIN = "https://billing.internal:8443"
HOSTNAME = "billing.example.org"
PASSWORD = "-".join(["first", "run", "owner", "2026"])
FORBIDDEN_NAME = re.compile(r"DEMO|TEST_HOOKS|HOOKS_URL|HOOKS_LISTEN|HOOKSIM|SETUP_WITH_TEST|ATTEMPT_SCALE|^SHOP_|ALLOW_PRIVATE|ALERT_WEBHOOK_ALLOW")
LINK = re.compile(r"(https://localhost:\d+)/setup\?token=([A-Za-z0-9_-]+)")
STATE = {}


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def script(*args, timeout=300, stdin=None, env=None):
    merged = {k: v for k, v in os.environ.items() if not k.startswith(("CONTROL_", "AGENT_", "WORKER_", "WAF_", "COMPOSE_", "ORIGIN_"))}
    merged["INSTALL_ENV"] = str(SETTINGS)
    merged.update(env or {})
    return subprocess.run(["sh", str(SCRIPT), *args], capture_output=True, text=True, timeout=timeout, env=merged, input=stdin, cwd=str(ROOT))


def labelled(kind):
    listing = {"container": ["docker", "ps", "-a", "-q"], "volume": ["docker", "volume", "ls", "-q"], "network": ["docker", "network", "ls", "-q"]}[kind]
    done = lib.sh(listing + ["--filter", "label=com.docker.compose.project=" + PROJECT], timeout=30)
    return [item for item in done.stdout.split() if item.strip()]


def purge():
    if SETTINGS.is_file():
        script("remove", stdin=PROJECT + "\n", timeout=180)
    for item in labelled("container"):
        lib.sh(["docker", "rm", "-f", item], timeout=30)
    for item in labelled("volume"):
        lib.sh(["docker", "volume", "rm", "-f", item], timeout=30)
    for item in labelled("network"):
        lib.sh(["docker", "network", "rm", item], timeout=30)
    shutil.rmtree(FOLDER, ignore_errors=True)
    if "handover" in STATE:
        shutil.rmtree(STATE.pop("handover"), ignore_errors=True)


def write_settings():
    ports = {name: free_port() for name in ("WEB_PORT", "CONTROL_PORT", "ENTRY_PORT", "GATEWAY_PORT", "FEED_PORT", "AGENT_PROXY_PORT", "AGENT2_PROXY_PORT", "OWN_NGINX_PORT")}
    chosen = {
        "COMPOSE_PROJECT_NAME": PROJECT,
        "PANEL_PUBLIC_URL": "https://localhost:" + str(ports["WEB_PORT"]),
        "CONTROL_PUBLIC_URL": "https://localhost:" + str(ports["CONTROL_PORT"]),
        "PANEL_SUBNET": "172.31.242.0/28",
        "MESH_SUBNET": "172.31.243.0/24",
        "MESH_DYNAMIC_RANGE": "172.31.243.128/25",
        "AGENT_MESH_ADDRESS": "172.31.243.11",
        "AGENT2_MESH_ADDRESS": "172.31.243.12",
        "JOIN_TOKEN_DIR": str(FOLDER / "join"),
        "ORIGIN_CA_DIR": str(FOLDER / "origin-ca"),
        "ENTRY_PUBLISH_ADDRESS": "0.0.0.0",
    }
    chosen.update({name: str(value) for name, value in ports.items()})
    lines = []
    for line in EXAMPLE.read_text(encoding="utf-8").splitlines():
        name = line.split("=", 1)[0]
        lines.append(name + "=" + chosen[name] if name in chosen else line)
    FOLDER.mkdir(parents=True, exist_ok=True)
    SETTINGS.write_text("\n".join(lines) + "\n", encoding="utf-8")
    SETTINGS.chmod(0o600)
    return ports


class Panel:
    def __init__(self, origin, certificate):
        self.origin = origin
        self.csrf = ""
        context = ssl.create_default_context(cafile=certificate)
        jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(jar))

    def call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(self.origin + path, data=data, method=method)
        request.add_header("Content-Type", "application/json")
        if method != "GET":
            request.add_header("Origin", self.origin)
            if self.csrf:
                request.add_header("X-CSRF-Token", self.csrf)
        try:
            with self.opener.open(request, timeout=30) as answer:
                raw = answer.read()
                return answer.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as failure:
            raw = failure.read()
            failure.close()
            try:
                return failure.code, json.loads(raw) if raw else None
            except ValueError:
                return failure.code, None


def running():
    services = {}
    for item in labelled("container"):
        done = lib.sh(["docker", "inspect", "--format", "{{json .Config.Labels}}|{{json .Config.Env}}|{{json .State}}", item], timeout=30)
        labels, env, state = (json.loads(part) for part in done.stdout.strip().split("|", 2))
        services[labels["com.docker.compose.service"]] = (env, state)
    return services


def answer_of(port):
    context = ssl.create_default_context(cafile=str(FOLDER / "pki" / "ca.crt"))
    last = None
    for _ in range(12):
        try:
            with urllib.request.urlopen("https://localhost:" + str(port) + "/", context=context, timeout=15) as answer:
                return answer.status
        except urllib.error.HTTPError as failure:
            failure.close()
            return failure.code
        except (urllib.error.URLError, OSError) as failure:
            last = str(failure)
            time.sleep(5)
    return last


def start_agents(panel, base):
    status, project = panel.call("POST", base + "/projects", {"name": "billing"})
    if status != 201:
        return {"failed": "project " + str(status) + " " + str(project)}
    status, environment = panel.call("POST", base + "/projects/" + project["id"] + "/environments", {"name": "test", "kind": "test"})
    if status != 201:
        return {"failed": "environment " + str(status) + " " + str(environment)}
    status, site = panel.call("POST", base + "/environments/" + environment["id"] + "/sites", {"name": "billing", "hostname": HOSTNAME, "profile": "inline", "origin_url": ORIGIN})
    if status != 201:
        return {"failed": "site " + str(status) + " " + str(site)}
    absent = script("confirm", "absent." + HOSTNAME, timeout=120)
    confirmed = script("confirm", HOSTNAME, timeout=120)
    if confirmed.returncode != 0:
        return {"failed": "confirmation " + (confirmed.stdout + confirmed.stderr)[-300:]}
    repeated = script("confirm", HOSTNAME, timeout=120)
    status, checked = panel.call("GET", base + "/sites/" + site["id"])
    if status != 200:
        return {"failed": "site read " + str(status) + " " + str(checked)}
    requested = panel.call("POST", base + "/sites/" + site["id"] + "/verify", {"method": "operator"})
    panel.call("POST", "/api/v1/auth/reauth", {"password": PASSWORD})
    status, token = panel.call("POST", base + "/sites/" + site["id"] + "/join-tokens", {"label": "first agents", "expires_in_hours": 1, "max_uses": 2})
    if status != 201:
        return {"failed": "join token " + str(status) + " " + str(token)}
    without = script("agent", timeout=120, env={"ORIGIN_URL": ORIGIN})
    stored = script("token", stdin=token["token"] + "\n", timeout=60)
    started = script("agent", timeout=1500, env={"ORIGIN_URL": ORIGIN})
    joined = []
    deadline = time.time() + 240
    while started.returncode == 0 and time.time() < deadline:
        status, body = panel.call("GET", base + "/agents")
        items = body if isinstance(body, list) else (body or {}).get("items", [])
        joined = sorted(item["name"] for item in items if item.get("connected") and item.get("site_id") == site["id"])
        if len(joined) >= 2:
            break
        time.sleep(5)
    ports = STATE["ports"]
    STATE["site"] = site["id"]
    return {"absent": absent, "confirmed": confirmed, "repeated": repeated, "checked": checked, "requested": requested, "without": without, "stored": stored, "started": started, "joined": joined, "services": set(running()), "edge": answer_of(ports["GATEWAY_PORT"]), "entry": answer_of(ports["ENTRY_PORT"]), "secret": token["token"], "values": SETTINGS.read_text(encoding="utf-8").splitlines()}


def publish_search(panel, base, site):
    policy = base + "/sites/" + site + "/policy"
    status, draft = panel.call("GET", policy + "/draft")
    if status != 200:
        return "draft " + str(status)
    starter = json.loads((ROOT / "internal" / "starter" / "starter.json").read_text(encoding="utf-8"))
    route = next(item for item in starter["routes"] if item["id"] == "search-v1")
    status, body = panel.call("PUT", policy + "/draft/routes/search-v1", {"revision": draft.get("revision", 0), "route": route})
    if status != 200:
        return "route " + str(status) + " " + str(body)
    status, body = panel.call("PUT", policy + "/tests/search", {"request": {"method": "GET", "path": "/search", "query": [{"name": "q", "value": "book"}]}, "expect_action": "allow", "expect_reason": "POLICY_OK"})
    if status != 200:
        return "test record " + str(status) + " " + str(body)
    status, version = panel.call("POST", policy + "/versions")
    if status != 201:
        return "version " + str(status) + " " + str(version)
    status, body = panel.call("POST", policy + "/versions/" + version["id"] + "/test")
    if status != 200:
        return "version test " + str(status) + " " + str(body)
    status, body = panel.call("POST", policy + "/versions/" + version["id"] + "/rollout", {"step": "full"})
    if status != 200:
        return "rollout " + str(status) + " " + str(body)
    return ""


def set_learning(panel, base, site, value):
    policy = base + "/sites/" + site + "/policy"
    status, draft = panel.call("GET", policy + "/draft")
    if status != 200:
        return "draft " + str(status)
    status, body = panel.call("PATCH", policy + "/draft/learning", {"revision": draft.get("revision", 0), "learning": value})
    if status != 200:
        return "learning " + str(status) + " " + str(body)
    status, version = panel.call("POST", policy + "/versions")
    if status != 201:
        return "version " + str(status) + " " + str(version)
    status, body = panel.call("POST", policy + "/versions/" + version["id"] + "/test")
    if status != 200:
        return "version test " + str(status) + " " + str(body)
    status, body = panel.call("POST", policy + "/versions/" + version["id"] + "/rollout", {"step": "full"})
    if status != 200:
        return "rollout " + str(status) + " " + str(body)
    return ""


def until(port, path, wanted, seconds):
    answer = (0, "")
    deadline = time.time() + seconds
    while time.time() < deadline:
        answer = through(port, path)
        if answer[0] == wanted:
            break
        time.sleep(5)
    return answer


def learning_path(panel, base, site, port):
    unknown = "/reports/monthly?year=2026"
    out = {"before": through(port, unknown)}
    out["on"] = set_learning(panel, base, site, True)
    if out["on"]:
        return out
    out["passed"] = until(port, unknown, 200, 150)
    out["known"] = through(port, "/search?q=book&page=abc")
    recorded = []
    deadline = time.time() + 120
    while time.time() < deadline and not recorded:
        status, body = panel.call("GET", base + "/events?limit=100")
        items = body if isinstance(body, list) else (body or {}).get("items") or (body or {}).get("events") or []
        recorded = [item for item in items if isinstance(item, dict) and item.get("reason_code") == "ROUTE_UNKNOWN" and item.get("action") == "allow" and item.get("would_action") == "block"]
        if not recorded:
            out["events_answer"] = str(status) + " " + str(body)[:300]
            time.sleep(5)
    out["recorded"] = [(item.get("mode"), item.get("route_id")) for item in recorded]
    out["off"] = set_learning(panel, base, site, False)
    if not out["off"]:
        out["after"] = until(port, unknown, 403, 150)
    return out


def through(port, path):
    context = ssl.create_default_context(cafile=str(FOLDER / "own-nginx" / "etc" / "tls.crt"))
    context.check_hostname = False
    request = urllib.request.Request("https://localhost:" + str(port) + path, headers={"Host": HOSTNAME})
    try:
        with urllib.request.urlopen(request, context=context, timeout=15) as answer:
            return answer.status, answer.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as failure:
        body = failure.read().decode("utf-8", "replace")
        failure.close()
        return failure.code, body
    except (urllib.error.URLError, OSError) as failure:
        return 0, str(failure)


def own_nginx(panel, base, site):
    image = lib.versions()["NGINX_IMAGE"]
    ports = STATE["ports"]
    home = FOLDER / "own-nginx"
    for name in ("app", "conf.d", "etc"):
        (home / name).mkdir(parents=True, exist_ok=True)
    (home / "app" / "default.conf").write_text('server {\n  listen 8080;\n  location / {\n    default_type text/plain;\n    return 200 "application answered $request_uri\\n";\n  }\n}\n', encoding="utf-8")
    label = "com.docker.compose.project=" + PROJECT
    app = lib.sh(["docker", "run", "-d", "--name", PROJECT + "-app", "--label", label, "--network", PROJECT + "_agent_edge", "--network-alias", "app", "-v", str(home / "app") + ":/etc/nginx/conf.d:ro", image], timeout=120)
    if app.returncode != 0:
        return {"failed": "application container " + app.stderr[-400:]}
    try:
        refused = script("agent", timeout=120, env={"ORIGIN_URL": "http://app:8080"})
        started = script("agent", timeout=600, env={"ORIGIN_URL": "http://app:8080", "ORIGIN_TRUST": "plain"})
        if started.returncode != 0:
            return {"failed": "agents with the plain application " + (started.stdout + started.stderr)[-1500:]}
        problem = publish_search(panel, base, site)
        if problem:
            return {"failed": "policy " + problem}
        handover = Path(tempfile.mkdtemp(prefix="waf-entry-live-"))
        STATE["handover"] = handover
        exported = script("entry-files", "nginx", str(handover / "nginx"), timeout=180)
        if exported.returncode != 0:
            return {"failed": "entry files " + (exported.stdout + exported.stderr)[-800:]}
        other = script("entry-files", "apache", str(handover / "apache"), timeout=180)
        apache = sorted(item.name for item in (handover / "apache").iterdir()) if other.returncode == 0 else [(other.stdout + other.stderr)[-400:]]
        source = handover / "nginx"
        modes = {item.name: item.stat().st_mode & 0o777 for item in source.iterdir()}
        authorities = [(handover / kind / "agents-ca.crt").read_text(encoding="utf-8") if (handover / kind / "agents-ca.crt").exists() else "" for kind in ("nginx", "apache")]
        for item in source.iterdir():
            shutil.copy(item, home / "etc" / item.name)
        made = lib.sh(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(home / "etc" / "tls.key"), "-out", str(home / "etc" / "tls.crt"), "-days", "1", "-subj", "/CN=" + HOSTNAME], timeout=60)
        if made.returncode != 0:
            return {"failed": "certificate of the own entry " + made.stderr[-300:]}
        for item in (home / "etc").iterdir():
            item.chmod(0o644)
        status, view = panel.call("GET", base + "/sites/" + site + "/entry-drafts?kind=nginx")
        if status != 200:
            return {"failed": "entry draft view " + str(status) + " " + str(view)}
        wanted = {"agent-1": ports["AGENT_PROXY_PORT"], "agent-2": ports["AGENT2_PROXY_PORT"]}
        settings = dict(view["defaults"])
        settings["listen_port"] = 8443
        settings["agents"] = [{"agent_id": item["id"], "address": "host.docker.internal:" + str(wanted[item["name"]])} for item in view["agents"] if item["name"] in wanted]
        status, draft = panel.call("POST", base + "/sites/" + site + "/entry-drafts", {"kind": "nginx", "settings": settings})
        if status not in (200, 201):
            return {"failed": "entry draft " + str(status) + " " + str(draft)}
        (home / "conf.d" / draft["current"]["file_name"]).write_text(draft["current"]["content"], encoding="utf-8")
        entry = lib.sh(["docker", "run", "-d", "--name", PROJECT + "-entry", "--label", label, "--add-host", "host.docker.internal:host-gateway", "-p", "127.0.0.1:" + str(ports["OWN_NGINX_PORT"]) + ":8443", "-v", str(home / "conf.d") + ":/etc/nginx/conf.d:ro", "-v", str(home / "etc") + ":/etc/waf/entry:ro", image], timeout=120)
        if entry.returncode != 0:
            return {"failed": "own entry container " + entry.stderr[-400:]}
        syntax = lib.sh(["docker", "exec", PROJECT + "-entry", "nginx", "-t"], timeout=60)
        allowed = (0, "")
        deadline = time.time() + 180
        while time.time() < deadline:
            allowed = through(ports["OWN_NGINX_PORT"], "/search?q=book")
            if allowed[0] == 200:
                break
            time.sleep(5)
        attack = through(ports["OWN_NGINX_PORT"], "/search?q=" + urllib.request.quote("1' UNION SELECT password FROM users--"))
        learning = learning_path(panel, base, site, ports["OWN_NGINX_PORT"]) if allowed[0] == 200 else {"on": "the valid search did not pass"}
        logs = lib.sh(["docker", "logs", "--tail", "20", PROJECT + "-entry"], timeout=30)
        return {"refused": refused, "modes": modes, "apache": apache, "authorities": authorities, "learning": learning, "draft": draft["current"]["content"], "checks": {item["id"]: item["state"] for item in draft["checks"]}, "syntax": syntax, "allowed": allowed, "attack": attack, "logs": (logs.stdout + logs.stderr)[-1500:], "values": SETTINGS.read_text(encoding="utf-8").splitlines()}
    finally:
        for name in ("-entry", "-app"):
            lib.sh(["docker", "rm", "-f", PROJECT + name], timeout=60)


def setUpModule():
    if shutil.which("docker") is None:
        raise RuntimeError(lib.INFRA_MARKER + " docker executable not found, the installation cannot be started")
    purge()
    STATE["ports"] = write_settings()
    try:
        STATE["first"] = script("up", timeout=2400)
        if STATE["first"].returncode != 0:
            return
        found = LINK.search(STATE["first"].stdout)
        if not found:
            return
        panel = Panel(found.group(1), str(FOLDER / "pki" / "ca.crt"))
        STATE["panel"] = panel
        STATE["before"] = panel.call("GET", "/api/v1/setup")
        STATE["services"] = running()
        STATE["created"] = panel.call("POST", "/api/v1/setup", {"setup_token": found.group(2), "email": "owner@example.com", "name": "Install Owner", "password": PASSWORD, "organization_name": "Install Test"})
        panel.csrf = (STATE["created"][1] or {}).get("csrf_token", "")
        STATE["session"] = panel.call("GET", "/api/v1/auth/session")
        memberships = (STATE["session"][1] or {}).get("memberships") or []
        if memberships:
            base = "/api/v1/orgs/" + memberships[0]["organization_id"]
            STATE["projects"] = panel.call("GET", base + "/projects")
            STATE["agents"] = panel.call("GET", base + "/agents")
        STATE["after"] = panel.call("GET", "/api/v1/setup")
        STATE["second"] = script("up", timeout=1200, env={"INSTALL_BUILD": "0"})
        if memberships:
            STATE["agents_started"] = start_agents(panel, base)
            if "site" in STATE and len(STATE["agents_started"].get("joined", [])) == 2:
                STATE["own_nginx"] = own_nginx(panel, base, STATE["site"])
    except Exception:
        purge()
        raise


def tearDownModule():
    purge()
    left = {kind: labelled(kind) for kind in ("container", "volume", "network")}
    if any(left.values()):
        raise AssertionError("the installation test left Docker objects behind: " + json.dumps(left))


class Fresh(unittest.TestCase):
    def need(self, name):
        if name not in STATE:
            first = STATE.get("first")
            self.fail("the installation did not get as far as " + name + ": " + ((first.stdout + first.stderr)[-3000:] if first else "not started"))
        return STATE[name]

    def test_one_command_ends_with_the_panel_address_and_a_setup_link_on_the_panel(self):
        first = self.need("first")
        self.assertEqual(first.returncode, 0, (first.stdout + first.stderr)[-3000:])
        web = str(STATE["ports"]["WEB_PORT"])
        self.assertIn("https://localhost:" + web + "/login", first.stdout)
        found = LINK.search(first.stdout)
        self.assertIsNotNone(found, first.stdout[-1500:])
        self.assertEqual(found.group(1), "https://localhost:" + web)
        self.assertNotRegex(first.stdout, r"(?i)shop\.example|sample shop")
        self.assertIn("BEGIN CERTIFICATE", (FOLDER / "pki" / "ca.crt").read_text(encoding="utf-8"))
        self.assertEqual(SETTINGS.stat().st_mode & 0o777, 0o600)

    def test_only_the_control_plane_runs_and_nothing_of_the_demo(self):
        services = self.need("services")
        self.assertEqual(set(services), CONTROL_SERVICES)
        for name, (env, state) in services.items():
            self.assertEqual(state.get("Status"), "running", name)
            self.assertEqual((state.get("Health") or {}).get("Status"), "healthy", name)
            for entry in env:
                self.assertNotRegex(entry.split("=", 1)[0], FORBIDDEN_NAME, name)
                self.assertNotIn("shop", entry.lower(), name)

    def test_the_control_plane_reports_a_real_installation_that_waits_for_its_administrator(self):
        status, body = self.need("before")
        self.assertEqual((status, body), (200, {"needed": True, "demo": False, "signup": False}))

    def test_the_first_administrator_finds_no_project_no_site_and_no_agent(self):
        status, body = self.need("created")
        self.assertEqual(status, 201, str(body))
        status, body = self.need("session")
        self.assertEqual(status, 200, str(body))
        self.assertEqual([item["name"] for item in body["memberships"]], ["Install Test"])
        self.assertEqual(self.need("projects"), (200, []))
        status, agents = self.need("agents")
        self.assertEqual(status, 200)
        self.assertEqual(agents if isinstance(agents, list) else agents.get("items", agents.get("agents")), [])
        self.assertEqual(self.need("after"), (200, {"needed": False, "demo": False, "signup": False}))

    def test_running_the_command_again_is_safe_and_issues_no_second_link(self):
        second = self.need("second")
        self.assertEqual(second.returncode, 0, (second.stdout + second.stderr)[-3000:])
        self.assertIsNone(LINK.search(second.stdout))
        self.assertIn("already set up", second.stdout)
        status, body = STATE["panel"].call("GET", "/api/v1/auth/session")
        self.assertEqual(status, 200, "the session of the administrator did not survive the second run: " + str(body))


class Agents(unittest.TestCase):
    def test_the_operator_confirms_the_host_name_of_the_site_from_the_host(self):
        if "agents_started" not in STATE:
            self.fail("the installation did not get as far as the site")
        result = STATE["agents_started"]
        self.assertNotIn("failed", result, str(result.get("failed")))
        confirmed = result["confirmed"]
        self.assertEqual(confirmed.returncode, 0, confirmed.stdout + confirmed.stderr)
        self.assertIn("site " + HOSTNAME + " confirmed by the operator of the installation", confirmed.stdout)
        self.assertTrue(result["checked"]["verified"], str(result["checked"]))
        self.assertEqual(result["checked"]["verification"]["method"], "operator")
        self.assertEqual(result["repeated"].returncode, 0, result["repeated"].stdout + result["repeated"].stderr)
        self.assertIn("site " + HOSTNAME + " is already verified", result["repeated"].stdout)
        status, body = result["requested"]
        self.assertEqual((status, (body or {}).get("code")), (400, "METHOD_INVALID"), "the panel interface accepted the operator method")

    def test_the_confirmation_of_an_unknown_host_name_is_refused(self):
        if "agents_started" not in STATE:
            self.fail("the installation did not get as far as the site")
        result = STATE["agents_started"]
        self.assertNotIn("failed", result, str(result.get("failed")))
        absent = result["absent"]
        self.assertEqual(absent.returncode, 1, absent.stdout + absent.stderr)
        self.assertIn("no site with the host name absent." + HOSTNAME, absent.stdout + absent.stderr)
        self.assertNotIn("confirmed by the operator", absent.stdout + absent.stderr)

    def test_the_join_token_of_the_panel_and_one_command_start_agents_that_enrol_for_the_site(self):
        if "agents_started" not in STATE:
            self.fail("the installation did not get as far as the agents")
        result = STATE["agents_started"]
        self.assertNotIn("failed", result, str(result.get("failed")))
        self.assertEqual(result["without"].returncode, 1)
        self.assertIn("sh scripts/install.sh token", result["without"].stderr)
        self.assertEqual(result["stored"].returncode, 0, result["stored"].stdout + result["stored"].stderr)
        started = result["started"]
        self.assertEqual(started.returncode, 0, (started.stdout + started.stderr)[-3000:])
        for text in (result["stored"].stdout + result["stored"].stderr, started.stdout + started.stderr):
            self.assertNotIn(result["secret"], text)
        self.assertEqual(result["services"], CONTROL_SERVICES | AGENT_SERVICES)
        self.assertEqual(result["joined"], ["agent-1", "agent-2"])
        self.assertIn("ORIGIN_URL=" + ORIGIN, result["values"])
        self.assertEqual(result["edge"], 503, "the agent at the edge must answer on its published port and refuse until a policy is published")
        self.assertEqual(result["entry"], 503, "the NGINX entry must reach the agents, which refuse until a policy is published")


    def test_an_existing_nginx_sends_traffic_through_the_agents_to_a_plain_http_application(self):
        if "own_nginx" not in STATE:
            self.fail("the installation did not get as far as the operator's own NGINX")
        result = STATE["own_nginx"]
        self.assertNotIn("failed", result, str(result.get("failed")))
        self.assertEqual(result["refused"].returncode, 1, "an http application was accepted without the explicit choice")
        self.assertIn("ORIGIN_TRUST=plain", result["refused"].stderr)
        self.assertIn("ORIGIN_URL=http://app:8080", result["values"])
        self.assertIn("ORIGIN_TRUST=plain", result["values"])
        self.assertEqual(result["modes"], {"agents-ca.crt": 0o600, "client.crt": 0o600, "client.key": 0o600})
        self.assertEqual(result["apache"], ["agents-ca.crt", "client.pem"])
        self.assertEqual(result["authorities"][0], result["authorities"][1], "NGINX and Apache must receive the same agent authority")
        self.assertIn("BEGIN CERTIFICATE", result["authorities"][0])
        self.assertNotEqual(result["authorities"][0].strip(), (FOLDER / "pki" / "ca.crt").read_text(encoding="utf-8").strip(), "the exported agent authority must not be the installation root")
        self.assertEqual({name: state for name, state in result["checks"].items() if name != "syntax"}, {"fields": "pass", "site_verified": "pass", "agents_enrolled": "pass", "agents_connected": "pass", "certificate_paths": "pass"})
        self.assertIn("server_name " + HOSTNAME + ";", result["draft"])
        self.assertEqual(result["syntax"].returncode, 0, result["syntax"].stderr[-800:])
        self.assertEqual(result["allowed"][0], 200, "a valid search did not pass the own NGINX, the agents and the application: " + str(result["allowed"]) + "\n" + result["logs"])
        self.assertIn("application answered /search?q=book", result["allowed"][1])
        self.assertEqual(result["attack"][0], 403, str(result["attack"]) + "\n" + result["logs"])
        self.assertNotIn("application answered", result["attack"][1])


    def test_learning_lets_unknown_paths_pass_recorded_and_switching_it_off_refuses_them_again(self):
        if "own_nginx" not in STATE or "learning" not in STATE["own_nginx"]:
            self.fail("the installation did not get as far as the learning mode")
        result = STATE["own_nginx"]["learning"]
        self.assertEqual(result["before"][0], 403, "without learning a path without a route must be refused: " + str(result["before"]))
        self.assertEqual(result["on"], "", "learning could not be published")
        self.assertEqual(result["passed"][0], 200, "with learning on the unknown path did not reach the application: " + str(result["passed"]))
        self.assertIn("application answered /reports/monthly?year=2026", result["passed"][1])
        self.assertEqual(result["known"][0], 400, "an enforced route must still refuse in learning mode: " + str(result["known"]))
        self.assertEqual(result["recorded"][:1], [("observe", "unmatched")], "the passed request is not among the events: " + str(result.get("events_answer")))
        self.assertEqual(result["off"], "", "learning could not be switched off")
        self.assertEqual(result["after"][0], 403, "after learning was switched off the unknown path still passes: " + str(result["after"]))


class Lifecycle(unittest.TestCase):
    def test_stop_keeps_the_data_and_remove_deletes_everything(self):
        if "first" not in STATE or STATE["first"].returncode != 0:
            self.fail("the installation did not start")
        status = script("status")
        self.assertEqual(status.returncode, 0, status.stderr)
        for name in CONTROL_SERVICES:
            self.assertIn(PROJECT + "-" + name + "-1", status.stdout)
        stopped = script("stop", timeout=180)
        self.assertEqual(stopped.returncode, 0, stopped.stdout + stopped.stderr)
        self.assertEqual(labelled("container"), [])
        volumes = lib.sh(["docker", "volume", "ls", "--format", "{{.Name}}", "--filter", "label=com.docker.compose.project=" + PROJECT], timeout=30).stdout.split()
        for name in ("secrets", "pgdata"):
            self.assertIn(PROJECT + "_" + name, volumes)
        refused = script("remove", stdin="\n", timeout=60)
        self.assertEqual(refused.returncode, 1)
        self.assertEqual(len(labelled("volume")), len(volumes))
        removed = script("remove", stdin=PROJECT + "\n", timeout=180)
        self.assertEqual(removed.returncode, 0, removed.stdout + removed.stderr)
        self.assertEqual(labelled("volume"), [])
        self.assertEqual(labelled("network"), [])
        self.assertTrue(SETTINGS.is_file())


if __name__ == "__main__":
    unittest.main()

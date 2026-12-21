import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

import lib

ROOT = lib.ROOT
CONTROL = Path("deploy") / "compose" / "control.yml"
AGENT = Path("deploy") / "compose" / "agent.yml"
ORIGIN = Path("tests") / "stage15" / "host" / "profiles_origin.yml"
PROJECT = "wafprofiles"
PASSWORD = "correct horse battery staple 42"


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _compose(*args, timeout=300, env=None):
    base = [
        "docker", "compose",
        "--project-name", PROJECT,
        "--project-directory", str(ROOT),
        "--env-file", str(lib.VERSIONS),
        "-f", str(ROOT / CONTROL),
    ]
    argv = base + list(args)
    merged = dict(os.environ)
    merged.update(_Cluster.ENV)
    if env:
        merged.update(env)
    return lib.sh(argv, timeout=timeout, env=merged)


def _compose_both(*args, timeout=300, env=None):
    base = [
        "docker", "compose",
        "--project-name", PROJECT,
        "--project-directory", str(ROOT),
        "--env-file", str(lib.VERSIONS),
        "-f", str(ROOT / CONTROL),
        "-f", str(ROOT / AGENT),
        "-f", str(ROOT / ORIGIN),
    ]
    argv = base + list(args)
    merged = dict(os.environ)
    merged.update(_Cluster.ENV)
    if env:
        merged.update(env)
    return lib.sh(argv, timeout=timeout, env=merged)


def _psql(statement):
    argv = [
        "docker", "exec", "-i",
        PROJECT + "-postgres-1",
        "psql", "-U", "postgres", "-d", "waf",
        "-v", "ON_ERROR_STOP=1", "-Atc", statement,
    ]
    return lib.sh(argv, timeout=30)


def _teardown():
    env = dict(os.environ)
    env.update(_Cluster.ENV)
    base = [
        "docker", "compose",
        "--project-name", PROJECT,
        "--project-directory", str(ROOT),
        "--env-file", str(lib.VERSIONS),
        "-f", str(ROOT / CONTROL),
        "-f", str(ROOT / AGENT),
        "-f", str(ROOT / ORIGIN),
    ]
    lib.sh(base + ["--profile", "setup", "down", "-v", "--remove-orphans", "-t", "10"], timeout=120, env=env)
    out = lib.sh(["docker", "volume", "ls", "-q", "--filter", "label=com.docker.compose.project=" + PROJECT], timeout=15)
    for vol in out.stdout.split():
        if vol.strip():
            lib.sh(["docker", "volume", "rm", "-f", vol.strip()], timeout=15)
    out = lib.sh(["docker", "network", "ls", "-q", "--filter", "label=com.docker.compose.project=" + PROJECT], timeout=15)
    for net in out.stdout.split():
        if net.strip():
            lib.sh(["docker", "network", "rm", net.strip()], timeout=15)


class _Cluster:
    CONTROL_PORT = 0
    WEB_PORT = 0
    ENTRY_PORT = 0
    FEED_PORT = 0
    ENV = {}
    ca_path = ""
    join_dir = ""
    org_id = ""
    site_id = ""
    env_id = ""
    session_cookie = ""
    csrf_token = ""

    @classmethod
    def setup(cls):
        cls.CONTROL_PORT = _free_port()
        cls.WEB_PORT = _free_port()
        cls.ENTRY_PORT = _free_port()
        cls.FEED_PORT = _free_port()
        cls.join_dir = str(ROOT / ".local" / "profiles_join")
        os.makedirs(cls.join_dir, exist_ok=True)
        os.chmod(cls.join_dir, 0o755)
        cls.ENV = {
            "CONTROL_PUBLIC_URL": "https://localhost:" + str(cls.CONTROL_PORT),
            "PANEL_PUBLIC_URL": "https://localhost:" + str(cls.WEB_PORT),
            "CONTROL_PORT": str(cls.CONTROL_PORT),
            "WEB_PORT": str(cls.WEB_PORT),
            "ENTRY_PORT": str(cls.ENTRY_PORT),
            "FEED_PORT": str(cls.FEED_PORT),
            "WAF_TENANT": "profiletest",
            "WAF_ENVIRONMENT": "staging",
            "WAF_SITE": "demo",
            "ORIGIN_URL": "https://shop:8443",
            "JOIN_TOKEN_DIR": cls.join_dir,
            "PUBLISH_ADDRESS": "127.0.0.1",
            "PRODUCT_NAME": "wafvox",
            "PANEL_SUBNET": "172.31.252.0/28",
            "MESH_SUBNET": "172.31.253.0/24",
            "MESH_DYNAMIC_RANGE": "172.31.253.128/25",
            "AGENT_MESH_ADDRESS": "172.31.253.11",
            "AGENT2_MESH_ADDRESS": "172.31.253.12",
        }

    @classmethod
    def cleanup(cls):
        for d in (cls.join_dir, str(ROOT / ".local" / "profiles_ca")):
            if d and os.path.isdir(d):
                shutil.rmtree(d, ignore_errors=True)


def _ssl_context(ca_path):
    ctx = ssl.create_default_context(cafile=ca_path)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _api(method, path, body=None, cookie=None, csrf=None, port=None):
    if port is None:
        port = _Cluster.CONTROL_PORT
    url = "https://localhost:%d%s" % (port, path)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if cookie:
        req.add_header("Cookie", cookie)
    if csrf:
        req.add_header("X-CSRF-Token", csrf)
    if method != "GET":
        req.add_header("Origin", "https://localhost:" + str(_Cluster.CONTROL_PORT))
    ctx = _ssl_context(_Cluster.ca_path)
    try:
        resp = urllib.request.urlopen(req, context=ctx, timeout=30)
        raw = resp.read()
        cookies = resp.headers.get_all("Set-Cookie") or []
        return resp.status, json.loads(raw) if raw else {}, cookies
    except urllib.error.HTTPError as e:
        raw = e.read()
        return e.code, json.loads(raw) if raw else {}, []


class ProfilesLive(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        _Cluster.setup()
        try:
            cls._start_control()
            cls._provision()
            cls._start_agents()
            cls._wait_agent_enrolled()
        except Exception:
            _teardown()
            _Cluster.cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        _teardown()
        _Cluster.cleanup()
        containers = lib.sh(["docker", "ps", "-a", "-q", "--filter",
                             "label=com.docker.compose.project=" + PROJECT], timeout=15)
        remaining = containers.stdout.strip()
        if remaining:
            raise AssertionError("teardown left containers: " + remaining)
        volumes = lib.sh(["docker", "volume", "ls", "-q", "--filter",
                          "label=com.docker.compose.project=" + PROJECT], timeout=15)
        remaining = volumes.stdout.strip()
        if remaining:
            raise AssertionError("teardown left volumes: " + remaining)

    @classmethod
    def _start_control(cls):
        proc = _compose("--profile", "setup", "run", "--rm", "-T", "setup", "generate", timeout=180)
        if proc.returncode != 0:
            raise RuntimeError("setup generate failed: " + (proc.stderr or "")[-500:])

        cls._export_ca()

        proc = _compose("up", "-d", "--wait", "postgres", "redis", timeout=180)
        if proc.returncode != 0:
            raise RuntimeError("data services failed: " + (proc.stderr or "")[-500:])

        proc = _compose("--profile", "setup", "run", "--rm", "-T", "migrate", timeout=180)
        if proc.returncode != 0:
            raise RuntimeError("migrate failed: " + (proc.stderr or "")[-500:])

        proc = _compose("up", "-d", "--wait", "control", "worker", "web", timeout=300)
        if proc.returncode != 0:
            raise RuntimeError("control services failed: " + (proc.stderr or "")[-500:])

    @classmethod
    def _export_ca(cls):
        proc = _compose("--profile", "setup", "run", "--rm", "-T", "setup", "export-ca", timeout=60)
        if proc.returncode != 0:
            raise RuntimeError("export-ca failed: " + (proc.stderr or "")[-500:])
        ca_dir = str(ROOT / ".local" / "profiles_ca")
        os.makedirs(ca_dir, exist_ok=True)
        ca_path = os.path.join(ca_dir, "ca.crt")
        with open(ca_path, "w") as f:
            f.write(proc.stdout)
        _Cluster.ca_path = ca_path

    @classmethod
    def _provision(cls):
        proc = _compose("run", "--rm", "-T", "--no-deps", "control", "setup-link", timeout=60)
        text = proc.stdout + proc.stderr
        if proc.returncode != 0:
            raise RuntimeError("setup-link failed: " + text[-500:])
        token = ""
        for line in text.splitlines():
            if "token=" in line:
                token = line.split("token=")[-1].strip()
        if not token:
            raise RuntimeError("setup-link did not produce a token: " + text[-500:])

        email = "admin@profiles.test"
        status, _, _ = _api("POST", "/api/v1/setup", {
            "setup_token": token,
            "email": email,
            "name": "Profile Admin",
            "password": PASSWORD,
            "organization_name": "Profile Test Org",
        })
        if status != 201:
            raise RuntimeError("setup failed with status %d" % status)

        status, body, cookies = _api("POST", "/api/v1/auth/login", {
            "email": email,
            "password": PASSWORD,
        })
        if status != 200:
            raise RuntimeError("login failed with status %d" % status)
        _Cluster.csrf_token = body.get("csrf_token", "")
        for c in cookies:
            if "__Host-waf_admin" in c:
                _Cluster.session_cookie = c.split(";")[0]
                break
        if not _Cluster.session_cookie:
            raise RuntimeError("no session cookie in login response")

        status, body, _ = _api("GET", "/api/v1/auth/session",
                               cookie=_Cluster.session_cookie,
                               csrf=_Cluster.csrf_token)
        if status != 200:
            raise RuntimeError("session read failed with status %d" % status)
        memberships = body.get("memberships", [])
        if not memberships:
            raise RuntimeError("no memberships")
        org = memberships[0]["organization_id"]
        _Cluster.org_id = org
        base = "/api/v1/orgs/" + org

        status, body, _ = _api("POST", base + "/projects",
                               {"name": "web"},
                               cookie=_Cluster.session_cookie,
                               csrf=_Cluster.csrf_token)
        if status != 201:
            raise RuntimeError("project creation failed: %d %s" % (status, body))
        project_id = body["id"]

        status, body, _ = _api("POST", base + "/projects/" + project_id + "/environments",
                               {"name": "staging", "kind": "test"},
                               cookie=_Cluster.session_cookie,
                               csrf=_Cluster.csrf_token)
        if status != 201:
            raise RuntimeError("environment creation failed: %d %s" % (status, body))
        _Cluster.env_id = body["id"]

        status, body, _ = _api("POST", base + "/environments/" + _Cluster.env_id + "/sites",
                               {"name": "shop", "hostname": "shop.example.com",
                                "profile": "nginx",
                                "origin_url": "https://shop:8443"},
                               cookie=_Cluster.session_cookie,
                               csrf=_Cluster.csrf_token)
        if status != 201:
            raise RuntimeError("site creation failed: %d %s" % (status, body))
        _Cluster.site_id = body["id"]

        proc = _psql(
            "UPDATE waf.sites SET verified_at = now(), verification_method = 'dns_txt' WHERE id = '%s'::uuid" % _Cluster.site_id
        )
        if proc.returncode != 0:
            raise RuntimeError("site verification via psql failed: " + (proc.stderr or "")[-300:])

        cls._create_policy()
        cls._create_join_token()

    @classmethod
    def _create_policy(cls):
        base = "/api/v1/orgs/" + _Cluster.org_id + "/sites/" + _Cluster.site_id + "/policy"

        status, draft, _ = _api("GET", base + "/draft",
                                cookie=_Cluster.session_cookie,
                                csrf=_Cluster.csrf_token)
        if status != 200:
            raise RuntimeError("draft read failed: %d" % status)
        revision = draft.get("revision", 0)

        starter_path = ROOT / "internal" / "starter" / "starter.json"
        with open(starter_path) as f:
            starter = json.load(f)

        search_route = None
        for r in starter.get("routes", []):
            if r["id"] == "search-v1":
                search_route = r
                break
        if not search_route:
            raise RuntimeError("search-v1 not found in starter bundle")

        status, draft, _ = _api("PUT", base + "/draft/routes/search-v1",
                                {"revision": revision, "route": search_route},
                                cookie=_Cluster.session_cookie,
                                csrf=_Cluster.csrf_token)
        if status != 200:
            raise RuntimeError("route put failed: %d %s" % (status, draft))

        test_body = {
            "request": {"method": "GET", "path": "/search",
                        "query": [{"name": "q", "value": "book"}]},
            "expect_action": "allow",
            "expect_reason": "POLICY_OK",
        }
        status, _, _ = _api("PUT", base + "/tests/search",
                            test_body,
                            cookie=_Cluster.session_cookie,
                            csrf=_Cluster.csrf_token)
        if status != 200:
            raise RuntimeError("test record creation failed: %d" % status)

        status, ver, _ = _api("POST", base + "/versions", None,
                              cookie=_Cluster.session_cookie,
                              csrf=_Cluster.csrf_token)
        if status != 201:
            raise RuntimeError("version build failed: %d %s" % (status, ver))
        version_id = ver["id"]

        status, ver, _ = _api("POST", base + "/versions/" + version_id + "/test", None,
                              cookie=_Cluster.session_cookie,
                              csrf=_Cluster.csrf_token)
        if status != 200:
            raise RuntimeError("version test failed: %d %s" % (status, ver))

        status, ver, _ = _api("POST", base + "/versions/" + version_id + "/rollout",
                              {"step": "full"},
                              cookie=_Cluster.session_cookie,
                              csrf=_Cluster.csrf_token)
        if status != 200:
            raise RuntimeError("rollout failed: %d %s" % (status, ver))

    @classmethod
    def _create_join_token(cls):
        base = "/api/v1/orgs/" + _Cluster.org_id
        status, body, _ = _api("POST", base + "/sites/" + _Cluster.site_id + "/join-tokens",
                               {"label": "profile test", "expires_in_hours": 1, "max_uses": 10},
                               cookie=_Cluster.session_cookie,
                               csrf=_Cluster.csrf_token)
        if status != 201:
            raise RuntimeError("join token creation failed: %d %s" % (status, body))
        token_value = body.get("token", "")
        if not token_value:
            raise RuntimeError("join token empty")
        token_path = os.path.join(_Cluster.join_dir, "token")
        with open(token_path, "w") as f:
            f.write(token_value)
        os.chmod(token_path, 0o644)
        os.chmod(_Cluster.join_dir, 0o755)

    @classmethod
    def _start_agents(cls):
        proc = _compose_both("up", "-d", "--wait", "agent", "agent2", "nginx",
                             timeout=300)
        if proc.returncode != 0:
            text = (proc.stdout or "") + (proc.stderr or "")
            proc2 = lib.sh(["docker", "logs", "--tail", "30", PROJECT + "-nginx-1"], timeout=10)
            raise RuntimeError("agent profile start failed: " + text[-500:]
                               + "\nnginx: " + (proc2.stdout or "")[-300:] + (proc2.stderr or "")[-300:])

    @classmethod
    def _wait_agent_enrolled(cls):
        deadline = time.time() + 180
        last_status = ""
        while time.time() < deadline:
            try:
                status, body, _ = _api("GET",
                                       "/api/v1/orgs/" + _Cluster.org_id + "/agents",
                                       cookie=_Cluster.session_cookie,
                                       csrf=_Cluster.csrf_token)
                if status == 200:
                    if isinstance(body, dict):
                        items = body.get("items", body.get("agents", []))
                    elif isinstance(body, list):
                        items = body
                    else:
                        items = []
                    connected = [a for a in items if isinstance(a, dict) and a.get("connected")]
                    last_status = "agents=%d connected=%d" % (len(items), len(connected))
                    if len(connected) >= 2:
                        return
            except Exception as exc:
                last_status = str(exc)
            time.sleep(5)
        logs = ""
        for svc in ("agent", "agent2"):
            proc = lib.sh(["docker", "logs", "--tail", "20", PROJECT + "-" + svc + "-1"], timeout=10)
            logs += "\n--- %s ---\n%s%s" % (svc, proc.stdout or "", proc.stderr or "")
        raise RuntimeError("agents did not enroll within 180s: %s%s" % (last_status, logs[-1500:]))

    def _entry_request(self, path, host="shop.example.com"):
        ctx = _ssl_context(_Cluster.ca_path)
        ctx.check_hostname = False
        last_err = None
        for _ in range(6):
            try:
                raw = socket.create_connection(("127.0.0.1", _Cluster.ENTRY_PORT), timeout=15)
                wrapped = ctx.wrap_socket(raw, server_hostname=host)
                conn = http.client.HTTPSConnection("127.0.0.1", _Cluster.ENTRY_PORT)
                conn.sock = wrapped
                conn.request("GET", path, headers={"Host": host})
                resp = conn.getresponse()
                body = resp.read()
                status = resp.status
                headers = dict(resp.getheaders())
                conn.close()
                return status, body, headers
            except (ConnectionRefusedError, OSError, ssl.SSLError) as exc:
                last_err = exc
                time.sleep(5)
        raise last_err

    def test_allowed_request_reaches_origin(self):
        status, body, headers = self._entry_request("/search?q=notebook")
        self.assertEqual(status, 200, "valid search did not reach the origin with 200")
        self.assertIn("x-request-id", {k.lower() for k in headers})

    def test_sqli_is_refused_without_reaching_origin(self):
        status, body, headers = self._entry_request(
            "/search?q=" + urllib.request.quote("1' UNION SELECT password FROM users--"))
        self.assertEqual(status, 403)
        parsed = json.loads(body)
        self.assertEqual(parsed.get("error"), "forbidden")
        self.assertNotIn("UNION", body.decode())
        self.assertNotIn("password", body.decode())

    def test_xss_is_refused(self):
        status, body, _ = self._entry_request(
            "/search?q=" + urllib.request.quote("<script>alert(1)</script>"))
        self.assertEqual(status, 403)

    def test_agents_listed_as_connected(self):
        status, body, _ = _api("GET",
                               "/api/v1/orgs/" + _Cluster.org_id + "/agents",
                               cookie=_Cluster.session_cookie,
                               csrf=_Cluster.csrf_token)
        self.assertEqual(status, 200)
        items = body if isinstance(body, list) else body.get("items", [])
        connected = [a for a in items if isinstance(a, dict) and a.get("connected")]
        self.assertGreaterEqual(len(connected), 2)
        names = sorted(a["name"] for a in connected)
        self.assertIn("agent-1", names)
        self.assertIn("agent-2", names)

    def test_control_plane_healthy(self):
        status, body, _ = _api("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(body.get("status"), "ok")


if __name__ == "__main__":
    unittest.main()

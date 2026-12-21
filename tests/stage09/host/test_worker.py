import re
import sys
import unittest

import lib

sys.path.insert(0, str(lib.ROOT / "tests" / "stage01" / "host"))

import stack

ROOT = lib.ROOT
WORKERS = ("worker", "labworker", "labworker2")
PROVIDERS = (
    "cloudflare",
    "aws_waf",
    "google_cloud_armor",
    "azure_front_door",
    "fastly_edge_acl",
    "akamai_client_lists",
    "oci_waf",
    "tencent_edgeone",
    "nginx_plus",
    "haproxy",
    "crowdsec",
    "fortigate",
    "panos",
    "custom_feed",
    "custom_rest",
    "custom_webhook",
)


def by_service():
    return {stack.service_of(c): c for c in stack.containers()}


def environment(container):
    return dict(pair.split("=", 1) for pair in container["Config"]["Env"] or [])


def mounts(container):
    return {m.get("Name") or m.get("Source"): m for m in container.get("Mounts") or []}


class Worker(unittest.TestCase):
    def test_workers_run_as_separate_hardened_processes(self):
        services = by_service()
        for name in WORKERS:
            self.assertIn(name, services, name)
            container = services[name]
            host = container["HostConfig"]
            self.assertTrue(host["ReadonlyRootfs"], name)
            self.assertEqual(host["CapDrop"], ["ALL"], name)
            self.assertFalse(host.get("CapAdd"), name)
            self.assertIn("no-new-privileges:true", host["SecurityOpt"], name)
            self.assertFalse(host["Privileged"], name)
            self.assertEqual(container["State"]["Health"]["Status"], "healthy", name)
            self.assertRegex(container["Config"]["User"], r"^(65532|nonroot)", name)
            self.assertNotEqual(container["Id"], services["agent"]["Id"])
            self.assertNotEqual(container["Id"], services["control"]["Id"])

    def test_live_writes_are_off_unless_the_operator_enables_them(self):
        services = by_service()
        self.assertEqual(environment(services["worker"]).get("WORKER_LIVE_WRITES"), "0")
        logs = lib.sh(["docker", "logs", services["worker"]["Id"]]).stdout
        self.assertIn("live writes off", logs)
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("WORKER_LIVE_WRITES: ${WORKER_LIVE_WRITES:-0}", compose)
        self.assertEqual(environment(services["labworker"]).get("WORKER_LIVE_WRITES"), "1")

    def test_only_workers_can_read_the_credential_vault(self):
        services = by_service()
        vault_volumes = set()
        for name in WORKERS:
            names = [key for key in mounts(services[name]) if key and re.search(r"(workervault|simshare)$", key)]
            self.assertGreaterEqual(len(names), 1, name)
            vault_volumes.update(names)
        for name, container in services.items():
            if name in WORKERS or name == "wafsim":
                continue
            for key in mounts(container):
                self.assertNotIn(key, vault_volumes, name + " mounts the worker vault")
        for name in ("labworker", "labworker2"):
            mode = [m for key, m in mounts(services[name]).items() if key and key.endswith("simshare")][0]
            self.assertFalse(mode["RW"], name)

    def test_workers_cannot_be_reached_from_the_browser_side(self):
        services = by_service()
        control_networks = set(services["control"]["NetworkSettings"]["Networks"])
        web_networks = set(services["web"]["NetworkSettings"]["Networks"])
        for name in WORKERS:
            networks = set(services[name]["NetworkSettings"]["Networks"])
            self.assertFalse(networks & web_networks, name + " shares a network with the panel")
            self.assertFalse(networks & control_networks, name + " shares a network with the control plane")
            self.assertTrue(any(key.endswith("_state") for key in networks), name)
        bindings = services["worker"]["HostConfig"]["PortBindings"] or {}
        self.assertEqual(list(bindings), ["8447/tcp"])
        self.assertEqual([item["HostIp"] for item in bindings["8447/tcp"]], ["127.0.0.1"])
        for name in ("labworker", "labworker2"):
            self.assertFalse(services[name]["HostConfig"]["PortBindings"], name)

    def test_worker_egress_is_limited_to_an_explicit_allow_list(self):
        services = by_service()
        self.assertEqual(environment(services["worker"]).get("WORKER_EGRESS_ALLOW"), "")
        lab = environment(services["labworker"])
        self.assertEqual(lab.get("WORKER_EGRESS_ALLOW"), "wafsim.test:8443")
        self.assertRegex(lab.get("WORKER_ALLOW_PRIVATE", ""), r"^\d+\.\d+\.\d+\.\d+/\d+$")
        self.assertNotIn("WORKER_ALLOW_PRIVATE", environment(services["worker"]))

    def test_worker_binary_links_every_catalogue_provider(self):
        proc = lib.compose("run", "--rm", "-T", "--no-deps", "worker", "providers", timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        self.assertEqual(sorted(proc.stdout.split()), sorted(PROVIDERS))

    def test_provider_documents_record_the_verification_level(self):
        for provider in PROVIDERS:
            text = (ROOT / "docs" / "providers" / (provider + ".md")).read_text(encoding="utf-8")
            self.assertEqual(text.count("Status: local contract passed"), 1, provider)
            self.assertNotIn("Status: verified in customer environment", text, provider)
            self.assertRegex(text, r"https://", provider)


class Panel(unittest.TestCase):
    def test_panel_serves_integration_pages_behind_sign_in(self):
        port = stack.settings().get("WEB_PORT") or "8442"
        ca = str(ROOT / ".local" / "pki" / "ca.crt")
        for path in ("/panel/integrations/firewalls", "/panel/restrictions"):
            proc = lib.sh(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code} %{redirect_url}", "--cacert", ca, "https://localhost:" + port + path])
            self.assertEqual(proc.returncode, 0, proc.stderr[-300:])
            self.assertRegex(proc.stdout, r"^307 https://localhost:" + port + r"/login\?next=", path)
        login = lib.sh(["curl", "-sS", "-D", "-", "-o", "/dev/null", "--cacert", ca, "https://localhost:" + port + "/login"])
        self.assertRegex(login.stdout, r"HTTP/[0-9.]+ 200")
        self.assertRegex(login.stdout.lower(), r"content-security-policy: ")
        for path in ("/agent/v1/commands/sync", "/internal/v1/waf/actions", "/__test/waf/reset"):
            proc = lib.sh(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--cacert", ca, "-X", "POST", "https://localhost:" + port + path])
            self.assertIn(proc.stdout, ("404", "405"), path)

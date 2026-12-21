import re
import sys
import unittest

import lib

sys.path.insert(0, str(lib.ROOT / "tests" / "stage01" / "host"))

import stack

ROOT = lib.ROOT
AGENTS = ("agent", "agent2", "labagent")


def container(service):
    found = [c for c in stack.containers() if stack.service_of(c) == service]
    if len(found) != 1:
        raise RuntimeError("INFRA-ERROR " + service + " container not found")
    return found[0]


def state_volume(service):
    mounts = [m for m in container(service)["Mounts"] if m["Destination"] == "/var/lib/waf-agent"]
    if len(mounts) != 1 or mounts[0].get("Type") != "volume":
        raise RuntimeError("INFRA-ERROR " + service + " has no state volume")
    return mounts[0]["Name"]


def held(service, command):
    proc = lib.compose("run", "--rm", "-T", "--no-deps", "--user", "65532:65532", "-v", state_volume(service) + ":/held:ro", "tester", "sh", "-c", command, timeout=300)
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR quarantine of " + service + " could not be inspected " + proc.stderr[-300:])
    return proc.stdout.strip().splitlines()[-1]


class EntryLimits(unittest.TestCase):
    def test_nginx_accepts_large_bodies_only_on_the_upload_path(self):
        main = (ROOT / "deploy/nginx/nginx.conf").read_text(encoding="utf-8")
        site = (ROOT / "deploy/nginx/conf.d/waf.conf").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"client_max_body_size\s+(\S+);", main), ["1m"])
        self.assertEqual(re.findall(r"client_max_body_size\s+(\S+);", site), ["17m"])
        block = re.search(r"location = /images \{(.*?)\}", site, re.S)
        self.assertIsNotNone(block)
        self.assertIn("client_max_body_size 17m;", block.group(1))
        self.assertIn("proxy_pass https://waf_agents;", block.group(1))
        self.assertNotIn("proxy_intercept_errors on", site)

    def test_apache_accepts_large_bodies_only_on_the_upload_path(self):
        conf = (ROOT / "deploy/apache/httpd.conf").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"^LimitRequestBody (\d+)$", conf, re.M), ["1048576"])
        block = re.search(r'<Location "/images">(.*?)</Location>', conf, re.S)
        self.assertIsNotNone(block)
        self.assertEqual(re.findall(r"LimitRequestBody (\d+)", block.group(1)), ["17825792"])
        self.assertIn("%{REQUEST_URI} != '/images' && %{HTTP:Content-Length} -gt 1048576", conf)
        self.assertIn("%{REQUEST_URI} == '/images' && %{HTTP:Content-Length} -gt 17825792", conf)
        self.assertIn("ProxyErrorOverride Off", conf)


class ImageWorker(unittest.TestCase):
    def test_shipped_agent_contains_the_image_worker_and_it_refuses_an_empty_request(self):
        for service in AGENTS:
            proc = lib.compose("exec", "-T", service, "/app/agent", "imagework", timeout=120)
            self.assertEqual(proc.returncode, 3, service + " " + (proc.stdout + proc.stderr)[-200:])
            self.assertEqual(proc.stdout.strip(), "", service)

    def test_agents_do_not_receive_upload_settings_that_weaken_the_defaults(self):
        for service in ("agent", "agent2"):
            env = dict(pair.split("=", 1) for pair in container(service)["Config"]["Env"] or [])
            self.assertNotIn("AGENT_UPLOADS", env, service)
            self.assertNotIn("AGENT_QUARANTINE_DIR", env, service)
            self.assertNotIn("AGENT_IMAGE_TIMEOUT", env, service)


class Quarantine(unittest.TestCase):
    def test_quarantine_directory_is_private_to_the_agent_user(self):
        for service in AGENTS:
            self.assertEqual(held(service, "stat -c '%a %u %g' /held/quarantine"), "700 65532 65532", service)

    def test_each_agent_keeps_its_own_quarantine(self):
        names = {state_volume(service) for service in AGENTS}
        self.assertEqual(len(names), len(AGENTS))


if __name__ == "__main__":
    unittest.main()

import json
import re
import sys
import unittest

import lib

sys.path.insert(0, str(lib.ROOT / "tests" / "stage01" / "host"))

import stack

ROOT = lib.ROOT
TABLES = ("connectors", "connector_versions", "agent_commands", "restriction_previews", "managed_restrictions", "audit_log")
DUMP = """
local out = {}
for _, pattern in ipairs(ARGV) do
  local cursor = '0'
  repeat
    local page = redis.call('SCAN', cursor, 'MATCH', pattern, 'COUNT', 1000)
    cursor = page[1]
    for _, key in ipairs(page[2]) do
      out[#out + 1] = key
      local kind = redis.call('TYPE', key).ok
      if kind == 'string' then
        out[#out + 1] = redis.call('GET', key)
      elseif kind == 'hash' then
        for _, value in ipairs(redis.call('HGETALL', key)) do out[#out + 1] = value end
      elseif kind == 'list' then
        for _, value in ipairs(redis.call('LRANGE', key, 0, -1)) do out[#out + 1] = value end
      elseif kind == 'set' then
        for _, value in ipairs(redis.call('SMEMBERS', key)) do out[#out + 1] = value end
      elseif kind == 'zset' then
        for _, value in ipairs(redis.call('ZRANGE', key, 0, -1)) do out[#out + 1] = value end
      end
    end
  until cursor == '0'
end
return table.concat(out, '\\n')
"""


def service(name):
    found = [c for c in stack.containers() if stack.service_of(c) == name]
    if len(found) != 1:
        raise RuntimeError("INFRA-ERROR " + name + " container not found")
    return found[0]


def vault_secrets():
    proc = lib.compose("exec", "-T", "wafsim", "sh", "-c", "for f in /sim/vault/*; do cat \"$f\"; printf '\\n'; done")
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError("INFRA-ERROR simulator vault could not be read " + proc.stderr[-300:])
    words = set()
    for word in re.split(r"[^A-Za-z0-9+/=_.-]+", proc.stdout):
        if len(word) >= 24 and not word.startswith("agent://") and not word.startswith("https://"):
            words.add(word)
    if len(words) < 10:
        raise RuntimeError("INFRA-ERROR simulator vault holds too few secrets to check")
    return words


class Secrets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.secrets = vault_secrets()

    def leaked(self, text):
        return sorted(word[:6] + "..." for word in self.secrets if word in text)

    def test_logs_outside_the_simulator_hold_no_provider_credential(self):
        checked = 0
        for container in stack.containers():
            name = stack.service_of(container)
            if name == "wafsim":
                continue
            proc = lib.sh(["docker", "logs", container["Id"]])
            self.assertEqual(self.leaked(proc.stdout + proc.stderr), [], name)
            checked += 1
        self.assertGreaterEqual(checked, 12)

    def test_control_database_holds_references_only(self):
        rows = 0
        for table in TABLES:
            proc = stack.psql("SELECT row_to_json(t)::text FROM waf." + table + " t")
            self.assertEqual(proc.returncode, 0, table + " " + proc.stderr[-300:])
            self.assertEqual(self.leaked(proc.stdout), [], table)
            rows += len(proc.stdout.splitlines())
        self.assertGreater(rows, 10)
        proc = stack.psql("SELECT count(*) FROM waf.connector_versions WHERE settings::text LIKE '%agent://secret/%'")
        self.assertGreater(int(proc.stdout.strip() or "0"), 0)

    def test_shared_state_store_holds_no_provider_credential(self):
        script = "valkey-cli --no-auth-warning -a \"$(sed -n 's/^requirepass //p' /run/secrets/waf/auth.conf)\" EVAL \"$1\" 0 'wc:*' 'wq:*' 'wf:*' 'enf:*' 'dec:*'"
        proc = lib.compose("exec", "-T", "redis", "sh", "-c", script, "dump", DUMP)
        self.assertEqual(proc.returncode, 0, proc.stderr[-300:])
        self.assertNotIn("ERR", proc.stdout[:200])
        self.assertEqual(self.leaked(proc.stdout), [])

    def test_container_environments_hold_no_provider_credential(self):
        for container in stack.containers():
            name = stack.service_of(container)
            text = json.dumps(container["Config"].get("Env") or []) + json.dumps(container["Config"].get("Cmd") or [])
            self.assertEqual(self.leaked(text), [], name)

    def test_agent_and_control_containers_cannot_read_the_vault(self):
        for name in ("control", "agent", "agent2", "labagent", "web"):
            container = service(name)
            names = [m.get("Name") or "" for m in container.get("Mounts") or []]
            self.assertFalse([n for n in names if n.endswith("simshare") or n.endswith("workervault")], name)

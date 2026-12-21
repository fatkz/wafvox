import concurrent.futures
import http.client
import json
import os
import ssl
import sys
import threading
import time
import unittest

import lib

sys.path.insert(0, str(lib.ROOT / "tests" / "stage01" / "host"))

import stack

ROOT = lib.ROOT
AUTHORITY = ROOT / ".local" / "pki" / "ca.crt"
REPORT = ROOT / "reports" / "resilience" / "stage15.json"
RATE = 40
SECONDS = 34


def port(name, default):
    return int(os.environ.get(name) or stack.settings().get(name) or default)


def probe(*command):
    proc = lib.compose("run", "--rm", "-T", "tester", "go", "run", "./tests/cmd/probe", *command, timeout=300)
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR probe " + " ".join(command) + " failed " + proc.stderr[-300:])
    return json.loads(proc.stdout[proc.stdout.find("{") :])


def container(service):
    found = [c for c in stack.containers() if stack.service_of(c) == service]
    if len(found) != 1:
        raise RuntimeError("INFRA-ERROR " + service + " container not found")
    return found[0]


def bring_up(*services):
    started = lib.compose("up", "-d", "--wait", *services, timeout=300)
    if started.returncode != 0:
        raise RuntimeError("INFRA-ERROR could not start " + ",".join(services) + " " + started.stderr[-300:])


def scalar(statement):
    proc = stack.psql(statement)
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR database could not be read " + proc.stderr[-300:])
    return proc.stdout.strip()


def settled(statement):
    seen = int(scalar(statement))
    deadline = time.time() + 300
    while time.time() < deadline:
        time.sleep(60 - time.time() % 60 + 15)
        pending = sum(int(agent.get("spool_pending_minutes", 0)) for agent in probe("agents")["agents"])
        now = int(scalar(statement))
        if pending == 0 and now == seen:
            return now
        seen = now
    raise RuntimeError("INFRA-ERROR the usage ledger did not come to rest before the outage")


def record(name, values):
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    data = {}
    if REPORT.is_file():
        data = json.loads(REPORT.read_text(encoding="utf-8"))
    data[name] = values
    REPORT.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


class Load:
    def __init__(self, target, rate=RATE, seconds=SECONDS):
        self.target, self.rate, self.seconds = target, rate, seconds
        self.context = ssl.create_default_context(cafile=str(AUTHORITY))
        self.rows = []
        self.lock = threading.Lock()
        self.started = None
        self.thread = threading.Thread(target=self.run, daemon=True)

    def one(self, index, due):
        refuse = index % 10 == 9
        path = "/search?q=pen&page=0" if refuse else "/search?q=pen&page=%d" % (1 + index % 90)
        status = None
        connection = http.client.HTTPSConnection("localhost", self.target, context=self.context, timeout=10)
        try:
            connection.request("GET", path, headers={"Host": "localhost", "Connection": "close"})
            response = connection.getresponse()
            response.read()
            status = response.status
        except (OSError, http.client.HTTPException):
            status = None
        finally:
            connection.close()
        with self.lock:
            self.rows.append((due - self.started, status, 400 if refuse else 200, time.monotonic() - due))

    def run(self):
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=160)
        self.started = time.monotonic()
        for index in range(self.rate * self.seconds):
            due = self.started + index / self.rate
            wait = due - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            pool.submit(self.one, index, due)
        pool.shutdown(wait=True)

    def start(self):
        self.thread.start()
        while self.started is None:
            time.sleep(0.01)
        return self

    def at(self, second):
        wait = self.started + second - time.monotonic()
        if wait > 0:
            time.sleep(wait)

    def finish(self):
        self.thread.join(timeout=self.seconds + 120)
        if self.thread.is_alive():
            raise RuntimeError("INFRA-ERROR load did not finish")
        rows = sorted(self.rows)
        failed = [row for row in rows if row[1] is None or row[1] >= 500]
        wrong = [row for row in rows if row[1] is not None and row[1] < 500 and row[1] != row[2]]
        good = [row for row in rows if row[1] == row[2]]
        longest, first, previous = 0.0, None, None
        for row in failed:
            if previous is None or row[0] - previous > 1.0:
                first = row[0]
            previous = row[0]
            longest = max(longest, previous - first + 1.0 / self.rate)
        delays = sorted(row[3] for row in good)

        def quantile(share):
            if not delays:
                return None
            return round(delays[min(len(delays) - 1, int(len(delays) * share))] * 1000, 1)

        return {
            "sent": len(rows),
            "planned": self.rate * self.seconds,
            "rate_per_second": self.rate,
            "correct": len(good),
            "forwarded_expected": len([row for row in good if row[2] == 200]),
            "wrong_decisions": len(wrong),
            "failed": len(failed),
            "failed_statuses": sorted({str(row[1]) for row in failed}),
            "failure_seconds": sorted({int(row[0]) for row in failed}),
            "longest_failure_window_seconds": round(longest, 2),
            "latency_ms": {"p50": quantile(0.5), "p99": quantile(0.99), "max": quantile(1.0)},
        }


class AgentLoss(unittest.TestCase):
    def setUp(self):
        bring_up("agent", "agent2", "nginx", "redis", "control")
        self.front = port("NGINX_PORT", 9444)

    def tearDown(self):
        bring_up("agent", "agent2", "nginx", "redis", "control")

    def test_graceful_stop_of_one_agent_under_traffic_loses_no_request(self):
        probe("reset")
        load = Load(self.front).start()
        load.at(6)
        stopped = lib.compose("stop", "-t", "25", "agent", timeout=120)
        self.assertEqual(stopped.returncode, 0, stopped.stderr[-300:])
        down_for = time.monotonic()
        load.at(15)
        bring_up("agent")
        down_for = round(time.monotonic() - down_for, 1)
        result = load.finish()
        origin = probe("counter")["total"]
        agents = probe("agents")["agents"]
        result.update({"origin_requests": origin, "agent_down_seconds": down_for, "agents_after": agents})
        record("graceful_stop", result)
        self.assertEqual(result["sent"], result["planned"])
        self.assertEqual(result["wrong_decisions"], 0, result)
        self.assertEqual(result["failed"], 0, result)
        self.assertEqual(origin, result["forwarded_expected"], result)
        self.assertTrue(all(agent["reachable"] for agent in agents), agents)
        self.assertGreater(min(agent.get("served", 0) for agent in agents), 0, agents)

    def test_rolling_restart_of_every_agent_under_traffic_loses_no_request(self):
        probe("reset")
        load = Load(self.front, seconds=46).start()
        turns = []
        for second, service in ((5, "agent"), (24, "agent2")):
            load.at(second)
            began = time.monotonic()
            stopped = lib.compose("stop", "-t", "25", service, timeout=120)
            self.assertEqual(stopped.returncode, 0, stopped.stderr[-300:])
            bring_up(service)
            turns.append({"service": service, "seconds": round(time.monotonic() - began, 1)})
        result = load.finish()
        origin = probe("counter")["total"]
        result.update({"origin_requests": origin, "turns": turns})
        record("rolling_restart", result)
        self.assertEqual(result["wrong_decisions"], 0, result)
        self.assertEqual(result["failed"], 0, result)
        self.assertEqual(origin, result["forwarded_expected"], result)

    def test_hard_kill_of_one_agent_is_bounded_and_the_loss_is_visible(self):
        gaps_before = int(scalar("SELECT count(*) FROM waf.usage_gaps WHERE closed_at IS NULL"))
        probe("reset")
        load = Load(self.front).start()
        load.at(6)
        killed = lib.sh(["docker", "kill", "--signal", "KILL", container("agent2")["Id"]], timeout=60)
        self.assertEqual(killed.returncode, 0, killed.stderr[-300:])
        load.at(14)
        bring_up("agent2")
        result = load.finish()
        origin = probe("counter")["total"]
        result.update({"origin_requests": origin, "origin_extra": origin - result["forwarded_expected"]})
        deadline = time.time() + 150
        unclean, gaps_after = 0, gaps_before
        while time.time() < deadline:
            agents = probe("agents")["agents"]
            unclean = max(int(agent.get("unclean_starts", 0)) for agent in agents)
            gaps_after = int(scalar("SELECT count(*) FROM waf.usage_gaps WHERE closed_at IS NULL"))
            if unclean >= 1 and gaps_after > gaps_before:
                break
            call = http.client.HTTPSConnection("localhost", self.front, context=ssl.create_default_context(cafile=str(AUTHORITY)), timeout=10)
            try:
                call.request("GET", "/search?q=pen", headers={"Host": "localhost", "Connection": "close"})
                call.getresponse().read()
            except (OSError, http.client.HTTPException):
                pass
            finally:
                call.close()
            time.sleep(3)
        result.update({"unclean_starts": unclean, "open_gaps_before": gaps_before, "open_gaps_after": gaps_after})
        record("hard_kill", result)
        self.assertEqual(result["wrong_decisions"], 0, result)
        self.assertLessEqual(result["failed"], RATE, result)
        self.assertLessEqual(result["longest_failure_window_seconds"], 4.0, result)
        self.assertGreaterEqual(result["origin_extra"], -result["failed"], result)
        self.assertLessEqual(result["origin_extra"], RATE, result)
        self.assertGreaterEqual(unclean, 1, "the restarted agent did not report an unclean stop")
        self.assertGreater(gaps_after, gaps_before, "the lost minute is not visible as an open gap in the ledger")


class Outages(unittest.TestCase):
    def setUp(self):
        bring_up("agent", "agent2", "nginx", "redis", "control")
        self.front = port("NGINX_PORT", 9444)

    def tearDown(self):
        bring_up("redis", "control")
        bring_up("agent", "agent2", "nginx")

    def call(self, path):
        connection = http.client.HTTPSConnection("localhost", self.front, context=ssl.create_default_context(cafile=str(AUTHORITY)), timeout=15)
        try:
            connection.request("GET", path, headers={"Host": "localhost", "Connection": "close"})
            response = connection.getresponse()
            response.read()
            return response.status
        finally:
            connection.close()

    def test_agent_that_is_not_ready_receives_no_traffic_and_state_store_outage_keeps_protection(self):
        stopped = lib.compose("stop", "redis", timeout=120)
        self.assertEqual(stopped.returncode, 0, stopped.stderr[-300:])
        restarted = lib.compose("restart", "-t", "20", "agent2", timeout=180)
        self.assertEqual(restarted.returncode, 0, restarted.stderr[-300:])
        time.sleep(6)
        before = {agent["admin"]: agent for agent in probe("agents")["agents"]}
        waiting = [agent for agent in before.values() if agent.get("reachable") and agent.get("state_store_loaded") == 0]
        self.assertEqual(len(waiting), 1, before)
        statuses = {"allowed": [], "refused_shape": [], "refused_attack": []}
        for index in range(60):
            statuses["allowed"].append(self.call("/search?q=pen&page=%d" % (1 + index % 50)))
        for _ in range(6):
            statuses["refused_shape"].append(self.call("/search?q=pen&page=0"))
        statuses["refused_attack"].append(self.call("/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"))
        after = {agent["admin"]: agent for agent in probe("agents")["agents"]}
        admin = waiting[0]["admin"]
        result = {
            "allowed": sorted(set(statuses["allowed"])),
            "refused_shape": sorted(set(statuses["refused_shape"])),
            "refused_attack": statuses["refused_attack"],
            "served_by_waiting_agent": after[admin].get("served", 0) - before[admin].get("served", 0),
            "waiting_agent_ready": after[admin].get("state_store_loaded"),
        }
        bring_up("redis")
        deadline = time.time() + 60
        loaded = 0
        while time.time() < deadline and loaded != 1:
            time.sleep(2)
            current = {agent["admin"]: agent for agent in probe("agents")["agents"]}
            loaded = current[admin].get("state_store_loaded", 0)
        result["seconds_until_ready_after_store_returned"] = round(60 - (deadline - time.time()), 1)
        bring_up("agent2")
        spread = probe("spread", "https://nginx:8443/search?q=pen")
        result["spread_after_recovery"] = spread["deltas"]
        record("state_store_outage", result)
        self.assertEqual(result["allowed"], [200], result)
        self.assertEqual(result["refused_shape"], [400], result)
        self.assertEqual(result["refused_attack"], [403], result)
        self.assertEqual(result["served_by_waiting_agent"], 0, result)
        self.assertEqual(result["waiting_agent_ready"], 0, result)
        self.assertEqual(loaded, 1, "the waiting agent did not become ready after the state store returned")
        self.assertTrue(all(delta > 0 for delta in spread["deltas"]), spread)

    def test_control_plane_outage_costs_no_request_and_counts_arrive_afterwards(self):
        org = scalar("SELECT org_id::text FROM waf.agents WHERE status = 'active' ORDER BY enrolled_at LIMIT 1")
        self.assertTrue(org)
        total = "SELECT coalesce(sum(allowed + observed + blocked_validation + blocked_security + blocked_policy + blocked_restriction + unavailable), 0) FROM waf.usage_site_minutes WHERE org_id = '" + org + "'"
        settled(total)
        stopped = lib.compose("stop", "-t", "20", "control", "web", timeout=180)
        self.assertEqual(stopped.returncode, 0, stopped.stderr[-300:])
        before = int(scalar(total))
        probe("reset")
        load = Load(self.front, rate=20, seconds=75).start()
        result = load.finish()
        origin = probe("counter")["total"]
        down = int(scalar(total))
        started = time.monotonic()
        bring_up("control", "web")
        deadline = time.time() + 180
        arrived = down
        while time.time() < deadline and arrived - before < result["sent"]:
            time.sleep(3)
            arrived = int(scalar(total))
        result.update({
            "origin_requests": origin,
            "ledger_before": before,
            "ledger_during_outage": down,
            "ledger_after": arrived,
            "ledger_added": arrived - before,
            "seconds_until_ledger_complete": round(time.monotonic() - started, 1),
            "open_gaps": int(scalar("SELECT count(*) FROM waf.usage_gaps WHERE closed_at IS NULL AND org_id = '" + org + "' AND opened_at > now() - interval '5 minutes'")),
        })
        record("control_plane_outage", result)
        self.assertEqual(result["wrong_decisions"], 0, result)
        self.assertEqual(result["failed"], 0, result)
        self.assertEqual(origin, result["forwarded_expected"], result)
        self.assertEqual(down, before, "the ledger changed while the control plane was stopped")
        self.assertEqual(result["ledger_added"], result["sent"], result)
        self.assertEqual(result["open_gaps"], 0, result)

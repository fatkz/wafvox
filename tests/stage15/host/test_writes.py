import concurrent.futures
import http.client
import json
import os
import ssl
import sys
import threading
import time
import unittest
import uuid

import lib

sys.path.insert(0, str(lib.ROOT / "tests" / "stage01" / "host"))

import stack

ROOT = lib.ROOT
AUTHORITY = ROOT / ".local" / "pki" / "ca.crt"
REPORT = ROOT / "reports" / "resilience" / "stage15.json"
RATE = 20
SECONDS = 36


def port(name, default):
    return int(os.environ.get(name) or stack.settings().get(name) or default)


def probe(*command):
    proc = lib.compose("run", "--rm", "-T", "tester", "go", "run", "./tests/cmd/probe", *command, timeout=300)
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR probe " + " ".join(command) + " failed " + proc.stderr[-300:])
    return json.loads(proc.stdout[proc.stdout.find("{"):])


def bring_up(*services):
    started = lib.compose("up", "-d", "--wait", *services, timeout=300)
    if started.returncode != 0:
        raise RuntimeError("INFRA-ERROR could not start " + ",".join(services) + " " + started.stderr[-300:])


def container(service):
    found = [c for c in stack.containers() if stack.service_of(c) == service]
    if len(found) != 1:
        raise RuntimeError("INFRA-ERROR " + service + " container not found")
    return found[0]


def shop_writes():
    return probe("writes")


def record(name, values):
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    data = {}
    if REPORT.is_file():
        data = json.loads(REPORT.read_text(encoding="utf-8"))
    data[name] = values
    REPORT.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


class WriteLoad:
    def __init__(self, target, rate=RATE, seconds=SECONDS):
        self.target = target
        self.rate = rate
        self.seconds = seconds
        self.context = ssl.create_default_context(cafile=str(AUTHORITY))
        self.rows = []
        self.lock = threading.Lock()
        self.started = None
        self.thread = threading.Thread(target=self.run, daemon=True)

    def one(self, index, due, write_id):
        status = None
        body = json.dumps({"write_id": write_id}).encode()
        conn = http.client.HTTPSConnection("localhost", self.target, context=self.context, timeout=10)
        try:
            conn.request("POST", "/writes", body=body, headers={"Host": "localhost", "Content-Type": "application/json", "Connection": "close"})
            resp = conn.getresponse()
            resp.read()
            status = resp.status
        except (OSError, http.client.HTTPException):
            status = None
        finally:
            conn.close()
        with self.lock:
            self.rows.append((due - self.started, status, write_id, time.monotonic() - due))

    def run(self):
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=80)
        self.started = time.monotonic()
        for index in range(self.rate * self.seconds):
            due = self.started + index / self.rate
            wait = due - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            write_id = "w-%06d-%s" % (index, uuid.uuid4().hex[:8])
            pool.submit(self.one, index, due, write_id)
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
            raise RuntimeError("INFRA-ERROR write load did not finish")
        rows = sorted(self.rows)
        accepted = {}
        failed_503 = 0
        failed_other = 0
        for row in rows:
            _, status, write_id, _ = row
            if status == 202:
                accepted[write_id] = accepted.get(write_id, 0) + 1
            elif status == 503:
                failed_503 += 1
            else:
                failed_other += 1

        longest_fail = 0.0
        first_fail = None
        prev_fail = None
        for row in rows:
            if row[1] is None or row[1] >= 500:
                if prev_fail is None or row[0] - prev_fail > 1.0:
                    first_fail = row[0]
                prev_fail = row[0]
                longest_fail = max(longest_fail, prev_fail - first_fail + 1.0 / self.rate)

        return {
            "sent": len(rows),
            "planned": self.rate * self.seconds,
            "accepted": accepted,
            "accepted_count": len(accepted),
            "failed_503": failed_503,
            "failed_other": failed_other,
            "longest_failure_window_seconds": round(longest_fail, 2),
        }


class WriteOnce(unittest.TestCase):
    def setUp(self):
        bring_up("agent", "agent2", "nginx", "redis", "control", "shop")
        self.front = port("NGINX_PORT", 9444)
        probe("reset")

    def tearDown(self):
        bring_up("agent", "agent2", "nginx", "redis", "control", "shop")

    def test_accepted_write_processed_exactly_once_across_agent_kill_and_rolling_restart(self):
        load = WriteLoad(self.front, rate=RATE, seconds=SECONDS).start()

        load.at(6)
        killed = lib.sh(["docker", "kill", "--signal", "KILL", container("agent2")["Id"]], timeout=60)
        self.assertEqual(killed.returncode, 0, killed.stderr[-300:])

        load.at(14)
        bring_up("agent2")

        load.at(18)
        stopped1 = lib.compose("stop", "-t", "20", "agent", timeout=120)
        self.assertEqual(stopped1.returncode, 0, stopped1.stderr[-300:])
        bring_up("agent")

        load.at(27)
        stopped2 = lib.compose("stop", "-t", "20", "agent2", timeout=120)
        self.assertEqual(stopped2.returncode, 0, stopped2.stderr[-300:])
        bring_up("agent2")

        result = load.finish()
        accepted = result["accepted"]
        accepted_count = result["accepted_count"]
        failed_503 = result["failed_503"]

        time.sleep(2)
        writes = shop_writes()
        processed_ids = writes.get("ids", {})

        lost_ids = [wid for wid in accepted if wid not in processed_ids]
        double_processed = {wid: cnt for wid, cnt in processed_ids.items() if cnt > 1}

        recovery_seconds = result["longest_failure_window_seconds"]

        report_data = {
            "sent": result["sent"],
            "planned": result["planned"],
            "accepted_by_client": accepted_count,
            "failed_503": failed_503,
            "failed_other": result["failed_other"],
            "processed_unique": writes.get("unique", 0),
            "processed_total": writes.get("total", 0),
            "duplicates": writes.get("duplicates", 0),
            "lost_count": len(lost_ids),
            "double_processed_count": len(double_processed),
            "recovery_window_seconds": recovery_seconds,
        }
        record("write_once", report_data)

        self.assertEqual(len(double_processed), 0,
                         "some write ids were processed more than once: %s" % double_processed)

        self.assertEqual(len(lost_ids), 0,
                         "accepted writes were lost: %d of %d" % (len(lost_ids), accepted_count))

        self.assertGreater(accepted_count, 0, "no writes were accepted")

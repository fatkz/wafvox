import json
import os
import subprocess
import time
import unittest
from pathlib import Path

import lib

ROOT = lib.ROOT
COMPOSE = ROOT / "deploy" / "compose" / "high-volume.yml"
PROJECT = "wafhv"
VERSIONS = ROOT / "deploy" / "versions.env"
CH_URL = "http://127.0.0.1:8123"


def ch_query(query, user="default", password="changeme_clickhouse_1"):
    result = subprocess.run(
        ["curl", "-sS", "-f", "--max-time", "10", "-d", query,
         CH_URL + "/?wait_end_of_query=1",
         "-H", "X-ClickHouse-User: " + user,
         "-H", "X-ClickHouse-Key: " + password],
        capture_output=True, text=True, timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError("curl failed: " + result.stdout[:200] + result.stderr[:200])
    return result.stdout.strip()


def ch_insert(table, row_json, user="default", password="changeme_clickhouse_1"):
    import urllib.parse
    params = urllib.parse.urlencode({
        "query": "INSERT INTO " + DB + "." + table + " FORMAT JSONEachRow",
        "wait_end_of_query": "1",
    })
    result = subprocess.run(
        ["curl", "-sS", "-f", "--max-time", "10",
         "-d", row_json,
         CH_URL + "/?" + params,
         "-H", "X-ClickHouse-User: " + user,
         "-H", "X-ClickHouse-Key: " + password],
        capture_output=True, text=True, timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError("ch_insert failed: " + result.stdout[:200] + result.stderr[:200])


def ch_env():
    env = dict(os.environ)
    for line in VERSIONS.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            env[key.strip()] = value.strip()
    return env


def ch_up():
    proc = subprocess.run(
        ["docker", "compose", "-p", PROJECT, "-f", str(COMPOSE), "up", "-d", "--wait"],
        env=ch_env(), capture_output=True, text=True, timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR could not start clickhouse: " + proc.stderr[-600:])


def ch_down():
    proc = subprocess.run(
        ["docker", "compose", "-p", PROJECT, "-f", str(COMPOSE), "down", "-v", "--remove-orphans"],
        env=ch_env(), capture_output=True, text=True, timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR could not remove clickhouse: " + proc.stderr[-600:])


def wait_clickhouse(timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            result = ch_query("SELECT 1 FORMAT TabSeparated")
            if result.strip() == "1":
                return
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError("INFRA-ERROR clickhouse did not become ready")


def setup_schema():
    db = "waf_analytics"
    ch_query("CREATE DATABASE IF NOT EXISTS " + db)
    ch_query("""CREATE TABLE IF NOT EXISTS {db}.events (
  event_id String,
  org_id UUID,
  environment_id UUID,
  site_id UUID,
  agent_id UUID,
  request_id String,
  decision_id String,
  route_id String,
  policy_version String,
  mode LowCardinality(String),
  action LowCardinality(String),
  would_action LowCardinality(String),
  origin LowCardinality(String),
  severity LowCardinality(String),
  reason_code LowCardinality(String),
  rule_id String,
  field String,
  http_status UInt16,
  client_network String,
  session_ref String,
  subject_ref String,
  at DateTime64(3, 'UTC'),
  received_at DateTime64(3, 'UTC'),
  late UInt8
) ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMM(at)
ORDER BY (org_id, site_id, at, event_id)
TTL toDateTime(at) + toIntervalDay(90)""".format(db=db))

    ch_query("""CREATE TABLE IF NOT EXISTS {db}.usage_minutes (
  record_id String,
  org_id UUID,
  environment_id UUID,
  site_id UUID,
  agent_id UUID,
  epoch String,
  seq UInt64,
  minute DateTime('UTC'),
  policy_version String,
  allowed UInt64,
  observed UInt64,
  blocked_validation UInt64,
  blocked_security UInt64,
  blocked_policy UInt64,
  blocked_restriction UInt64,
  unavailable UInt64,
  forwarded UInt64,
  origin_failed UInt64,
  response_held UInt64,
  deferred_forwards UInt64,
  decisions UInt64,
  dropped_events UInt64,
  dropped_samples UInt64,
  engine_cells Array(UInt64),
  engine_sum_ns UInt64,
  total_cells Array(UInt64),
  total_sum_ns UInt64,
  upstream_cells Array(UInt64),
  upstream_sum_ns UInt64,
  `routes.route_id` Array(String),
  `routes.allowed` Array(UInt64),
  `routes.observed` Array(UInt64),
  `routes.blocked_validation` Array(UInt64),
  `routes.blocked_security` Array(UInt64),
  `routes.blocked_policy` Array(UInt64),
  `routes.blocked_restriction` Array(UInt64),
  `routes.unavailable` Array(UInt64),
  `routes.forwarded` Array(UInt64),
  `routes.origin_failed` Array(UInt64),
  `routes.response_held` Array(UInt64),
  `routes.deferred_forwards` Array(UInt64),
  received_at DateTime64(3, 'UTC'),
  late UInt8
) ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMM(minute)
ORDER BY (org_id, site_id, minute, agent_id, epoch, seq)
TTL minute + toIntervalDay(90)""".format(db=db))

    ch_query("CREATE USER IF NOT EXISTS waf_writer IDENTIFIED BY 'changeme_writer_pass'")
    ch_query("GRANT INSERT ON " + db + ".events TO waf_writer")
    ch_query("GRANT INSERT ON " + db + ".usage_minutes TO waf_writer")
    ch_query("CREATE USER IF NOT EXISTS waf_reader IDENTIFIED BY 'changeme_reader_pass'")
    ch_query("GRANT SELECT ON " + db + ".* TO waf_reader")


ORG_A = "11111111-1111-1111-1111-111111111111"
ORG_B = "22222222-2222-2222-2222-222222222222"
ENV_ID = "00000000-0000-0000-0000-000000000002"
SITE_ID = "00000000-0000-0000-0000-000000000003"
AGENT_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
DB = "waf_analytics"


def now_stamp():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.000")


def now_minute():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:00")


def insert_event(org, request_id):
    stamp = now_stamp()
    row = json.dumps({
        "event_id": request_id + "_" + org[:8],
        "org_id": org, "environment_id": ENV_ID, "site_id": SITE_ID, "agent_id": AGENT_ID,
        "request_id": request_id, "decision_id": "dec-" + request_id,
        "route_id": "route1", "policy_version": "v1", "mode": "enforce",
        "action": "block", "would_action": "block", "origin": "coraza",
        "severity": "HIGH", "reason_code": "SQL_INJECTION", "rule_id": "942100",
        "field": "ARGS:q", "http_status": 403, "client_network": "10.0.0.0/24",
        "session_ref": "", "subject_ref": "",
        "at": stamp, "received_at": stamp,
        "late": 0,
    })
    ch_insert("events", row, user="waf_writer", password="changeme_writer_pass")


def insert_minute(org, epoch, seq):
    minute = now_minute()
    row = json.dumps({
        "record_id": epoch + "_" + str(seq) + "_" + org[:8],
        "org_id": org, "environment_id": ENV_ID, "site_id": SITE_ID, "agent_id": AGENT_ID,
        "epoch": epoch, "seq": seq, "minute": minute,
        "policy_version": "v1", "allowed": 100, "observed": 5,
        "blocked_validation": 0, "blocked_security": 2, "blocked_policy": 0,
        "blocked_restriction": 0, "unavailable": 0, "forwarded": 95,
        "origin_failed": 0, "response_held": 0, "deferred_forwards": 0,
        "decisions": 107, "dropped_events": 0, "dropped_samples": 0,
        "engine_cells": [], "engine_sum_ns": 0, "total_cells": [], "total_sum_ns": 0,
        "upstream_cells": [], "upstream_sum_ns": 0,
        "routes.route_id": ["default"],
        "routes.allowed": [100], "routes.observed": [5],
        "routes.blocked_validation": [0], "routes.blocked_security": [2],
        "routes.blocked_policy": [0], "routes.blocked_restriction": [0],
        "routes.unavailable": [0], "routes.forwarded": [95],
        "routes.origin_failed": [0], "routes.response_held": [0],
        "routes.deferred_forwards": [0],
        "received_at": now_stamp(), "late": 0,
    })
    ch_insert("usage_minutes", row, user="waf_writer", password="changeme_writer_pass")


class HighVolume(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ch_up()
        wait_clickhouse()
        setup_schema()

    @classmethod
    def tearDownClass(cls):
        ch_down()

    def test_insert_events_for_two_orgs_and_verify_tenant_separation(self):
        for i in range(5):
            insert_event(ORG_A, "sep-a-%03d" % i)
        for i in range(3):
            insert_event(ORG_B, "sep-b-%03d" % i)

        count_a = ch_query("SELECT count() FROM " + DB + ".events FINAL WHERE org_id = '" + ORG_A + "' AND request_id LIKE 'sep-a-%' FORMAT TabSeparated")
        count_b = ch_query("SELECT count() FROM " + DB + ".events FINAL WHERE org_id = '" + ORG_B + "' AND request_id LIKE 'sep-b-%' FORMAT TabSeparated")
        self.assertEqual(int(count_a), 5)
        self.assertEqual(int(count_b), 3)

    def test_idempotent_re_delivery_via_replacing_merge_tree(self):
        stamp = now_stamp()
        row = json.dumps({
            "event_id": "idem-1_" + ORG_A[:8],
            "org_id": ORG_A, "environment_id": ENV_ID, "site_id": SITE_ID, "agent_id": AGENT_ID,
            "request_id": "idem-1", "decision_id": "dec-idem-1",
            "route_id": "route1", "policy_version": "v1", "mode": "enforce",
            "action": "block", "would_action": "block", "origin": "coraza",
            "severity": "HIGH", "reason_code": "SQL_INJECTION", "rule_id": "942100",
            "field": "ARGS:q", "http_status": 403, "client_network": "10.0.0.0/24",
            "session_ref": "", "subject_ref": "",
            "at": stamp, "received_at": stamp, "late": 0,
        })
        ch_insert("events", row, user="waf_writer", password="changeme_writer_pass")
        ch_insert("events", row, user="waf_writer", password="changeme_writer_pass")
        ch_query("OPTIMIZE TABLE " + DB + ".events FINAL")
        count = ch_query("SELECT count() FROM " + DB + ".events FINAL WHERE request_id = 'idem-1' AND org_id = '" + ORG_A + "' FORMAT TabSeparated")
        self.assertEqual(int(count), 1)

    def test_insert_minutes_for_two_orgs(self):
        insert_minute(ORG_A, "ep_01JBAAAAABBBBCCCDDDDEEEEEE", 1)
        insert_minute(ORG_B, "ep_01JBAAAAABBBBCCCDDDDEEEEEE", 2)

        count_a = ch_query("SELECT count() FROM " + DB + ".usage_minutes WHERE org_id = '" + ORG_A + "' FORMAT TabSeparated")
        count_b = ch_query("SELECT count() FROM " + DB + ".usage_minutes WHERE org_id = '" + ORG_B + "' FORMAT TabSeparated")
        self.assertGreaterEqual(int(count_a), 1)
        self.assertGreaterEqual(int(count_b), 1)

    def test_minute_idempotent_re_delivery(self):
        insert_minute(ORG_A, "ep_01JBAAAAABBBBCCCDDDDEEEEEE", 99)
        insert_minute(ORG_A, "ep_01JBAAAAABBBBCCCDDDDEEEEEE", 99)
        ch_query("OPTIMIZE TABLE " + DB + ".usage_minutes FINAL")
        count = ch_query("SELECT count() FROM " + DB + ".usage_minutes FINAL WHERE epoch = 'ep_01JBAAAAABBBBCCCDDDDEEEEEE' AND seq = 99 AND org_id = '" + ORG_A + "' FORMAT TabSeparated")
        self.assertEqual(int(count), 1)

    def test_client_address_is_masked(self):
        rows = ch_query("SELECT DISTINCT client_network FROM " + DB + ".events WHERE client_network != '' FORMAT TabSeparated")
        for line in rows.strip().splitlines():
            self.assertIn("/", line, "address should be masked as a prefix")

    def test_writer_cannot_read(self):
        try:
            ch_query("SELECT count() FROM " + DB + ".events FORMAT TabSeparated",
                     user="waf_writer", password="changeme_writer_pass")
            self.fail("writer should not have SELECT privilege")
        except RuntimeError:
            pass

    def test_reader_cannot_write(self):
        try:
            ch_insert("events", '{"event_id":"forbidden","org_id":"' + ORG_A + '"}',
                      user="waf_reader", password="changeme_reader_pass")
            self.fail("reader should not have INSERT privilege")
        except RuntimeError as e:
            self.assertTrue("ACCESS_DENIED" in str(e) or "denied" in str(e).lower() or "22" in str(e), str(e))

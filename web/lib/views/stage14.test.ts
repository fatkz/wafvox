import assert from "node:assert/strict";
import { test } from "node:test";
import { alertState, muteRequest, nextAfter, thresholdRows, webhookProblem } from "./alerts.ts";
import { canDispute, disputeProblem, isRefusal } from "./events.ts";
import { retentionChange } from "./retention.ts";
import { completeness, latencyRows, rejectionBreakdown, trafficChart, verdictState } from "./traffic.ts";

test("a total is provisional while the range is still settling or a record is missing", () => {
  assert.equal(completeness({ complete: true, open_gaps: 0 }), "complete");
  assert.equal(completeness({ complete: false, open_gaps: 0 }), "settling");
  assert.equal(completeness({ complete: false, open_gaps: 2 }), "gaps");
  assert.equal(completeness({ complete: true, open_gaps: 1 }), "gaps");
});

test("a series without points draws nothing and counts nothing", () => {
  const chart = trafficChart({
    step_seconds: 60,
    unit: "requests",
    source: "usage_ledger",
    sampling_rate: 1,
    from: "2026-12-18T08:00:00Z",
    to: "2026-12-18T08:02:00Z",
    points: null,
  });
  assert.deepEqual(chart.times, []);
  assert.equal(chart.total, 0);
});

test("refusals are split by the four refusal counters and agent errors, without double counting", () => {
  const parts = rejectionBreakdown({
    validation_rejected: 4,
    security_rejected: 3,
    policy_rejected: 2,
    restriction_rejected: 1,
    unavailable: 5,
    blocked: 10,
  });
  assert.deepEqual(
    parts.map((part) => [part.id, part.value]),
    [
      ["validation", 4],
      ["security", 3],
      ["policy", 2],
      ["restriction", 1],
      ["unavailable", 5],
    ],
  );
  assert.equal(
    parts.filter((part) => part.id !== "unavailable").reduce((sum, part) => sum + part.value, 0),
    10,
  );
});

test("latency stages keep their own line and a stage without samples shows no figure", () => {
  const rows = latencyRows([
    {
      stage: "local_inspection",
      unit: "ms",
      step_seconds: 60,
      p50: 0.4,
      p95: 1.2,
      p99: 2.5,
      samples: 300,
      points: [
        { at: "2026-12-18T08:00:00Z", p50: 0.4, p95: 1.1, p99: 2, samples: 100 },
        { at: "2026-12-18T08:01:00Z", p50: 0.4, p95: 1.3, p99: 3, samples: 200 },
      ],
    },
    { stage: "origin_wait", unit: "ms", step_seconds: 60, p50: 0, p95: 0, p99: 0, samples: 0, points: [] },
  ]);
  assert.deepEqual(rows[0], {
    stage: "local_inspection",
    measured: true,
    p50: 0.4,
    p95: 1.2,
    p99: 2.5,
    samples: 300,
    trend: [1.1, 1.3],
  });
  assert.equal(rows[1]?.measured, false);
  assert.deepEqual(rows[1]?.trend, []);
});

test("a reconciliation verdict never looks like a match unless it is one", () => {
  assert.equal(verdictState("match"), "allow");
  assert.equal(verdictState("explained"), "info");
  assert.equal(verdictState("mismatch"), "block");
  assert.equal(verdictState("incomplete"), "review");
  assert.equal(verdictState("something_new"), "review");
});

test("only a refusal or an observed refusal without a dispute can be disputed by a role that may", () => {
  const event = (action: string, would: string) => ({ action, would_action: would });
  assert.equal(isRefusal(event("block", "block")), true);
  assert.equal(isRefusal(event("allow", "block")), true);
  assert.equal(isRefusal(event("rate_limit", "rate_limit")), true);
  assert.equal(isRefusal(event("allow", "allow")), false);
  assert.equal(canDispute(event("block", "block"), null, "security_analyst"), true);
  assert.equal(canDispute(event("block", "block"), null, "owner"), true);
  assert.equal(canDispute(event("block", "block"), null, "read_only"), false);
  assert.equal(canDispute(event("block", "block"), null, "developer"), false);
  assert.equal(canDispute(event("allow", "allow"), null, "owner"), false);
  assert.equal(
    canDispute(event("block", "block"), { note: "", by: "u1", at: "2026-12-18T09:00:00Z" }, "owner"),
    false,
  );
  assert.equal(disputeProblem("a".repeat(500)), false);
  assert.equal(disputeProblem("a".repeat(501)), true);
  assert.equal(disputeProblem("null\u0000byte"), true);
});

test("an alert is shown by its state first and by its severity while it is open", () => {
  assert.equal(alertState({ state: "recovered", severity: "critical" }), "allow");
  assert.equal(alertState({ state: "muted", severity: "critical" }), "neutral");
  assert.equal(alertState({ state: "open", severity: "critical" }), "block");
  assert.equal(alertState({ state: "open", severity: "warning" }), "review");
  assert.equal(alertState({ state: "open", severity: "info" }), "info");
});

test("a mute needs whole minutes inside the allowed span and a reason without line breaks", () => {
  assert.deepEqual(muteRequest("60", " Planned maintenance "), {
    ok: true,
    body: { minutes: 60, reason: "Planned maintenance" },
  });
  assert.deepEqual(muteRequest("43200", ""), { ok: true, body: { minutes: 43200, reason: "" } });
  for (const minutes of ["0", "43201", "1.5", "abc", ""]) {
    assert.deepEqual(muteRequest(minutes, "x"), { ok: false, problem: "minutes" }, minutes);
  }
  assert.deepEqual(muteRequest("5", "a".repeat(251)), { ok: false, problem: "reason" });
  assert.deepEqual(muteRequest("5", "line\nbreak"), { ok: false, problem: "reason" });
});

test("the next page starts after the last row only when the page was full", () => {
  const rows = [{ id: "alr_03" }, { id: "alr_02" }, { id: "alr_01" }];
  assert.equal(nextAfter(rows, 3), "alr_01");
  assert.equal(nextAfter(rows, 50), null);
  assert.equal(nextAfter([], 50), null);
});

test("thresholds are listed by name and a webhook address must be a plain https address", () => {
  assert.deepEqual(thresholdRows({ thresholds: { percent: 80, count: 5 } }), [
    ["count", 5],
    ["percent", 80],
  ]);
  assert.deepEqual(thresholdRows({ thresholds: null }), []);
  assert.equal(webhookProblem("https://hooks.example.com/waf"), "");
  assert.equal(webhookProblem("http://hooks.example.com/waf"), "scheme");
  assert.equal(webhookProblem("https://user:secret@hooks.example.com/"), "shape");
  assert.equal(webhookProblem("hooks.example.com"), "shape");
  assert.equal(webhookProblem(""), "shape");
});

test("a retention change sends only changed fields and names what is out of bounds", () => {
  const current = {
    event_days: 7,
    minute_days: 90,
    summary_days: 400,
    bounds: {
      event_days: { min: 1, max: 90 },
      minute_days: { min: 7, max: 400 },
      summary_days: { min: 90, max: 1100 },
    },
    revision: 3,
    updated_by: null,
    updated_at: null,
  };
  assert.deepEqual(retentionChange(current, { event_days: "14", minute_days: "90", summary_days: "400" }), {
    patch: { event_days: 14 },
    problems: {},
  });
  assert.deepEqual(retentionChange(current, { event_days: "7", minute_days: "90", summary_days: "400" }), {
    patch: {},
    problems: {},
  });
  assert.deepEqual(
    retentionChange(current, { event_days: "91", minute_days: "x", summary_days: "400" }).problems,
    { event_days: "range", minute_days: "number" },
  );
  assert.deepEqual(retentionChange(current, { event_days: "45", minute_days: "90", summary_days: "400" }), {
    patch: { event_days: 45 },
    problems: {},
  });
  assert.deepEqual(
    retentionChange(current, { event_days: "7", minute_days: "300", summary_days: "200" }).problems,
    { summary_days: "order" },
  );
});

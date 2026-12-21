import assert from "node:assert/strict";
import { test } from "node:test";
import { passwordProblem, tokenShape } from "./account.ts";
import { routeState, sessionHistory, versionDrift, withheldNote } from "./context.ts";
import { agentOrigin, joinTokenRequest, tokenTone } from "./jointokens.ts";
import { listMarkers, placeMarkers } from "./markers.ts";
import { matrix, scoreText, share } from "./quality.ts";
import { actionRows, isAlias, restrictionTone, shortAlias } from "./sessions.ts";
import { trafficChart } from "./traffic.ts";

const ALIAS = "0f".repeat(32);

const version = (label: string, present: boolean) => ({
  id: `id-${label}`,
  serial: 7,
  label,
  state: "active",
  route_present: present,
});

const policy = (more: Record<string, unknown>) => ({
  version_label: "rev-7",
  route_id: "search-v1",
  rule_id: "r1",
  reason_code: "PAGE_RANGE",
  field: "query.page",
  decided: version("rev-7", true),
  running: version("rev-7", true),
  route_exists: true,
  ...more,
});

const event = (id: number) => ({ id, at: `2026-12-18T08:${String(id).padStart(2, "0")}:00Z` });

test("the route of an event is present, removed from the running version, or unknown", () => {
  assert.equal(routeState(policy({})), "present");
  assert.equal(routeState(policy({ running: version("rev-9", false), route_exists: false })), "removed");
  assert.equal(routeState(policy({ running: null, route_exists: false })), "unknown");
  assert.equal(routeState(null), "unknown");
});

test("an event decided by another version than the running one is called out", () => {
  assert.equal(versionDrift(policy({})), null);
  assert.deepEqual(versionDrift(policy({ running: version("rev-9", true) })), {
    decided: "rev-7",
    running: "rev-9",
  });
  assert.equal(versionDrift(policy({ decided: null })), null);
  assert.equal(versionDrift(null), null);
});

test("a withheld section is named and a readable one is not", () => {
  const context = { withheld: ["policy", "restrictions"] };
  assert.equal(withheldNote(context, "policy"), true);
  assert.equal(withheldNote(context, "restrictions"), true);
  assert.equal(withheldNote(context, "site"), false);
  assert.equal(withheldNote({ withheld: null }, "agent"), false);
});

test("the session history runs from oldest to newest around the opened event", () => {
  const history = sessionHistory(
    {
      session_ref: ALIAS,
      window_seconds: 1800,
      before: [event(3), event(1)],
      after: [event(6), event(9)],
      more_before: true,
      more_after: false,
    },
    event(5),
  );
  assert.deepEqual(
    history.map((item) => [item.event.id, item.current]),
    [
      [1, false],
      [3, false],
      [5, true],
      [6, false],
      [9, false],
    ],
  );
  assert.deepEqual(sessionHistory(null, event(5)), []);
});

test("only a stored alias is a session reference and it is shortened for display", () => {
  assert.equal(isAlias(ALIAS), true);
  for (const raw of ["", "203.0.113.7", ALIAS.toUpperCase(), `${ALIAS}a`, ALIAS.slice(1), "ses_sample_1"]) {
    assert.equal(isAlias(raw), false, raw);
  }
  assert.equal(shortAlias(ALIAS), "0f0f0f0f0f0f…");
  assert.equal(shortAlias("short"), "short");
});

test("session counts keep a fixed order and the restriction state maps to one tone", () => {
  assert.deepEqual(actionRows({ block: 4, allow: 9 }), [
    { id: "allow", value: 9 },
    { id: "block", value: 4 },
    { id: "rate_limit", value: 0 },
  ]);
  assert.equal(restrictionTone("active"), "block");
  assert.equal(restrictionTone("none"), "allow");
  assert.equal(restrictionTone("unknown"), "neutral");
});

test("the comparison is laid out as local decision by model verdict", () => {
  const rows = matrix([
    { local_action: "block", verdict: "plausible", agreement: "disagreed", count: 3 },
    { local_action: "allow", verdict: "contradicts", agreement: "disagreed", count: 2 },
    { local_action: "allow", verdict: "plausible", agreement: "agreed", count: 40 },
  ]);
  assert.deepEqual(
    rows.map((row) => [
      row.local_action,
      row.cells.map((cell) => `${cell.verdict}:${cell.count}:${cell.agreement}`),
    ]),
    [
      ["allow", ["plausible:40:agreed", "uncertain:0:", "contradicts:2:disagreed", "unscored:0:"]],
      ["block", ["plausible:3:disagreed", "uncertain:0:", "contradicts:0:", "unscored:0:"]],
    ],
  );
});

test("a share is a percentage of reviewed samples and absent when nothing was reviewed", () => {
  assert.equal(share(1, 8), "12.5");
  assert.equal(share(0, 8), "0.0");
  assert.equal(share(3, 0), null);
  assert.equal(scoreText(0.8349), "0.83");
  assert.equal(scoreText(1), "1.00");
});

test("a deployment marker lands on the bucket that contains it and others are dropped", () => {
  const times = ["2026-12-18T08:00:00Z", "2026-12-18T08:05:00Z", "2026-12-18T08:10:00Z"];
  const marker = (at: string, kind: string, label: string) => ({
    at,
    kind,
    site_id: "s1",
    environment_id: "e1",
    version_id: `v-${label}`,
    version_label: label,
    serial: 1,
    actor_type: "user",
    restored_label: null,
  });
  const placed = placeMarkers(times, 300, [
    marker("2026-12-18T08:14:59Z", "rollout", "rev-9"),
    marker("2026-12-18T08:06:10Z", "publish", "rev-8"),
    marker("2026-12-18T08:15:00Z", "rollback", "rev-7"),
    marker("2026-12-18T07:59:59Z", "canary", "rev-6"),
  ]);
  assert.deepEqual(
    placed.map((item) => [item.index, item.kind, item.label]),
    [
      [1, "publish", "rev-8"],
      [2, "rollout", "rev-9"],
    ],
  );
  assert.deepEqual(placeMarkers([], 300, [marker("2026-12-18T08:06:10Z", "publish", "rev-8")]), []);
  assert.deepEqual(
    listMarkers([
      marker("2026-12-18T08:14:59Z", "rollback", "rev-9"),
      marker("2026-12-18T08:06:10Z", "publish", "rev-8"),
    ]).map((item) => [item.kind, item.label]),
    [
      ["publish", "rev-8"],
      ["rollback", "rev-9"],
    ],
  );
  assert.deepEqual(listMarkers(null), []);
});

test("the chart separates refusals by an active restriction from the other counted outcomes", () => {
  const chart = trafficChart({
    step_seconds: 60,
    unit: "requests",
    source: "usage_ledger",
    sampling_rate: 1,
    from: "2026-12-18T08:00:00Z",
    to: "2026-12-18T08:02:00Z",
    points: [
      {
        at: "2026-12-18T08:00:00Z",
        allowed: 10,
        blocked: 4,
        restriction_rejected: 3,
        would_block: 1,
        unavailable: 0,
      },
      {
        at: "2026-12-18T08:01:00Z",
        allowed: 12,
        blocked: 0,
        restriction_rejected: 0,
        would_block: 3,
        unavailable: 1,
      },
    ],
  });
  assert.deepEqual(
    chart.series.map((item) => [item.id, item.values]),
    [
      ["allowed", [10, 12]],
      ["blocked", [4, 0]],
      ["restriction_rejected", [3, 0]],
      ["would_block", [1, 3]],
      ["unavailable", [0, 1]],
    ],
  );
  assert.equal(chart.total, 31);
});

test("a join token request needs a label, a lifetime in hours and an optional use limit", () => {
  assert.deepEqual(joinTokenRequest({ label: " autoscaling group ", hours: "24", maxUses: "" }), {
    ok: true,
    body: { label: "autoscaling group", expires_in_hours: 24 },
  });
  assert.deepEqual(joinTokenRequest({ label: "pool", hours: "2160", maxUses: "10000" }), {
    ok: true,
    body: { label: "pool", expires_in_hours: 2160, max_uses: 10000 },
  });
  assert.deepEqual(joinTokenRequest({ label: "", hours: "0", maxUses: "0" }), {
    ok: false,
    problems: { label: true, hours: true, maxUses: true },
  });
  assert.deepEqual(joinTokenRequest({ label: "x".repeat(81), hours: "2161", maxUses: "10001" }), {
    ok: false,
    problems: { label: true, hours: true, maxUses: true },
  });
  assert.deepEqual(joinTokenRequest({ label: "pool", hours: "1.5", maxUses: "3" }), {
    ok: false,
    problems: { hours: true },
  });
});

test("a join token state and the origin of an agent read plainly", () => {
  assert.equal(tokenTone("active"), "allow");
  assert.equal(tokenTone("revoked"), "block");
  assert.equal(tokenTone("expired"), "neutral");
  assert.equal(tokenTone("exhausted"), "neutral");
  assert.deepEqual(agentOrigin({ origin: { kind: "join_token", join_token_id: "t1", label: "pool" } }), {
    kind: "join_token",
    label: "pool",
  });
  assert.deepEqual(agentOrigin({ origin: { kind: "enrollment", join_token_id: null, label: null } }), {
    kind: "enrollment",
    label: "",
  });
  assert.deepEqual(agentOrigin({}), { kind: "enrollment", label: "" });
});

test("a password must be long enough and a link token must have the stored shape", () => {
  assert.equal(passwordProblem("short"), true);
  assert.equal(passwordProblem("aaaaaaaaaaaaaaaa"), true);
  assert.equal(passwordProblem(["long", "enough", "phrase"].join("-")), false);
  assert.equal(tokenShape("inv_AbC-123.x"), "inv_AbC-123.x");
  assert.equal(tokenShape("<script>"), "");
  assert.equal(tokenShape(["a", "b"]), "");
  assert.equal(tokenShape(undefined), "");
  assert.equal(tokenShape("x".repeat(513)), "");
});

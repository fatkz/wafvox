import assert from "node:assert/strict";
import { test } from "node:test";
import { csvHref } from "../api/analytics.ts";
import type { AnalyticsState, SeriesPoint } from "../api/analytics.ts";
import {
  createDebounce,
  deltaView,
  eventsHref,
  latencyLines,
  nextSort,
  provisional,
  rateValues,
  sortRows,
  stackOffsets,
  stackOutcomes,
  stepAllowed,
  spanSeconds,
} from "./analytics.ts";

function point(at: string, more: Partial<SeriesPoint> = {}): SeriesPoint {
  return {
    at,
    requests: 0,
    refusals: 0,
    refusal_rate: 0,
    allowed: 0,
    observed: 0,
    blocked_validation: 0,
    blocked_security: 0,
    blocked_policy: 0,
    blocked_restriction: 0,
    unavailable: 0,
    latency_ms: { p50: 0, p95: 0, p99: 0 },
    latency_samples: 0,
    ...more,
  };
}

test("outcome layers stack in a fixed order and carry exact totals", () => {
  const chart = stackOutcomes([
    point("2026-12-18T09:00:00Z", { allowed: 5, blocked_security: 2, unavailable: 1 }),
    point("2026-12-18T09:01:00Z", { observed: 4, blocked_validation: 3 }),
  ]);
  assert.deepEqual(chart.times, ["2026-12-18T09:00:00Z", "2026-12-18T09:01:00Z"]);
  assert.deepEqual(
    chart.layers.map((layer) => layer.id),
    [
      "allowed",
      "observed",
      "blocked_validation",
      "blocked_security",
      "blocked_policy",
      "blocked_restriction",
      "unavailable",
    ],
  );
  assert.deepEqual(chart.totals, [8, 7]);
  assert.equal(chart.max, 8);
  assert.equal(chart.total, 15);
  const offsets = stackOffsets(chart, 0);
  assert.deepEqual(
    offsets.filter((part) => part.end > part.start),
    [
      { id: "allowed", start: 0, end: 5 },
      { id: "blocked_security", start: 5, end: 7 },
      { id: "unavailable", start: 7, end: 8 },
    ],
  );
  assert.equal(stackOutcomes(null).max, 0);
});

test("refusal rates become percentages and latency lines report whether anything was measured", () => {
  assert.deepEqual(rateValues([point("a", { refusal_rate: 1 / 3 }), point("b")]), [33.33, 0]);
  const lines = latencyLines([
    point("a", { latency_ms: { p50: 1, p95: 2, p99: 3 }, latency_samples: 4 }),
    point("b"),
  ]);
  assert.deepEqual(lines, { p50: [1, 0], p95: [2, 0], p99: [3, 0], measured: true });
  assert.equal(latencyLines([point("a")]).measured, false);
});

test("sorting is stable, numeric for numbers and toggles direction", () => {
  const rows = [
    { name: "b", value: 2 },
    { name: "a", value: 2 },
    { name: "c", value: 9 },
  ];
  assert.deepEqual(
    sortRows(rows, (row) => row.value, "descending").map((row) => row.name),
    ["c", "b", "a"],
  );
  assert.deepEqual(
    sortRows(rows, (row) => row.name, "ascending").map((row) => row.name),
    ["a", "b", "c"],
  );
  assert.deepEqual(nextSort({ column: "value", direction: "descending" }, "value", false), {
    column: "value",
    direction: "ascending",
  });
  assert.deepEqual(nextSort({ column: "value", direction: "descending" }, "name", true), {
    column: "name",
    direction: "ascending",
  });
  assert.deepEqual(nextSort({ column: "name", direction: "ascending" }, "value", false), {
    column: "value",
    direction: "descending",
  });
});

test("event links keep only the filters the events screen understands", () => {
  assert.equal(
    eventsHref({
      from: "2026-12-18T09:00:00Z",
      to: "2026-12-18T10:00:00Z",
      route_id: "search-v1",
      site: "s1",
      unknown: "x",
    }),
    "/app/events?from=2026-12-18T09%3A00%3A00Z&to=2026-12-18T10%3A00%3A00Z&site=s1&route_id=search-v1",
  );
  assert.equal(eventsHref({ client_address: "203.0.113.7" }), "/app/events?client_address=203.0.113.7");
  assert.equal(eventsHref(null), null);
  assert.equal(eventsHref({ unknown: "x" }), null);
});

test("deltas say whether a change is good for the metric", () => {
  assert.deepEqual(deltaView({ current: 10, previous: 6, change: 4, ratio: 4 / 6 }, false), {
    trend: "up",
    ratio: 4 / 6,
    change: 4,
    favourable: true,
  });
  assert.equal(deltaView({ current: 1, previous: 3, change: -2, ratio: -2 / 3 }, true)?.favourable, true);
  assert.equal(deltaView({ current: 3, previous: 0, change: 3, ratio: null }, true)?.favourable, false);
  assert.equal(deltaView({ current: 3, previous: 3, change: 0, ratio: 0 }, true)?.trend, "flat");
  assert.equal(deltaView(undefined, true), null);
});

test("provisional states come from the ledger state", () => {
  const state = (more: Partial<AnalyticsState>): AnalyticsState => ({
    settled: true,
    open_gaps: 0,
    partial: false,
    complete: true,
    data_from: "",
    ...more,
  });
  assert.equal(provisional(state({})), "complete");
  assert.equal(provisional(state({ complete: false, open_gaps: 2 })), "gaps");
  assert.equal(provisional(state({ complete: false, partial: true })), "partial");
  assert.equal(provisional(state({ complete: false, settled: false })), "settling");
  assert.equal(provisional(undefined), "complete");
});

test("steps are offered only where the backend accepts the span", () => {
  const day = spanSeconds("2026-12-18T00:00:00Z", "2026-12-19T00:00:00Z");
  assert.equal(day, 86_400);
  assert.equal(stepAllowed("minute", day), true);
  assert.equal(stepAllowed("minute", day + 1), false);
  assert.equal(stepAllowed("hour", 31 * 86_400), true);
  assert.equal(stepAllowed("hour", 32 * 86_400), false);
  assert.equal(stepAllowed("auto", 10 ** 9), true);
  assert.equal(spanSeconds("x", "y"), 0);
});

test("csv links carry the filters and the csv format", () => {
  assert.equal(
    csvHref("org-1", "refusals/source", { from: "a", to: "b", environment: "", site: "s1", limit: 100 }),
    "/api/v1/orgs/org-1/analytics/refusals/source?from=a&to=b&site=s1&limit=100&format=csv",
  );
  assert.equal(
    csvHref("org-1", "breakdown", { from: "a", to: "b" }, { dimension: "route" }),
    "/api/v1/orgs/org-1/analytics/breakdown?from=a&to=b&dimension=route&format=csv",
  );
});

function fakeTimers() {
  let now = 0;
  let next = 1;
  const queue = new Map<number, { at: number; run: () => void }>();
  return {
    timers: {
      set: (run: () => void, delay: number) => {
        const id = next++;
        queue.set(id, { at: now + delay, run });
        return id;
      },
      clear: (handle: unknown) => {
        queue.delete(handle as number);
      },
    },
    advance(ms: number) {
      now += ms;
      for (const [id, item] of [...queue.entries()].sort((left, right) => left[1].at - right[1].at)) {
        if (item.at <= now) {
          queue.delete(id);
          item.run();
        }
      }
    },
    pending: () => queue.size,
  };
}

test("rapid filter changes coalesce into one request for the last value", () => {
  const clock = fakeTimers();
  const emitted: string[] = [];
  const debounce = createDebounce<string>(
    300,
    (value: string) => emitted.push(value),
    clock.timers,
    "range=1h",
  );
  debounce.push("range=24h");
  clock.advance(100);
  debounce.push("range=7d");
  clock.advance(100);
  debounce.push("range=7d&site=s1");
  clock.advance(299);
  assert.deepEqual(emitted, []);
  clock.advance(1);
  assert.deepEqual(emitted, ["range=7d&site=s1"]);
  assert.equal(clock.pending(), 0);
});

test("returning to the shown value or repeating it sends nothing", () => {
  const clock = fakeTimers();
  const emitted: string[] = [];
  const debounce = createDebounce<string>(300, (value: string) => emitted.push(value), clock.timers, "a");
  debounce.push("b");
  debounce.push("a");
  clock.advance(300);
  assert.deepEqual(emitted, []);
  debounce.push("b");
  clock.advance(300);
  debounce.push("b");
  clock.advance(300);
  assert.deepEqual(emitted, ["b"]);
});

test("flush emits at once and cancel drops the pending value", () => {
  const clock = fakeTimers();
  const emitted: string[] = [];
  const debounce = createDebounce<string>(300, (value: string) => emitted.push(value), clock.timers);
  debounce.push("x");
  debounce.flush();
  assert.deepEqual(emitted, ["x"]);
  debounce.push("y");
  debounce.cancel();
  clock.advance(1000);
  assert.deepEqual(emitted, ["x"]);
  assert.equal(clock.pending(), 0);
});

import assert from "node:assert/strict";
import { test } from "node:test";
import { cleanFilter, decodeFilters, encodeFilters, mergeQuery, normalizeTime } from "./filters.ts";
import type { FilterSchema } from "./filters.ts";
import { DEFAULT_RANGE, parseRange, rangeBounds, summaryWindow, writeRange } from "./range.ts";

const schema = {
  action: { kind: "enum", values: ["allow", "block", "rate_limit"] },
  route_id: { kind: "text", pattern: /^[A-Za-z0-9._~-]+$/, max: 12 },
  from: { kind: "time" },
  before: { kind: "cursor" },
} as const satisfies FilterSchema;

test("valid filters survive an encode and decode round trip", () => {
  const values = { action: "block", route_id: "search-v1", from: "2026-12-18T09:00:00Z", before: "4211" };
  const encoded = encodeFilters(schema, values);
  assert.equal(encoded, "action=block&route_id=search-v1&from=2026-12-18T09%3A00%3A00Z&before=4211");
  assert.deepEqual(decodeFilters(schema, new URLSearchParams(encoded)), values);
});

test("values outside the schema are dropped instead of being passed on", () => {
  const hostile = new URLSearchParams({
    action: "drop table",
    route_id: "../../etc/passwd",
    from: "yesterday",
    before: "-1",
    extra: "<script>",
  });
  assert.deepEqual(decodeFilters(schema, hostile), { action: "", route_id: "", from: "", before: "" });
  assert.equal(encodeFilters(schema, { action: "<img>", route_id: "a b", before: "1e9" }), "");
  assert.equal(cleanFilter(schema.route_id, "a".repeat(13)), "");
  assert.equal(cleanFilter(schema.before, "0"), "");
  assert.equal(cleanFilter(schema.before, "9".repeat(19)), "");
  assert.equal(cleanFilter(schema.action, null), "");
});

test("time filters are normalised to UTC seconds", () => {
  assert.equal(normalizeTime("2026-12-18T12:30:00+03:00"), "2026-12-18T09:30:00Z");
  assert.equal(normalizeTime("2026-12-18T09:30:15.250Z"), "2026-12-18T09:30:15Z");
  assert.equal(normalizeTime("2026-13-40T09:30:00Z"), "");
  assert.equal(normalizeTime("2026-12-18"), "");
});

test("merging keeps unrelated parameters and removes cleared filters", () => {
  const merged = mergeQuery("range=24h&action=allow&before=7", schema, { action: "block", before: "" });
  assert.equal(merged, "range=24h&action=block");
  assert.equal(mergeQuery("action=allow", schema, { action: "" }), "");
});

test("the range comes from a preset or from a valid custom window only", () => {
  assert.deepEqual(parseRange(new URLSearchParams("")), DEFAULT_RANGE);
  assert.equal(parseRange(new URLSearchParams("range=7d")).preset, "7d");
  assert.equal(parseRange(new URLSearchParams("range=forever")).preset, "1h");
  const custom = parseRange(new URLSearchParams("from=2026-12-18T08:00:00Z&to=2026-12-18T09:00:00Z"));
  assert.deepEqual(custom, { preset: "custom", from: "2026-12-18T08:00:00Z", to: "2026-12-18T09:00:00Z" });
  const reversed = parseRange(new URLSearchParams("from=2026-12-18T09:00:00Z&to=2026-12-18T08:00:00Z"));
  assert.equal(reversed.preset, "1h");
});

test("writing a range resets the page cursor and omits the default", () => {
  assert.equal(writeRange("action=block&before=9&range=7d", DEFAULT_RANGE), "action=block");
  assert.equal(writeRange("action=block", { preset: "24h", from: "", to: "" }), "action=block&range=24h");
  assert.equal(
    writeRange("range=24h", { preset: "custom", from: "2026-12-18T08:00:00Z", to: "2026-12-18T09:00:00Z" }),
    "from=2026-12-18T08%3A00%3A00Z&to=2026-12-18T09%3A00%3A00Z",
  );
  assert.equal(writeRange("", { preset: "custom", from: "bad", to: "worse" }), "");
});

test("preset bounds end at the given moment and the summary window is limited to what the API offers", () => {
  const now = new Date("2026-12-18T09:00:00.700Z");
  assert.deepEqual(rangeBounds({ preset: "15m", from: "", to: "" }, now), {
    from: "2026-12-18T08:45:00Z",
    to: "2026-12-18T09:00:00Z",
  });
  assert.equal(summaryWindow({ preset: "24h", from: "", to: "" }), "24h");
  assert.equal(summaryWindow({ preset: "7d", from: "", to: "" }), null);
  assert.equal(summaryWindow({ preset: "custom", from: "a", to: "b" }), null);
});

import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError, createClient } from "./client.ts";
import { createApi } from "./endpoints.ts";

const ORG = "0b8f5a52-5f0e-4f3e-9d53-0d0f5a3a1c11";
const SITE = "33333333-3333-4333-8333-333333333333";
const BASE = `/api/v1/orgs/${ORG}`;

interface Call {
  method: string;
  url: string;
  body: unknown;
  csrf: string | undefined;
}

function recorder(status = 200, answer: unknown = {}) {
  const calls: Call[] = [];
  const client = createClient({
    csrf: () => "csrf_abc",
    organization: () => ORG,
    fetch: async (url, init) => {
      const headers = init.headers as Record<string, string>;
      calls.push({
        method: init.method ?? "",
        url,
        body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
        csrf: headers["X-CSRF-Token"],
      });
      if (status === 204) {
        return new Response(null, { status });
      }
      return new Response(JSON.stringify(answer), {
        status,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      });
    },
  });
  return { calls, api: createApi(client) };
}

const WINDOW = { from: "2026-12-18T08:00:00Z", to: "2026-12-18T09:00:00Z" };
const RANGE = "from=2026-12-18T08%3A00%3A00Z&to=2026-12-18T09%3A00%3A00Z";

test("traffic figures are read from the four traffic routes with the range, scope and step", async () => {
  const { calls, api } = recorder();
  await api.traffic.summary({ ...WINDOW, environment: "e1", site: SITE });
  await api.traffic.series({ ...WINDOW, step: "minute" });
  await api.traffic.reasons({ ...WINDOW, limit: 8 });
  await api.traffic.latency(WINDOW);
  assert.deepEqual(
    calls.map((call) => `${call.method} ${call.url}`),
    [
      `GET ${BASE}/traffic/summary?${RANGE}&environment=e1&site=${SITE}`,
      `GET ${BASE}/traffic/series?${RANGE}&step=minute`,
      `GET ${BASE}/traffic/reasons?${RANGE}&limit=8`,
      `GET ${BASE}/traffic/latency?${RANGE}`,
    ],
  );
});

test("the usage ledger is read by period or by an aligned range, and reconciliation posts the origin count", async () => {
  const { calls, api } = recorder();
  await api.ledger.summary({ period: "month", site: SITE });
  await api.ledger.summary({ ...WINDOW, granularity: "minute" });
  await api.ledger.routes({ ...WINDOW, limit: 20 });
  await api.ledger.gaps({ site: SITE });
  await api.ledger.reconcile({ site_id: SITE, ...WINDOW, origin: { requests: 1200 } });
  await api.ledger.reconcile({ site_id: SITE, ...WINDOW });
  assert.deepEqual(
    calls.map((call) => `${call.method} ${call.url}`),
    [
      `GET ${BASE}/usage/summary?period=month&site=${SITE}`,
      `GET ${BASE}/usage/summary?${RANGE}&granularity=minute`,
      `GET ${BASE}/usage/routes?${RANGE}&limit=20`,
      `GET ${BASE}/usage/gaps?site=${SITE}`,
      `POST ${BASE}/usage/reconcile`,
      `POST ${BASE}/usage/reconcile`,
    ],
  );
  assert.deepEqual(calls[4]?.body, { site_id: SITE, ...WINDOW, origin: { requests: 1200 } });
  assert.deepEqual(calls[5]?.body, { site_id: SITE, ...WINDOW });
  assert.equal(calls[4]?.csrf, "csrf_abc");
});

test("retention is read and changed under the usage routes and nothing reads an allowance", async () => {
  const { calls, api } = recorder();
  await api.retention.get();
  await api.retention.put({ event_days: 14 });
  assert.deepEqual(
    calls.map((call) => `${call.method} ${call.url}`),
    [`GET ${BASE}/usage/retention`, `PUT ${BASE}/usage/retention`],
  );
  assert.deepEqual(calls[1]?.body, { event_days: 14 });
  assert.equal("limits" in api, false);
});

test("alert rules, alerts, webhooks and the delivery log use their own routes and filters", async () => {
  const { calls, api } = recorder();
  await api.alerts.rules.list();
  await api.alerts.rules.create({ kind: "refusal_series", thresholds: { count: 25 }, channels: ["in_app"] });
  await api.alerts.rules.update("rul_01", { enabled: false });
  await api.alerts.list({ state: "open", severity: "critical", after: "alr_09", limit: 50 });
  await api.alerts.mute("alr_01", { minutes: 60, reason: "Planned maintenance" });
  await api.alerts.unmute("alr_01");
  await api.alerts.webhooks.list();
  await api.alerts.webhooks.create("https://hooks.example.com/waf");
  await api.alerts.webhooks.update("whk_01", { enabled: false });
  await api.alerts.webhooks.test("whk_01");
  await api.alerts.webhooks.rotate("whk_01");
  await api.alerts.deliveries({ endpoint_id: "whk_01", state: "failed", limit: 50 });
  assert.deepEqual(
    calls.map((call) => `${call.method} ${call.url}`),
    [
      `GET ${BASE}/alert-rules`,
      `POST ${BASE}/alert-rules`,
      `PATCH ${BASE}/alert-rules/rul_01`,
      `GET ${BASE}/alerts?state=open&severity=critical&after=alr_09&limit=50`,
      `POST ${BASE}/alerts/alr_01/mute`,
      `POST ${BASE}/alerts/alr_01/unmute`,
      `GET ${BASE}/alert-webhooks`,
      `POST ${BASE}/alert-webhooks`,
      `PATCH ${BASE}/alert-webhooks/whk_01`,
      `POST ${BASE}/alert-webhooks/whk_01/test`,
      `POST ${BASE}/alert-webhooks/whk_01/secret`,
      `GET ${BASE}/alert-deliveries?endpoint_id=whk_01&state=failed&limit=50`,
    ],
  );
  assert.deepEqual(calls[1]?.body, {
    kind: "refusal_series",
    thresholds: { count: 25 },
    channels: ["in_app"],
  });
  assert.deepEqual(calls[4]?.body, { minutes: 60, reason: "Planned maintenance" });
  assert.deepEqual(calls[7]?.body, { url: "https://hooks.example.com/waf" });
  assert.equal(calls[5]?.body, undefined);
  assert.equal(calls[10]?.body, undefined);
});

test("deleting a rule or a webhook accepts the empty 204 answer", async () => {
  const { calls, api } = recorder(204);
  assert.equal(await api.alerts.rules.remove("rul_01"), undefined);
  assert.equal(await api.alerts.webhooks.remove("whk_01"), undefined);
  assert.deepEqual(
    calls.map((call) => `${call.method} ${call.url}`),
    [`DELETE ${BASE}/alert-rules/rul_01`, `DELETE ${BASE}/alert-webhooks/whk_01`],
  );
});

test("one event is opened by its number and a dispute posts the note", async () => {
  const { calls, api } = recorder();
  await api.events.detail(4211);
  await api.events.dispute(4211, "The value is a valid product name");
  assert.deepEqual(
    calls.map((call) => `${call.method} ${call.url}`),
    [`GET ${BASE}/events/4211`, `POST ${BASE}/events/4211/dispute`],
  );
  assert.deepEqual(calls[1]?.body, { note: "The value is a valid product name" });
});

test("a refusal code of the alert service reaches the caller with its status", async () => {
  const { api } = recorder(409, { error: "conflict", code: "WEBHOOK_DUPLICATE", request_id: "req-1" });
  await assert.rejects(
    api.alerts.webhooks.create("https://hooks.example.com/waf"),
    (error: unknown) =>
      error instanceof ApiError &&
      error.status === 409 &&
      error.code === "WEBHOOK_DUPLICATE" &&
      error.requestId === "req-1",
  );
});

test("an identifier that is not a single path segment is refused before any request", () => {
  const { calls, api } = recorder();
  assert.throws(() => api.alerts.mute("../alert-rules", { minutes: 5, reason: "" }), ApiError);
  assert.throws(() => api.alerts.webhooks.rotate("whk/01"), ApiError);
  assert.equal(calls.length, 0);
});

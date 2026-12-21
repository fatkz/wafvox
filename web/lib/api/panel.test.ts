import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { test } from "node:test";
import { ApiError, createClient } from "./client.ts";
import { createApi } from "./endpoints.ts";

const ORG = "0b8f5a52-5f0e-4f3e-9d53-0d0f5a3a1c11";
const SITE = "33333333-3333-4333-8333-333333333333";
const BASE = `/api/v1/orgs/${ORG}`;
const ALIAS = "ab".repeat(32);
const WINDOW = { from: "2026-12-18T08:00:00Z", to: "2026-12-18T09:00:00Z" };
const RANGE = "from=2026-12-18T08%3A00%3A00Z&to=2026-12-18T09%3A00%3A00Z";

interface Call {
  method: string;
  url: string;
  body: unknown;
}

function recorder(status = 200, answer: unknown = {}) {
  const calls: Call[] = [];
  const client = createClient({
    csrf: () => "csrf_abc",
    organization: () => ORG,
    fetch: async (url, init) => {
      calls.push({
        method: init.method ?? "",
        url,
        body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
      });
      return new Response(JSON.stringify(answer), {
        status,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      });
    },
  });
  return { calls, api: createApi(client) };
}

const lines = (calls: Call[]) => calls.map((call) => `${call.method} ${call.url}`);

test("the context of an event is read from its own route", async () => {
  const { calls, api } = recorder();
  await api.events.context(104);
  assert.deepEqual(lines(calls), [`GET ${BASE}/events/104/context`]);
});

test("events are filtered by the reason code itself, next to route and decision", async () => {
  const { calls, api } = recorder(200, { items: [], next_before: null });
  await api.events.list({ route_id: "search-v1", action: "block", reason: "PAGE_RANGE", limit: 50 });
  assert.equal(
    `${calls[0]?.method} ${calls[0]?.url}`,
    `GET ${BASE}/events?route_id=search-v1&action=block&reason=PAGE_RANGE&limit=50`,
  );
});

test("a session is read by its stored alias with range, scope and paging", async () => {
  const { calls, api } = recorder();
  await api.sessions.get(ALIAS, {});
  await api.sessions.get(ALIAS, { ...WINDOW, site: SITE, environment: "e1", limit: 50, before: 91 });
  assert.deepEqual(lines(calls), [
    `GET ${BASE}/sessions/${ALIAS}`,
    `GET ${BASE}/sessions/${ALIAS}?${RANGE}&site=${SITE}&environment=e1&limit=50&before=91`,
  ]);
});

test("anything that is not a stored alias never leaves the browser", async () => {
  const { calls, api } = recorder();
  for (const raw of [
    "203.0.113.7",
    "session-cookie-value",
    ALIAS.toUpperCase(),
    `${ALIAS}0`,
    "../events",
    "",
  ]) {
    await assert.rejects(
      api.sessions.get(raw, {}),
      (error: unknown) =>
        error instanceof ApiError && error.code === "SESSION_UNKNOWN" && error.status === 404,
      raw,
    );
  }
  assert.equal(calls.length, 0);
});

test("review quality is read with the range, the site and the cursor", async () => {
  const { calls, api } = recorder();
  await api.ai.comparison({ ...WINDOW, site: SITE });
  await api.ai.comparison({});
  await api.ai.missed({ ...WINDOW, site: SITE, limit: 50, after: "smp_9" });
  assert.deepEqual(lines(calls), [
    `GET ${BASE}/ai/comparison?${RANGE}&site=${SITE}`,
    `GET ${BASE}/ai/comparison`,
    `GET ${BASE}/ai/missed?${RANGE}&site=${SITE}&limit=50&after=smp_9`,
  ]);
});

test("deployment markers and the restriction figures have their own traffic routes", async () => {
  const { calls, api } = recorder();
  await api.traffic.markers({ ...WINDOW, environment: "e1", site: SITE });
  await api.traffic.restrictions({ window: "15m", environment: "e1" });
  await api.traffic.restrictions({});
  assert.deepEqual(lines(calls), [
    `GET ${BASE}/traffic/markers?${RANGE}&environment=e1&site=${SITE}`,
    `GET ${BASE}/traffic/restrictions?window=15m&environment=e1`,
    `GET ${BASE}/traffic/restrictions`,
  ]);
});

test("a password is reset in two steps that never name the account in the address", async () => {
  const { calls, api } = recorder(202, { status: "reset_sent" });
  const chosen = ["reset", "check", "phrase"].join("-");
  await api.auth.forgotPassword("dana@example.com");
  await api.auth.resetPassword("rst_link", chosen);
  assert.deepEqual(calls, [
    { method: "POST", url: "/api/v1/auth/password/forgot", body: { email: "dana@example.com" } },
    { method: "POST", url: "/api/v1/auth/password/reset", body: { token: "rst_link", password: chosen } },
  ]);
});

test("an invitation is looked up, accepted by a signed-in user or used to register", async () => {
  const { calls, api } = recorder();
  const chosen = ["invite", "check", "phrase"].join("-");
  await api.invitations.lookup("inv link/1");
  await api.invitations.accept("inv_link");
  await api.invitations.register("inv_link", "Sam Analyst", chosen);
  assert.deepEqual(calls, [
    { method: "GET", url: "/api/v1/invitations/lookup?token=inv+link%2F1", body: undefined },
    { method: "POST", url: "/api/v1/invitations/accept", body: { token: "inv_link" } },
    {
      method: "POST",
      url: "/api/v1/invitations/register",
      body: { token: "inv_link", name: "Sam Analyst", password: chosen },
    },
  ]);
});

test("join tokens are listed, created and revoked under their site", async () => {
  const { calls, api } = recorder();
  await api.agents.joinTokens.list(SITE);
  await api.agents.joinTokens.create(SITE, {
    label: "autoscaling group",
    expires_in_hours: 24,
    max_uses: 10,
  });
  await api.agents.joinTokens.create(SITE, { label: "one host", expires_in_hours: 1 });
  await api.agents.joinTokens.revoke(
    SITE,
    "7f9b0a52-5f0e-4f3e-9d53-0d0f5a3a1c11",
    "Rotated after the rollout",
  );
  await api.agents.joinTokens.revoke(SITE, "7f9b0a52-5f0e-4f3e-9d53-0d0f5a3a1c11", "");
  const tokens = `${BASE}/sites/${SITE}/join-tokens`;
  assert.deepEqual(calls, [
    { method: "GET", url: tokens, body: undefined },
    { method: "POST", url: tokens, body: { label: "autoscaling group", expires_in_hours: 24, max_uses: 10 } },
    { method: "POST", url: tokens, body: { label: "one host", expires_in_hours: 1 } },
    {
      method: "POST",
      url: `${tokens}/7f9b0a52-5f0e-4f3e-9d53-0d0f5a3a1c11/revoke`,
      body: { reason: "Rotated after the rollout" },
    },
    { method: "POST", url: `${tokens}/7f9b0a52-5f0e-4f3e-9d53-0d0f5a3a1c11/revoke`, body: undefined },
  ]);
});

test("an unknown session and a withheld section reach the caller as the server sent them", async () => {
  const unknown = recorder(404, { error: "error", code: "SESSION_UNKNOWN", request_id: "req-1" });
  await assert.rejects(
    unknown.api.sessions.get(ALIAS, {}),
    (error: unknown) => error instanceof ApiError && error.code === "SESSION_UNKNOWN",
  );
  const context = recorder(200, { withheld: ["policy", "restrictions"], policy: null, restrictions: [] });
  const view = await context.api.events.context(7);
  assert.deepEqual(view.withheld, ["policy", "restrictions"]);
  assert.equal(view.policy, null);
});

test("support access is granted to one staff address for a number of hours, listed and revoked", async () => {
  const { calls, api } = recorder(200, { items: [] });
  await api.support.list();
  await api.support.grant({
    staff_email: "staff@example.com",
    reason: "Ticket 4821 on refused logins",
    hours: 24,
  });
  await api.support.revoke("9d0c2c1e-8a1f-4f0e-9a37-2b7a7f0c9d11");
  assert.deepEqual(calls, [
    { method: "GET", url: `${BASE}/support-grants`, body: undefined },
    {
      method: "POST",
      url: `${BASE}/support-grants`,
      body: { staff_email: "staff@example.com", reason: "Ticket 4821 on refused logins", hours: 24 },
    },
    { method: "DELETE", url: `${BASE}/support-grants/9d0c2c1e-8a1f-4f0e-9a37-2b7a7f0c9d11`, body: undefined },
  ]);
});

test("no planned data source is left in the client", () => {
  const { api } = recorder();
  assert.equal("planned" in api, false);
  assert.equal(existsSync(new URL("./planned.ts", import.meta.url)), false);
});

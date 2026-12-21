import assert from "node:assert/strict";
import { test } from "node:test";
import { createClient } from "./client.ts";
import { createApi } from "./endpoints.ts";
import { orderedItems } from "./sitetest.ts";
import type { TestItem, TestOutcome } from "./sitetest.ts";

const ORG = "0b8f5a52-5f0e-4f3e-9d53-0d0f5a3a1c11";
const SITE = "33333333-3333-4333-8333-333333333333";
const RUN = "77777777-7777-4777-8777-777777777777";

function item(n: number, outcome: TestOutcome): TestItem {
  return {
    n,
    method: "GET",
    path: "/search",
    query: "",
    sent: true,
    planned_route: "search-v1",
    field: "query.q",
    word: "word",
    family: "ordinary",
    kind: "harmless",
    value: "kettle",
    expect: "pass",
    outcome,
    status: 200,
    action: "allow",
    would_action: "allow",
    mode: "enforce",
    origin: "policy",
    reason: "POLICY_OK",
    route: "search-v1",
    forwarded: true,
    origin_status: 200,
    ms: 1,
    error: "",
    model: null,
  };
}

test("hostile requests that were let through come first, then the other findings in request order", () => {
  const items = [
    item(0, "harmless_passed"),
    item(1, "attack_refused"),
    item(2, "not_run"),
    item(3, "attack_passed"),
    item(4, "harmless_refused"),
    item(5, "attack_observed"),
    item(6, "attack_passed"),
  ];
  const ordered = orderedItems(items);
  assert.deepEqual(
    ordered.map((entry) => entry.n),
    [3, 6, 4, 5, 2, 1, 0],
  );
  assert.equal(items[0]?.n, 0);
});

test("the protection test is read and started under the site of the organization", async () => {
  const calls: { url: string; method: string; body: unknown }[] = [];
  const client = createClient({
    csrf: () => "csrf_abc",
    organization: () => ORG,
    fetch: async (url, init) => {
      calls.push({ url, method: init.method ?? "", body: init.body });
      return new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } });
    },
  });
  const api = createApi(client);
  await api.protection.view(SITE);
  await api.protection.start(SITE);
  await api.protection.run(SITE, RUN);
  const base = `/api/v1/orgs/${ORG}/sites/${SITE}/protection-test`;
  assert.deepEqual(
    calls.map((call) => `${call.method} ${call.url}`),
    [`GET ${base}`, `POST ${base}/runs`, `GET ${base}/runs/${RUN}`],
  );
  assert.equal(calls[1]?.body, undefined);
});

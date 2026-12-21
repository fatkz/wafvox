import assert from "node:assert/strict";
import { test } from "node:test";
import { createConnection, connectionPassed } from "./connection.ts";
import type { ConnectionTest } from "./connection.ts";
import type { Client } from "./client.ts";

function made(state: ConnectionTest["state"], requests: number): ConnectionTest {
  return {
    id: "t",
    state,
    failure_code: "",
    entry: "shop.example.com:443",
    path: "/orders",
    counter: true,
    created_at: "2026-12-18T09:00:00Z",
    expires_at: "2026-12-18T09:01:30Z",
    finished_at: null,
    result:
      requests === 0
        ? null
        : {
            entry: "shop.example.com:443",
            dialed: "resolved",
            counter: "read",
            requests: [] as never[],
            measured: {},
            evidence: {},
          },
  };
}

test("only a passed test with both requests counts as a routing proof", () => {
  assert.equal(connectionPassed(null), false);
  assert.equal(connectionPassed(made("running", 0)), false);
  assert.equal(connectionPassed(made("failed", 0)), false);
  assert.equal(connectionPassed(made("passed", 1)), false);
});

test("the connection endpoints stay below the site of the selected organization", async () => {
  const seen: { method: string; path: string; body?: unknown }[] = [];
  const client = {
    request: async (options: { method: string; path: string; body?: unknown }) => {
      seen.push({ method: options.method, path: options.path, body: options.body });
      return {};
    },
  } as unknown as Client;
  const connection = createConnection(client, () => "/api/v1/orgs/o1");
  assert.throws(() => connection.show("../other"), { code: "CLIENT_PATH_INVALID" });
  await connection.show("s1");
  await connection.configure("s1", { listener_port: 8443 });
  await connection.start("s1");
  await connection.test("s1", "t1");
  await connection.coverage("s1");
  assert.deepEqual(
    seen.map((item) => `${item.method} ${item.path}`),
    [
      "GET /api/v1/orgs/o1/sites/s1/connection",
      "PUT /api/v1/orgs/o1/sites/s1/connection",
      "POST /api/v1/orgs/o1/sites/s1/connection-tests",
      "GET /api/v1/orgs/o1/sites/s1/connection-tests/t1",
      "GET /api/v1/orgs/o1/sites/s1/coverage",
    ],
  );
  assert.deepEqual(seen[1]?.body, { listener_port: 8443 });
});

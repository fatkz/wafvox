import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError, createClient } from "./client.ts";
import { createApi } from "./endpoints.ts";

const ORG = "0b8f5a52-5f0e-4f3e-9d53-0d0f5a3a1c11";
const PLATFORM = "/api/v1/platform";

interface Call {
  method: string;
  url: string;
  body: unknown;
}

function recorder(status = 200, answer: unknown = {}) {
  const calls: Call[] = [];
  const client = createClient({
    csrf: () => "csrf_abc",
    organization: () => null,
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

test("staff read organizations and granted events without choosing a workspace, and nothing else", async () => {
  const { calls, api } = recorder(200, { items: [] });
  await api.platform.organizations();
  await api.platform.events(ORG);
  await api.platform.health();
  assert.deepEqual(
    calls.map((call) => `${call.method} ${call.url}`),
    [
      `GET ${PLATFORM}/organizations`,
      `GET ${PLATFORM}/organizations/${ORG}/events`,
      `GET ${PLATFORM}/health`,
    ],
  );
  assert.deepEqual(Object.keys(api.platform).sort(), ["events", "health", "organizations"]);
});

test("staff refusals keep their own codes", async () => {
  for (const [status, code] of [
    [404, "NOT_FOUND"],
    [403, "MFA_REQUIRED_FOR_STAFF"],
    [403, "REAUTH_REQUIRED"],
    [403, "SUPPORT_GRANT_REQUIRED"],
    [403, "PERMISSION_DENIED"],
  ] as const) {
    const { api } = recorder(status, { error: "error", code, request_id: "req-1" });
    await assert.rejects(
      api.platform.events(ORG),
      (error: unknown) => error instanceof ApiError && error.status === status && error.code === code,
      code,
    );
  }
});

test("the second sign-in step is enrolled and activated through the account routes", async () => {
  const { calls, api } = recorder(200, { secret: "", otpauth_uri: "", recovery_codes: [] });
  await api.auth.mfaEnroll();
  await api.auth.mfaActivate("123 456");
  assert.deepEqual(calls, [
    { method: "POST", url: "/api/v1/auth/mfa/enroll", body: undefined },
    { method: "POST", url: "/api/v1/auth/mfa/activate", body: { code: "123456" } },
  ]);
});

test("an identifier that is not one path segment never reaches a staff route", () => {
  const { calls, api } = recorder();
  assert.throws(() => api.platform.events("../organizations"), ApiError);
  assert.throws(() => api.platform.events("a/b"), ApiError);
  assert.equal(calls.length, 0);
});

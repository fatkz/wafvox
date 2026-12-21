import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiError,
  buildRequest,
  createClient,
  errorFromBody,
  isApiError,
  parseResponse,
  segment,
} from "./client.ts";
import { createApi } from "./endpoints.ts";

const ORG = "0b8f5a52-5f0e-4f3e-9d53-0d0f5a3a1c11";
const context = { csrf: () => "csrf_abc", organization: () => ORG };

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function recorder(answer: () => Response) {
  const calls: { url: string; init: RequestInit }[] = [];
  const client = createClient({
    ...context,
    fetch: async (url, init) => {
      calls.push({ url, init });
      return answer();
    },
  });
  return { calls, api: createApi(client) };
}

function headers(init: RequestInit): Record<string, string> {
  return init.headers as Record<string, string>;
}

test("read request carries no CSRF header, management path carries the organization header", () => {
  const built = buildRequest(
    { method: "GET", path: "/management/v1/connectors", query: { site_id: "s1", limit: undefined } },
    context,
  );
  assert.equal(built.url, "/management/v1/connectors?site_id=s1");
  assert.equal(built.init.headers["X-Waf-Organization"], ORG);
  assert.equal(built.init.headers["X-CSRF-Token"], undefined);
  assert.equal(built.init.credentials, "same-origin");
  assert.equal(built.init.cache, "no-store");
  assert.equal(built.init.body, undefined);
});

test("write request carries the CSRF header and a JSON body", () => {
  const built = buildRequest({ method: "POST", path: "/api/v1/auth/logout", body: { a: 1 } }, context);
  assert.equal(built.init.headers["X-CSRF-Token"], "csrf_abc");
  assert.equal(built.init.headers["Content-Type"], "application/json");
  assert.equal(built.init.headers["X-Waf-Organization"], undefined);
  assert.equal(built.init.body, '{"a":1}');
});

test("no CSRF header is added without a token", () => {
  const built = buildRequest(
    { method: "POST", path: "/api/v1/auth/login", body: {} },
    { csrf: () => null, organization: () => null },
  );
  assert.equal(built.init.headers["X-CSRF-Token"], undefined);
});

test("management request is not built without a selected organization", () => {
  assert.throws(
    () =>
      buildRequest(
        { method: "GET", path: "/management/v1/providers" },
        { csrf: () => null, organization: () => null },
      ),
    (error) => isApiError(error, "ORGANIZATION_REQUIRED"),
  );
});

test("cross-origin and traversing paths are rejected", () => {
  for (const path of [
    "https://evil.example/api/v1/x",
    "//evil.example/api/v1/",
    "/other",
    "/api/v1/../admin",
  ]) {
    assert.throws(
      () => buildRequest({ method: "GET", path }, context),
      (error) => isApiError(error, "CLIENT_PATH_INVALID"),
    );
  }
  assert.throws(
    () => segment("a/b"),
    (error) => isApiError(error, "CLIENT_PATH_INVALID"),
  );
  assert.throws(
    () => segment(".."),
    (error) => isApiError(error, "CLIENT_PATH_INVALID"),
  );
  assert.equal(segment(ORG), ORG);
});

test("If-Match version is sent in quotes", async () => {
  const { calls, api } = recorder(() => json(200, { id: "c1" }));
  await api.connectors.update("c1", 3, { name: "renamed" });
  assert.equal(calls[0]?.url, "/management/v1/connectors/c1");
  assert.equal(calls[0]?.init.method, "PATCH");
  assert.equal(headers(calls[0]?.init ?? {})["If-Match"], '"3"');
  assert.equal(headers(calls[0]?.init ?? {})["X-CSRF-Token"], "csrf_abc");
  assert.equal(calls[0]?.init.body, '{"name":"renamed"}');
});

test("endpoint helpers build the documented paths and bodies", async () => {
  const { calls, api } = recorder(() => json(200, { providers: null, connectors: null, restrictions: null }));
  assert.deepEqual(await api.connectors.providers(), []);
  assert.deepEqual(await api.connectors.list("s1"), []);
  assert.deepEqual(await api.restrictions.list("s1"), []);
  await api.connectors.test("c1", 2);
  await api.connectors.activate("c1", 2);
  await api.restrictions.approve("p1", "tok");
  await api.connectors.activate("c1", 2, true);
  await api.restrictions.approve("p1", "tok", true);
  await api.restrictions.revoke("r1", "false alarm");
  await api.enforcement.halt("s1", "adds", "incident review");
  await api.enforcement.resume("s1", "review finished");
  await api.enforcement.status("s1");
  await api.auth.reauth("pw", "");
  await api.auth.reauth("pw", "123456");
  await api.fleet.projects();
  const seen = calls.map((call) => `${call.init.method} ${call.url} ${call.init.body ?? ""}`.trim());
  assert.deepEqual(seen, [
    "GET /management/v1/providers",
    "GET /management/v1/connectors?site_id=s1",
    "GET /management/v1/restrictions?site_id=s1",
    'POST /management/v1/connectors/c1/test {"version":2}',
    'POST /management/v1/connectors/c1/activate {"version":2}',
    'POST /management/v1/restrictions/p1/approve {"approval_token":"tok"}',
    'POST /management/v1/connectors/c1/activate {"version":2,"acknowledge_network_wide":true}',
    'POST /management/v1/restrictions/p1/approve {"approval_token":"tok","confirm_network_wide":true}',
    'POST /management/v1/restrictions/r1/revoke {"reason":"false alarm"}',
    'POST /management/v1/enforcement/halt {"site_id":"s1","level":"adds","reason":"incident review"}',
    'POST /management/v1/enforcement/resume {"site_id":"s1","reason":"review finished"}',
    "GET /management/v1/enforcement/status?site_id=s1",
    'POST /api/v1/auth/reauth {"password":"pw"}',
    'POST /api/v1/auth/reauth {"password":"pw","code":"123456"}',
    `GET /api/v1/orgs/${ORG}/projects`,
  ]);
});

test("site choices are assembled from the project, environment and site endpoints", async () => {
  const client = createClient({
    ...context,
    fetch: async (url) => {
      if (url.endsWith("/projects")) {
        return json(200, [{ id: "p1", name: "Store" }]);
      }
      if (url.endsWith("/projects/p1/environments")) {
        return json(200, [{ id: "e1", project_id: "p1", name: "production", kind: "production" }]);
      }
      if (url.endsWith("/environments/e1/sites")) {
        return json(200, [
          { id: "s1", environment_id: "e1", name: "Storefront", hostname: "shop.example.com" },
        ]);
      }
      return json(404, { error: "not_found", code: "NOT_FOUND", request_id: "r" });
    },
  });
  const choices = await createApi(client).fleet.choices();
  assert.equal(choices.length, 1);
  assert.equal(choices[0]?.site.hostname, "shop.example.com");
  assert.equal(choices[0]?.environment.name, "production");
  assert.equal(choices[0]?.project.name, "Store");
});

test("error body maps to code, request id and detail", () => {
  const error = errorFromBody(400, {
    error: "bad_request",
    code: "CONNECTOR_INVALID",
    request_id: "req-1",
    detail: "scope path is invalid",
    field: "scope.path",
  });
  assert.equal(error.status, 400);
  assert.equal(error.code, "CONNECTOR_INVALID");
  assert.equal(error.requestId, "req-1");
  assert.equal(error.detail, "scope path is invalid");
  assert.equal(error.field, "scope.path");
});

test("extra ids are kept, unknown fields are dropped", () => {
  const error = errorFromBody(504, {
    code: "AGENT_TIMEOUT",
    restriction_id: "r-9",
    operation_id: "op-1",
    secret: "x",
  });
  assert.deepEqual({ ...error.extras }, { restriction_id: "r-9", operation_id: "op-1" });
});

test("the refusal class of an address reaches the caller", () => {
  const error = errorFromBody(400, {
    error: "invalid_request",
    code: "ENDPOINT_TARGET_FORBIDDEN",
    request_id: "req-7",
    refusal: "forbidden",
  });
  assert.equal(error.extras.refusal, "forbidden");
  assert.equal(errorFromBody(400, { code: "ENDPOINT_URL_INVALID", refusal: 7 }).extras.refusal, undefined);
});

test("error without a valid code falls back to the HTTP code", () => {
  assert.equal(errorFromBody(502, null).code, "HTTP_502");
  assert.equal(errorFromBody(500, { code: "<script>" }).code, "HTTP_500");
  assert.equal(errorFromBody(403, { code: 7 }).code, "HTTP_403");
});

test("response parsing: 204, JSON, non-JSON error", async () => {
  assert.equal(await parseResponse<void>(new Response(null, { status: 204 })), undefined);
  assert.deepEqual(await parseResponse<{ ok: boolean }>(json(200, { ok: true })), { ok: true });
  await assert.rejects(
    parseResponse(new Response("<html>", { status: 502, headers: { "Content-Type": "text/html" } })),
    (error) => isApiError(error, "HTTP_502"),
  );
  await assert.rejects(
    parseResponse(new Response("ok", { status: 200, headers: { "Content-Type": "text/plain" } })),
    (error) => isApiError(error, "RESPONSE_INVALID"),
  );
  await assert.rejects(
    parseResponse(json(412, { error: "precondition", code: "VERSION_MISMATCH", request_id: "r2" })),
    (error) => isApiError(error, "VERSION_MISMATCH") && error.status === 412,
  );
});

test("network failure becomes NETWORK_FAILED, abort passes through", async () => {
  const failing = createClient({
    ...context,
    fetch: async () => {
      throw new TypeError("fetch failed");
    },
  });
  await assert.rejects(failing.request({ method: "GET", path: "/api/v1/auth/session" }), (error) =>
    isApiError(error, "NETWORK_FAILED"),
  );
  const aborted = createClient({
    ...context,
    fetch: async () => {
      throw new DOMException("aborted", "AbortError");
    },
  });
  await assert.rejects(
    aborted.request({ method: "GET", path: "/api/v1/auth/session" }),
    (error) => error instanceof DOMException && !(error instanceof ApiError),
  );
});

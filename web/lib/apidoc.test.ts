import assert from "node:assert/strict";
import { test } from "node:test";
import { PathError, curl, describeSchema, fillPath, groups, operations, tryInit } from "./apidoc.ts";
import type { ApiDocument, Operation } from "./apidoc.ts";

const DOC: ApiDocument = {
  openapi: "3.1.0",
  tags: [{ name: "Events" }, { name: "Firewall connectors" }],
  paths: {
    "/api/v1/orgs/{org}/events/{id}": {
      get: {
        tags: ["Events"],
        summary: "Read one event",
        operationId: "eventsDetail",
        "x-permission": "event.read",
        "x-auth": "organization",
        security: [{ session: [] }, { managementKey: [] }],
        parameters: [
          { $ref: "#/components/parameters/Organization" },
          { name: "id", in: "path", required: true, schema: { type: "string" } },
          { name: "window", in: "query", required: false, schema: { type: "string" } },
        ],
        responses: {
          "200": {
            description: "OK",
            content: { "application/json": { schema: { $ref: "#/components/schemas/Node" } } },
          },
          "404": {
            description: "Not found",
            content: {
              "application/json": {
                schema: {
                  $ref: "#/components/schemas/Error",
                  properties: { code: { enum: ["EVENT_UNKNOWN"] } },
                },
              },
            },
          },
        },
      },
      delete: {
        tags: ["Events"],
        summary: "Remove",
        "x-auth": "organization",
        security: [{ session: [], csrf: [] }],
        "x-session-only": true,
        parameters: [{ $ref: "#/components/parameters/Organization" }],
        responses: { "204": { description: "No content" } },
      },
    },
    "/management/v1/connectors": {
      get: {
        tags: ["Firewall connectors"],
        summary: "List",
        "x-auth": "organization-header",
        security: [{ session: [] }, { managementKey: [] }],
        parameters: [
          {
            name: "X-Waf-Organization",
            in: "header",
            required: true,
            schema: { type: "string" },
          },
        ],
        responses: { "200": { description: "OK" } },
      },
    },
  },
  components: {
    parameters: { Organization: { name: "org", in: "path", required: true, schema: { type: "string" } } },
    schemas: {
      Node: {
        type: "object",
        required: ["id"],
        properties: {
          id: { type: "string" },
          parent: { oneOf: [{ $ref: "#/components/schemas/Node" }, { type: "null" }] },
        },
      },
      Error: { type: "object", properties: { code: { type: "string" } } },
    },
  },
};

function op(method: string, path: string): Operation {
  const found = operations(DOC).find((item) => item.method === method && item.path === path);
  assert.ok(found);
  return found;
}

test("operations resolve shared parameters, permissions and error codes", () => {
  const detail = op("get", "/api/v1/orgs/{org}/events/{id}");
  assert.deepEqual(
    detail.parameters.map((item) => `${item.in}:${item.name}:${item.required}`),
    ["path:org:true", "path:id:true", "query:window:false"],
  );
  assert.equal(detail.permission, "event.read");
  assert.equal(detail.keyAllowed, true);
  assert.deepEqual(detail.responses.find((item) => item.status === "404")?.codes, ["EVENT_UNKNOWN"]);
  assert.equal(op("delete", "/api/v1/orgs/{org}/events/{id}").keyAllowed, false);
});

test("groups follow the declared tag order and list GET before DELETE", () => {
  const listed = groups(DOC, operations(DOC));
  assert.deepEqual(
    listed.map((group) => group.tag),
    ["Events", "Firewall connectors"],
  );
  assert.deepEqual(
    listed[0]?.operations.map((item) => item.method),
    ["get", "delete"],
  );
});

test("a self-referencing schema is described without endless recursion", () => {
  const node = describeSchema(DOC, { $ref: "#/components/schemas/Node" });
  const parent = node.children.find((child) => child.name === "parent");
  assert.equal(node.children.find((child) => child.name === "id")?.required, true);
  assert.equal(parent?.type, "Node | null");
  assert.deepEqual(parent?.children, []);
});

test("path values are encoded as one segment and dot segments are refused", () => {
  const detail = op("get", "/api/v1/orgs/{org}/events/{id}");
  assert.equal(
    fillPath(detail, { "path:org": "o-1", "path:id": "../../auth/session", "query:window": "1h" }),
    "/api/v1/orgs/o-1/events/..%2F..%2Fauth%2Fsession?window=1h",
  );
  assert.throws(() => fillPath(detail, { "path:org": "o-1", "path:id": ".." }), PathError);
  assert.throws(() => fillPath(detail, { "path:org": "o-1", "path:id": "" }), PathError);
});

test("try requests are same-origin GET requests and refuse writes and header injection", () => {
  const request = tryInit(op("get", "/api/v1/orgs/{org}/events/{id}"), { "path:org": "o", "path:id": "e" });
  assert.equal(request.url, "/api/v1/orgs/o/events/e");
  assert.equal(request.init.method, "GET");
  assert.equal(request.init.mode, "same-origin");
  assert.equal(request.init.credentials, "same-origin");
  assert.equal(request.init.redirect, "error");
  assert.throws(
    () => tryInit(op("delete", "/api/v1/orgs/{org}/events/{id}"), { "path:org": "o", "path:id": "e" }),
    PathError,
  );
  const connectors = op("get", "/management/v1/connectors");
  assert.throws(() => tryInit(connectors, {}), PathError);
  assert.throws(() => tryInit(connectors, { "header:X-Waf-Organization": "a\r\nCookie: x" }), PathError);
  assert.deepEqual(tryInit(connectors, { "header:X-Waf-Organization": "org-1" }).init.headers, {
    Accept: "application/json",
    "X-Waf-Organization": "org-1",
  });
});

test("curl quotes entered values so the shell receives them as one argument", () => {
  const detail = op("get", "/api/v1/orgs/{org}/events/{id}");
  assert.equal(
    curl(detail, "https://panel.example", { "path:org": "o", "path:id": "it's" }),
    `curl --fail-with-body -sS -X GET 'https://panel.example/api/v1/orgs/o/events/it'"'"'s' \\\n  -H "Authorization: Bearer $WAF_KEY"`,
  );
  const remove = curl(op("delete", "/api/v1/orgs/{org}/events/{id}"), "https://panel.example");
  assert.match(remove, /\{org\}/);
  assert.match(remove, /Cookie: __Host-waf_admin=\$WAF_SESSION/);
  assert.match(remove, /X-CSRF-Token: \$WAF_CSRF/);
  assert.doesNotMatch(remove, /Authorization/);
});

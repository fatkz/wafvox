import assert from "node:assert/strict";
import { test } from "node:test";
import type { PolicyParam, PolicyRoute } from "../api/types.ts";
import { offerReview, purposeProblem, reviewFields } from "./model-review.ts";

function text(name: string, change: Partial<PolicyParam> = {}): PolicyParam {
  return { name, type: "string", required: false, multi: false, ...change };
}

function search(method = "GET"): PolicyRoute {
  return {
    id: "items-v1",
    method,
    path: "/items/{id}",
    mode: "observe",
    path_params: [text("id", { required: true })],
    query: [
      text("q", { max_length: 200, deny: ["control"] }),
      text("tags", { multi: true }),
      { name: "page", type: "integer", required: false, multi: false, minimum: 1 },
      text("x".repeat(65)),
      text("y".repeat(64)),
    ],
    additional_query: "reject",
    headers: [text("X-Trace")],
  };
}

function assistant(): PolicyRoute {
  return {
    id: "assistant-v1",
    method: "POST",
    path: "/assistant",
    mode: "observe",
    query: null,
    additional_query: "reject",
    body: {
      kind: "json",
      max_bytes: 8192,
      required: true,
      additional: "reject",
      fields: [
        text("prompt", { required: true }),
        { name: "count", type: "integer", required: false, multi: false },
      ],
    },
    response: { fields: ["answer"] },
  };
}

function reasons(route: PolicyRoute): Record<string, string | null> {
  return Object.fromEntries(reviewFields(route).map((field) => [field.key, field.reason]));
}

test("every parameter is listed with the reason the server would refuse it for review", () => {
  assert.deepEqual(reasons(search()), {
    "path.id": null,
    "query.q": null,
    "query.tags": "multi",
    "query.page": "type",
    [`query.${"x".repeat(65)}`]: "name",
    [`query.${"y".repeat(64)}`]: null,
    "header.X-Trace": "header",
  });
  assert.deepEqual(reasons(assistant()), { "body.prompt": null, "body.count": "type" });
});

test("query and path parameters of HEAD and OPTIONS routes cannot be offered", () => {
  for (const method of ["HEAD", "OPTIONS"]) {
    const listed = reasons(search(method));
    assert.equal(listed["path.id"], "method");
    assert.equal(listed["query.q"], "method");
    assert.equal(listed["query.page"], "type");
    assert.equal(listed["header.X-Trace"], "header");
  }
});

test("a listed field points at its parameter so the update reaches the right place", () => {
  const field = reviewFields(search()).find((item) => item.key === "query.q");
  assert.equal(field?.place, "query");
  assert.equal(field?.index, 0);
  assert.equal(field?.param.name, "q");
});

test("offering a parameter sets review and the trimmed purpose and keeps everything else", () => {
  const route = assistant();
  const result = offerReview(route, { place: "body", index: 0 }, "  Free text product search term  ");
  assert.ok("route" in result);
  assert.deepEqual(result.route.body?.fields?.[0], {
    ...text("prompt", { required: true }),
    review: true,
    purpose: "Free text product search term",
  });
  assert.deepEqual(result.route.body?.fields?.[1], route.body?.fields?.[1]);
  assert.equal(result.route.body?.max_bytes, 8192);
  assert.deepEqual(result.route.response, { fields: ["answer"] });
  assert.equal(route.body?.fields?.[0]?.review, undefined);

  const query = offerReview(search(), { place: "query", index: 0 }, "Search term");
  assert.ok("route" in query);
  assert.equal(query.route.query?.[0]?.review, true);
  assert.deepEqual(query.route.query?.[0]?.deny, ["control"]);
  assert.equal(query.route.path_params?.[0]?.review, undefined);

  const path = offerReview(search(), { place: "path_params", index: 0 }, "Item identifier");
  assert.ok("route" in path);
  assert.equal(path.route.path_params?.[0]?.purpose, "Item identifier");
});

test("turning review off removes both review and purpose", () => {
  const offered = assistant();
  const fields = offered.body?.fields ?? [];
  fields[0] = { ...text("prompt", { required: true }), review: true, purpose: "Prompt" };
  const off = offerReview(offered, { place: "body", index: 0 }, null);
  assert.ok("route" in off);
  const field = off.route.body?.fields?.[0] ?? {};
  assert.equal("review" in field, false);
  assert.equal("purpose" in field, false);
  assert.deepEqual(off.route, assistant());
  assert.equal(offered.body?.fields?.[0]?.review, true);
});

test("an empty, long or multi-line purpose is refused before anything is sent", () => {
  const route = assistant();
  assert.deepEqual(offerReview(route, { place: "body", index: 0 }, "   "), { problem: "empty" });
  assert.deepEqual(offerReview(route, { place: "body", index: 0 }, "a".repeat(301)), { problem: "invalid" });
  assert.deepEqual(offerReview(route, { place: "body", index: 0 }, "first\nsecond"), { problem: "invalid" });
  assert.equal(purposeProblem(""), "empty");
  assert.equal(purposeProblem("\u{1F50D}".repeat(300)), null);
  assert.equal(purposeProblem(` ${"a".repeat(300)} `), null);
  assert.equal(purposeProblem("tab\rreturn"), "invalid");
  assert.equal(purposeProblem("nul\u0000"), "invalid");
});

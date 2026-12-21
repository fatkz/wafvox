import assert from "node:assert/strict";
import { test } from "node:test";
import type { AssistResult, GroupParam, ModelAssist, PolicyParam, PolicyRoute } from "../api/types.ts";
import { adoptSuggestion, limitText, modelState, routeDifferences } from "./model-suggestion.ts";
import {
  MAX_HAND_PARAMS,
  assistRequest,
  editedRow,
  leftOut,
  mergedParams,
  paramList,
  rowsValid,
} from "./route-group.ts";

const q: PolicyParam = {
  name: "q",
  type: "string",
  required: true,
  multi: false,
  min_length: 1,
  max_length: 100,
  deny: ["html_tag"],
};
const page: PolicyParam = {
  name: "page",
  type: "integer",
  required: false,
  multi: false,
  minimum: 1,
  maximum: 100,
};
const draft = { understood: [], unsupported: [], query: [q, page], path_params: [], body: [] };
const stated: GroupParam[] = [
  { in: "query", source: "text", param: q },
  { in: "query", source: "text", param: page },
];

function route(change: Partial<PolicyRoute>): PolicyRoute {
  return {
    id: "search-v1",
    method: "GET",
    path: "/search",
    mode: "enforce",
    query: [q, page],
    additional_query: "reject",
    ...change,
  };
}

function assist(change: Partial<ModelAssist>): ModelAssist {
  return {
    used: false,
    provider: "local",
    cost: "0.000000",
    route: null,
    notes: [],
    examples: [],
    ...change,
  };
}

function answer(model?: ModelAssist | null): AssistResult {
  return {
    draft,
    route: route({}),
    routes: [{ method: "GET", id: "search-v1", route: route({}), replaces: false }],
    params: stated,
    ...(model === undefined ? {} : { assist: model }),
  };
}

const base = { method: "GET", path: "/search", params: stated };

test("a model route equal to the rule-based draft has no differences", () => {
  assert.deepEqual(routeDifferences(base, route({})), []);
  assert.deepEqual(routeDifferences(base, route({ id: "other", mode: "observe", description: "x" })), []);
});

test("added and missing parameters are listed with their place", () => {
  const sort: PolicyParam = { name: "sort", type: "string", required: false, multi: false, enum: ["name"] };
  const trace: PolicyParam = { name: "X-Trace", type: "string", required: false, multi: false };
  const found = routeDifferences(base, route({ query: [q, sort], headers: [trace] }));
  assert.deepEqual(found, [
    { kind: "added", in: "query", param: sort },
    { kind: "added", in: "header", param: trace },
    { kind: "missing", in: "query", param: page },
  ]);
});

test("a changed parameter names each field that differs with both values", () => {
  const found = routeDifferences(
    base,
    route({
      query: [
        { ...q, max_length: 50, deny: ["html_tag", "control"], enum: ["a", "b"] },
        { name: "page", type: "number", required: true, multi: true, minimum: 1 },
      ],
    }),
  );
  assert.deepEqual(found, [
    {
      kind: "changed",
      in: "query",
      name: "q",
      changes: [
        { field: "limits", before: "1–100", after: "1–50" },
        { field: "values", before: "", after: "a, b" },
        { field: "checks", before: "html_tag", after: "html_tag, control" },
      ],
    },
    {
      kind: "changed",
      in: "query",
      name: "page",
      changes: [
        { field: "type", before: "integer", after: "number" },
        { field: "required", before: "false", after: "true" },
        { field: "multi", before: "false", after: "true" },
        { field: "limits", before: "1–100", after: "≥ 1" },
      ],
    },
  ]);
});

test("limits are written as a range, one bound or nothing", () => {
  assert.equal(limitText(q), "1–100");
  assert.equal(limitText({ ...page, minimum: undefined }), "≤ 100");
  assert.equal(limitText({ ...page, maximum: undefined }), "≥ 1");
  assert.equal(limitText({ name: "f", type: "boolean", required: false, multi: false }), "");
  assert.equal(limitText({ name: "n", type: "integer", required: false, multi: false, minimum: 0 }), "≥ 0");
});

test("a different method or path is listed first and header names ignore case", () => {
  const header: PolicyParam = { name: "x-trace", type: "string", required: false, multi: false };
  const withHeader = {
    ...base,
    params: [...stated, { in: "header" as const, source: "hand" as const, param: header }],
  };
  assert.deepEqual(
    routeDifferences(
      withHeader,
      route({ method: "POST", path: "/find", headers: [{ ...header, name: "X-Trace" }] }),
    ),
    [
      { kind: "method", before: "GET", after: "POST" },
      { kind: "path", before: "/search", after: "/find" },
    ],
  );
  assert.equal(
    routeDifferences({ ...base, params: [{ in: "body", param: q }] }, route({ query: [q] })).length,
    2,
  );
});

test("body fields of the model route are compared as body parameters", () => {
  const note: PolicyParam = { name: "note", type: "string", required: true, multi: false, max_length: 200 };
  const model = route({
    method: "POST",
    query: [],
    body: { kind: "json", max_bytes: 65536, required: true, additional: "reject", fields: [note] },
  });
  assert.deepEqual(routeDifferences({ method: "POST", path: "/search", params: [] }, model), [
    { kind: "added", in: "body", param: note },
  ]);
});

test("an answer without the field, or with null, gives no block", () => {
  assert.deepEqual(modelState(answer(), "/search"), { kind: "none" });
  assert.deepEqual(modelState(answer(null), "/search"), { kind: "none" });
  assert.deepEqual(modelState(null, "/search"), { kind: "none" });
});

test("every reason the control plane gives maps to one short class and keeps its code", () => {
  const cases: [string, string][] = [
    ["DRAFT_ASSIST_DISABLED", "off"],
    ["LOCAL_PROVIDER", "off"],
    ["EXTERNAL_CALLS_DISABLED", "off"],
    ["PRIVACY_CONFIRMATION_REQUIRED", "setup"],
    ["MONTHLY_CAP_REQUIRED", "setup"],
    ["PROVIDER_KEY_MISSING", "setup"],
    ["PROVIDER_CONNECTION_MISSING", "setup"],
    ["PROVIDER_KEY_UNREADABLE", "setup"],
    ["BUDGET_EXCEEDED", "cap"],
    ["REQUEST_NOT_SUPPORTED", "unsupported"],
    ["ASSIST_UNAVAILABLE", "failed"],
    ["PROVIDER_UNAUTHORIZED", "failed"],
    ["PROVIDER_RATE_LIMITED", "failed"],
    ["PROVIDER_INVALID_RESPONSE", "failed"],
    ["SOMETHING_NEW", "failed"],
    ["", "failed"],
  ];
  for (const [code, reason] of cases) {
    assert.deepEqual(modelState(answer(assist({ reason: code })), "/search"), {
      kind: "reason",
      reason,
      code,
    });
  }
  assert.deepEqual(modelState(answer(assist({})), "/search"), { kind: "reason", reason: "failed", code: "" });
});

test("a used model whose route does not compile is reported as refused with the detail", () => {
  assert.deepEqual(
    modelState(answer(assist({ used: true, route_detail: "search-v1: enum too long" })), "/search"),
    { kind: "refused", detail: "search-v1: enum too long" },
  );
});

test("a used model with a route carries the route and its differences from the rule-based draft", () => {
  const model = route({ query: [{ ...q, max_length: 50 }] });
  const state = modelState(answer(assist({ used: true, provider: "openai", route: model })), "/search");
  assert.equal(state.kind, "suggestion");
  assert.deepEqual(state.kind === "suggestion" ? state.differences.map((item) => item.kind) : [], [
    "changed",
    "missing",
  ]);
  const same = modelState(answer(assist({ used: true, route: route({}) })), "/search");
  assert.deepEqual(same.kind === "suggestion" ? same.differences : null, []);
});

test("the base falls back to the single route and the typed path when the group is absent", () => {
  const single: AssistResult = { draft, route: null, assist: assist({ used: true, route: route({}) }) };
  const state = modelState(single, "/other");
  assert.deepEqual(state.kind === "suggestion" ? state.differences : null, [
    { kind: "path", before: "/other", after: "/search" },
    { kind: "added", in: "query", param: q },
    { kind: "added", in: "query", param: page },
  ]);
});

test("using the suggestion turns the model route into editable rows marked as model rows", () => {
  const sort: PolicyParam = {
    name: "sort",
    type: "string",
    required: false,
    multi: false,
    enum: ["name", "price"],
  };
  const id: PolicyParam = { name: "id", type: "integer", required: true, multi: false, minimum: 1 };
  const model = route({ path: "/items/{id}", path_params: [id], query: [{ ...q, max_length: 50 }, sort] });
  const adopted = adoptSuggestion(model, draft);
  assert.equal(adopted.path, "/items/{id}");
  assert.equal(adopted.method, "GET");
  assert.deepEqual(
    adopted.rows.map(
      (row) => `${row.key}:${row.in}.${row.name}:${row.type}:${row.min}-${row.max}:${row.values}`,
    ),
    [
      "model:1:path.id:integer:1-:",
      "model:2:query.q:string:1-50:",
      "model:3:query.sort:string:-:name, price",
    ],
  );
  assert.ok(adopted.rows.every((row) => row.model === true));
  assert.deepEqual(adopted.rows[1]?.origin, { in: "query", name: "q" });
  assert.equal(adopted.rows[2]?.origin, null);
  assert.deepEqual(adopted.removed, [
    { in: "query", name: "q" },
    { in: "query", name: "page" },
  ]);
  assert.equal(rowsValid(adopted.rows), true);
  assert.deepEqual(
    paramList(draft, adopted.removed, adopted.rows).map(
      (item) => `${item.row.in}.${item.row.name}=${item.source}`,
    ),
    ["query.q=model", "path.id=model", "query.sort=model"],
  );
  assert.deepEqual(
    mergedParams(draft, adopted.removed, adopted.rows).map(
      (item) => `${item.in}.${item.param.name}=${item.source}`,
    ),
    ["path.id=model", "query.q=model", "query.sort=model"],
  );
  assert.deepEqual(leftOut(draft, adopted.removed, adopted.rows), [{ in: "query", name: "page" }]);
});

test("model rows go out in the same request shape as hand rows and carry no marker", () => {
  const model = route({ query: [{ ...q, max_length: 50 }] });
  const adopted = adoptSuggestion(model, draft);
  const request = assistRequest({
    text: "t",
    id: "search-v1",
    path: "/search",
    methods: ["GET"],
    rows: adopted.rows,
    removed: adopted.removed,
  });
  assert.deepEqual(request.params, [
    {
      in: "query",
      param: {
        name: "q",
        type: "string",
        required: true,
        multi: false,
        min_length: 1,
        max_length: 50,
        deny: ["html_tag"],
      },
    },
  ]);
  assert.deepEqual(request.remove, [
    { in: "query", name: "q" },
    { in: "query", name: "page" },
  ]);
});

test("editing a model row makes it a hand row", () => {
  const adopted = adoptSuggestion(route({ query: [q] }), draft);
  const first = adopted.rows[0];
  assert.ok(first);
  const edited = editedRow(first, { max: "20" });
  assert.equal(edited.max, "20");
  assert.equal(edited.key, first.key);
  assert.equal("model" in edited, false);
  assert.deepEqual(
    paramList(draft, adopted.removed, [edited]).map((item) => item.source),
    ["hand"],
  );
  assert.deepEqual(
    mergedParams(draft, adopted.removed, [edited]).map((item) => item.source),
    ["hand"],
  );
});

test("model output is never trusted: bad names are flagged like hand input and the row count is capped", () => {
  const bad: PolicyParam = { name: "<b>x</b>", type: "string", required: false, multi: false };
  const twice = adoptSuggestion(route({ query: [bad, q, q] }), null);
  assert.equal(rowsValid(twice.rows), false);
  assert.deepEqual(twice.removed, []);
  const many = Array.from({ length: MAX_HAND_PARAMS + 5 }, (_, index) => ({ ...q, name: `p${index}` }));
  assert.equal(adoptSuggestion(route({ query: many }), null).rows.length, MAX_HAND_PARAMS);
});

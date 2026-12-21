import assert from "node:assert/strict";
import { test } from "node:test";
import type { PolicyParam } from "../api/types.ts";
import {
  ROUTE_METHODS,
  assistRequest,
  emptyRow,
  groupRouteId,
  idProblem,
  leftOut,
  paramList,
  mergedParams,
  missingPlaceholders,
  pathProblem,
  rowFromParam,
  rowIssues,
  rowParam,
  textParams,
  toggleMethod,
} from "./route-group.ts";
import type { ParamRow } from "./route-group.ts";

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

function row(change: Partial<ParamRow>): ParamRow {
  return { ...emptyRow("k1"), ...change };
}

test("the method list offers the seven methods of the policy model and keeps their order when toggled", () => {
  assert.deepEqual([...ROUTE_METHODS], ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
  assert.deepEqual(toggleMethod(["GET"], "DELETE", true), ["GET", "DELETE"]);
  assert.deepEqual(toggleMethod(["DELETE"], "GET", true), ["GET", "DELETE"]);
  assert.deepEqual(toggleMethod(["GET", "DELETE"], "GET", false), ["DELETE"]);
  assert.deepEqual(toggleMethod(["GET"], "GET", true), ["GET"]);
});

test("route IDs of a group match the control plane", () => {
  assert.equal(groupRouteId("items-v1", "GET", false), "items-v1");
  assert.equal(groupRouteId("items-v1", "GET", true), "items-get-v1");
  assert.equal(groupRouteId("items-v12", "DELETE", true), "items-delete-v12");
  assert.equal(groupRouteId("items", "OPTIONS", true), "items-options");
  assert.equal(groupRouteId("v1", "PATCH", true), "v1-patch");
  assert.equal(groupRouteId("items-v", "HEAD", true), "items-v-head");
});

test("a row becomes a parameter with the limits of its type", () => {
  assert.deepEqual(rowParam(row({ name: " note ", type: "string", required: true, min: "1", max: "200" })), {
    name: "note",
    type: "string",
    required: true,
    multi: false,
    min_length: 1,
    max_length: 200,
  });
  assert.deepEqual(rowParam(row({ name: "page", type: "integer", min: "1", max: "" })), {
    name: "page",
    type: "integer",
    required: false,
    multi: false,
    minimum: 1,
  });
  assert.deepEqual(rowParam(row({ name: "sort", type: "string", values: " name, price ,, " })), {
    name: "sort",
    type: "string",
    required: false,
    multi: false,
    enum: ["name", "price"],
  });
  assert.deepEqual(rowParam(row({ name: "dry_run", type: "boolean", min: "1", max: "2", values: "a" })), {
    name: "dry_run",
    type: "boolean",
    required: false,
    multi: false,
  });
});

test("editing a parameter of the text keeps what the row does not show, as long as the type stays", () => {
  const edited = { ...rowFromParam("query", q, "k1", { in: "query", name: "q" }), max: "20" };
  assert.deepEqual(rowParam(edited), { ...q, max_length: 20 });
  assert.deepEqual(edited.origin, { in: "query", name: "q" });
  const retyped = { ...edited, type: "integer", min: "", max: "" };
  assert.deepEqual(rowParam(retyped), { name: "q", type: "integer", required: true, multi: false });
  const shown = rowFromParam("query", { ...page, enum: ["1", "2"] }, "k2", null);
  assert.deepEqual([shown.min, shown.max, shown.values, shown.required], ["1", "100", "1, 2", false]);
});

test("a row reports what is wrong with it", () => {
  assert.deepEqual(rowIssues(row({ name: "q", max: "100" }), []), {});
  assert.deepEqual(rowIssues(row({ name: "" }), []), { name: "nameRequired" });
  assert.deepEqual(rowIssues(row({ name: "bad name" }), []), { name: "nameInvalid" });
  assert.deepEqual(rowIssues(row({ name: "X_Trace", in: "header" }), []), { name: "nameInvalid" });
  assert.deepEqual(rowIssues(row({ name: "X-Trace", in: "header" }), []), {});
  assert.deepEqual(rowIssues(row({ name: "q", min: "1.5" }), []), { min: "whole" });
  assert.deepEqual(rowIssues(row({ name: "q", max: "5000" }), []), { max: "length" });
  assert.deepEqual(rowIssues(row({ name: "q", min: "9", max: "3" }), []), { max: "range" });
  assert.deepEqual(rowIssues(row({ name: "n", type: "integer", min: "-5", max: "5000" }), []), {});
  assert.deepEqual(rowIssues(row({ name: "flag", type: "boolean", min: "x" }), []), {});
  const first = row({ key: "a", name: "q" });
  const second = row({ key: "b", name: "q" });
  const third = row({ key: "c", name: "q", in: "body" });
  assert.deepEqual(rowIssues(second, [first, second, third]), { name: "duplicate" });
  assert.deepEqual(rowIssues(third, [first, second, third]), {});
  const upper = row({ key: "d", name: "X-Trace", in: "header" });
  const lower = row({ key: "e", name: "x-trace", in: "header" });
  assert.deepEqual(rowIssues(lower, [upper, lower]), { name: "duplicate" });
  const many = Array.from({ length: 65 }, (_, index) => `v${index}`).join(",");
  assert.deepEqual(rowIssues(row({ name: "q", values: many }), []), { values: "values" });
});

test("hand rows win over the text, removed text parameters stay out, and the list is ordered by place", () => {
  assert.deepEqual(
    textParams(draft, [], []).map((item) => `${item.in}.${item.param.name}`),
    ["query.q", "query.page"],
  );
  const rows = [
    row({ key: "a", name: "q", max: "20" }),
    row({ key: "b", name: "note", in: "body" }),
    row({ key: "c", name: "id", in: "path", type: "integer", required: true }),
    row({ key: "d", name: "X-Api-Version", in: "header" }),
  ];
  const removed = [{ in: "query" as const, name: "page" }];
  assert.deepEqual(textParams(draft, removed, rows), []);
  assert.deepEqual(
    mergedParams(draft, removed, rows).map((item) => `${item.in}.${item.param.name}=${item.source}`),
    ["path.id=hand", "query.q=hand", "header.X-Api-Version=hand", "body.note=hand"],
  );
  assert.deepEqual(
    mergedParams(draft, [], [rows[1] as ParamRow]).map(
      (item) => `${item.in}.${item.param.name}=${item.source}`,
    ),
    ["query.q=text", "query.page=text", "body.note=hand"],
  );
  assert.deepEqual(mergedParams(null, [], []), []);
});

test("an edited text parameter keeps its place in the list and a removed one can be restored", () => {
  const listed = paramList(draft, [], []);
  assert.deepEqual(
    listed.map((item) => `${item.row.key}=${item.source}`),
    ["text:query:q=text", "text:query:page=text"],
  );
  const pageRow = listed[1]?.row as ParamRow;
  assert.deepEqual(pageRow.origin, { in: "query", name: "page" });
  const adopted = { ...pageRow, name: "p", max: "50" };
  const removed = [{ in: "query" as const, name: "page" }];
  const added = row({ key: "new", name: "sort" });
  assert.deepEqual(
    paramList(draft, removed, [added, adopted]).map(
      (item) => `${item.row.key}:${item.row.name}=${item.source}`,
    ),
    ["text:query:q:q=text", "text:query:page:p=hand", "new:sort=hand"],
  );
  assert.deepEqual(leftOut(draft, removed, [added, adopted]), []);
  assert.deepEqual(leftOut(draft, removed, [added]), removed);
  assert.deepEqual(
    paramList(draft, removed, [added]).map((item) => item.row.key),
    ["text:query:q", "new"],
  );
  assert.deepEqual(
    paramList(draft, [], [row({ key: "mine", name: "q", max: "20" })]).map(
      (item) => `${item.row.key}=${item.source}`,
    ),
    ["text:query:page=text", "mine=hand"],
  );
  assert.deepEqual(leftOut(draft, [{ in: "body", name: "gone" }], []), []);
});

test("path placeholders without a path parameter are found", () => {
  const params = mergedParams(null, [], [row({ name: "id", in: "path" })]);
  assert.deepEqual(missingPlaceholders("/shops/{shop}/items/{id}", params), ["shop"]);
  assert.deepEqual(missingPlaceholders("/items", params), []);
  assert.deepEqual(missingPlaceholders("/items/{id}", []), ["id"]);
});

test("path and route ID are checked before the request is sent", () => {
  assert.equal(pathProblem("/items/{id}"), "");
  assert.equal(pathProblem("/"), "");
  assert.equal(pathProblem(""), "pathRequired");
  assert.equal(pathProblem("items"), "pathInvalid");
  assert.equal(pathProblem("/items/{ID}"), "pathInvalid");
  assert.equal(pathProblem("/items?x=1"), "pathInvalid");
  assert.equal(idProblem("items-v1", ["GET", "DELETE"]), "");
  assert.equal(idProblem("", ["GET"]), "idRequired");
  assert.equal(idProblem("Items", ["GET"]), "idInvalid");
  assert.equal(idProblem("a".repeat(63), ["GET"]), "");
  assert.equal(idProblem("a".repeat(63), ["GET", "DELETE"]), "idInvalid");
});

test("the request carries the chosen methods, the hand rows and the removed text parameters", () => {
  assert.deepEqual(
    assistRequest({
      text: "  Item list.  ",
      id: " items-v1 ",
      path: " /items ",
      methods: ["GET", "DELETE"],
      rows: [row({ key: "a", name: "q", max: "20" })],
      removed: [{ in: "query", name: "page" }],
    }),
    {
      text: "Item list.",
      id: "items-v1",
      path: "/items",
      methods: ["GET", "DELETE"],
      params: [
        { in: "query", param: { name: "q", type: "string", required: false, multi: false, max_length: 20 } },
      ],
      remove: [{ in: "query", name: "page" }],
    },
  );
});

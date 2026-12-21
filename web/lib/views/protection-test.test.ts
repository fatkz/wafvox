import assert from "node:assert/strict";
import { test } from "node:test";
import tr from "../../locales/tr.json" with { type: "json" };
import type { TestModel } from "../api/sitetest.ts";
import { modelText } from "./protection-test.ts";

function part(change: Partial<TestModel>): TestModel {
  return { state: "scored", score: 0, field: "query.q", would_block: false, blocked: false, ...change };
}

test("the model column shows the score and whether the model blocked or would block", () => {
  assert.equal(modelText(part({ score: 0.93, would_block: true, blocked: true }), "en"), "0.93, blocked");
  assert.equal(modelText(part({ score: 0.931, would_block: true }), "en"), "0.93, would block");
  assert.equal(modelText(part({ score: 0.12 }), "en"), "0.12");
  assert.equal(modelText(part({ score: 0 }), "en"), "0.00");
  assert.equal(
    modelText(part({ score: 0.93, would_block: true }), "tr"),
    tr["test.model.flagged"].replace("{score}", "0,93"),
  );
  assert.equal(
    modelText(part({ score: 0.93, would_block: true, blocked: true }), "tr"),
    tr["test.model.blocked"].replace("{score}", "0,93"),
  );
});

test("the model column names why there is no score", () => {
  assert.equal(modelText(part({ state: "not_asked", field: "" }), "en"), "not asked");
  assert.equal(modelText(part({ state: "unavailable", score: 0.4 }), "en"), "unavailable");
  assert.equal(modelText(part({ state: "refused" }), "en"), "not permitted");
  assert.equal(modelText(part({ state: "unjudged", would_block: true, blocked: true }), "en"), "not judged");
  assert.equal(modelText(part({ state: "sideways" }), "en"), "unknown");
  assert.equal(modelText(part({ state: "not_asked" }), "tr"), tr["testModel.not_asked"]);
  assert.equal(modelText(null, "en"), "—");
  assert.equal(modelText(undefined, "tr"), "—");
});

import assert from "node:assert/strict";
import { test } from "node:test";
import { EXAMPLE_ROUTE, SCENARIOS, evaluate, requestLine, scenarioById } from "./simulation.ts";
import type { Scenario } from "./simulation.ts";

test("the three fixed examples all target GET /search", () => {
  assert.deepEqual(
    SCENARIOS.map((item) => item.id),
    ["product-search", "invalid-page", "observe-mode"],
  );
  assert.equal(`${EXAMPLE_ROUTE.method} ${EXAMPLE_ROUTE.path}`, "GET /search");
  for (const scenario of SCENARIOS) {
    assert.match(requestLine(EXAMPLE_ROUTE, scenario), /^GET \/search\?/);
  }
});

test("a valid product search is allowed and reaches the origin", () => {
  const verdict = evaluate(EXAMPLE_ROUTE, scenarioById("product-search"));
  assert.equal(verdict.action, "allow");
  assert.equal(verdict.status, 200);
  assert.equal(verdict.reason, "NONE");
  assert.equal(verdict.reachedOrigin, true);
  assert.equal(verdict.policy, "search-v1 · rev-7");
});

test("an out-of-range page is blocked with the field rule reason and never reaches the origin", () => {
  const verdict = evaluate(EXAMPLE_ROUTE, scenarioById("invalid-page"));
  assert.equal(verdict.action, "block");
  assert.equal(verdict.status, 400);
  assert.equal(verdict.reason, "PAGE_RANGE");
  assert.equal(verdict.ruleId, "page-range-v1");
  assert.equal(verdict.field, "query.page");
  assert.equal(verdict.origin, "contract");
  assert.equal(verdict.reachedOrigin, false);
});

test("in observe mode the violation is recorded but the request passes", () => {
  const verdict = evaluate(EXAMPLE_ROUTE, scenarioById("observe-mode"));
  assert.equal(verdict.mode, "observe");
  assert.equal(verdict.action, "allow");
  assert.equal(verdict.wouldAction, "block");
  assert.equal(verdict.status, 200);
  assert.equal(verdict.reason, "SECURITY_XSS");
  assert.equal(verdict.field, "query.q");
  assert.equal(verdict.reachedOrigin, true);
});

test("the same example gives the same answer on every run and the data cannot be changed", () => {
  for (const scenario of SCENARIOS) {
    const first = evaluate(EXAMPLE_ROUTE, scenario);
    for (let run = 0; run < 5; run += 1) {
      assert.deepEqual(evaluate(EXAMPLE_ROUTE, scenario), first);
    }
  }
  assert.throws(() => {
    (SCENARIOS as Scenario[]).push({ id: "product-search", mode: "enforce", query: [] });
  });
  assert.throws(() => Object.assign(EXAMPLE_ROUTE, { path: "/other" }));
});

test("the evaluator applies type, length and required checks, and enforce mode blocks a tag", () => {
  const enforce = (query: [string, string][]) =>
    evaluate(EXAMPLE_ROUTE, { id: "product-search", mode: "enforce", query });
  assert.equal(
    enforce([
      ["q", "a"],
      ["page", "x1"],
    ]).reason,
    "PAGE_TYPE",
  );
  assert.equal(
    enforce([
      ["q", "a"],
      ["page", "101"],
    ]).reason,
    "PAGE_RANGE",
  );
  assert.equal(enforce([["q", "a".repeat(101)]]).reason, "Q_LENGTH");
  assert.equal(enforce([["page", "3"]]).reason, "Q_REQUIRED");
  const tag = enforce([["q", "<b>x</b>"]]);
  assert.equal(tag.action, "block");
  assert.equal(tag.status, 403);
  assert.equal(tag.origin, "security");
  assert.equal(enforce([["q", "a < b"]]).action, "allow");
});

test("an unknown example id falls back to the first example", () => {
  assert.equal(scenarioById("https://example.test/target").id, "product-search");
});

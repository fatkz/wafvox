import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { TEXT_MINIMUM, TEXT_PAIRS, UI_MINIMUM, UI_PAIRS } from "./contrast.ts";
import { checkPairs, contrastRatio, parseHex, parseTokens } from "./contrast.ts";

const css = readFileSync(join(import.meta.dirname, "..", "..", "app", "globals.css"), "utf8");
const tokens = parseTokens(css);

test("the contrast formula matches the WCAG reference values", () => {
  assert.equal(Math.round(contrastRatio("#000000", "#ffffff") * 100) / 100, 21);
  assert.equal(contrastRatio("#777", "#777777"), 1);
  assert.equal(Math.round(contrastRatio("#767676", "#ffffff") * 100) / 100, 4.54);
  assert.deepEqual(parseHex("#0b101599"), [11, 16, 21]);
  assert.throws(() => parseHex("teal"));
});

test("the dark theme starts from the specified graphite palette", () => {
  const dark = (name: string) => tokens[name]?.dark.toLowerCase();
  assert.equal(dark("bg"), "#0b1015");
  assert.equal(dark("surface"), "#121a21");
  assert.equal(dark("line"), "#26343e");
  assert.equal(dark("fg"), "#eaf2f5");
  assert.equal(dark("muted"), "#9eb0be");
  assert.equal(dark("accent"), "#60e6bd");
});

test("every text pair meets WCAG 2.2 AA in the light and the dark theme", () => {
  assert.deepEqual(checkPairs(tokens, TEXT_PAIRS, TEXT_MINIMUM), []);
});

test("borders of controls, the focus ring and chart series meet the 3:1 non-text minimum", () => {
  assert.deepEqual(checkPairs(tokens, UI_PAIRS, UI_MINIMUM), []);
});

test("a failing pair is reported with its theme and ratio", () => {
  const sample = {
    front: { light: "#9aa3a9", dark: "#eaf2f5" },
    back: { light: "#ffffff", dark: "#0b1015" },
  };
  const failures = checkPairs(sample, [["front", "back"]], TEXT_MINIMUM);
  assert.equal(failures.length, 1);
  assert.equal(failures[0]?.theme, "light");
  assert.ok((failures[0]?.ratio ?? 0) < TEXT_MINIMUM);
  assert.throws(() => checkPairs(sample, [["front", "missing"]], TEXT_MINIMUM));
});

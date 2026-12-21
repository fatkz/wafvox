import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_PRODUCT_NAME, normalizeProductName } from "./product.ts";
import samples from "./testdata/unicode_samples.json" with { type: "json" };

test("empty value gives the neutral name", () => {
  assert.equal(normalizeProductName(undefined), "WAF Console");
  assert.equal(normalizeProductName("   "), DEFAULT_PRODUCT_NAME);
});

test("configured name is used trimmed", () => {
  assert.equal(normalizeProductName("  Example Shield 2 "), "Example Shield 2");
  assert.equal(normalizeProductName(`  ${samples.productName} `), samples.productName);
});

test("unsafe name is rejected", () => {
  for (const raw of ["<script>", "name\nline", "a".repeat(49), "{{x}}"]) {
    assert.equal(normalizeProductName(raw), DEFAULT_PRODUCT_NAME);
  }
});

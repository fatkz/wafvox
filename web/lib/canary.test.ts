import assert from "node:assert/strict";
import { test } from "node:test";
import { canaryDigest, createCanary, isCanary } from "./canary.ts";

test("the digest matches the one the agent compares against", async () => {
  assert.equal(
    await canaryDigest("wvxc-abcdefghijklmnopqrstuvwxyz234567"),
    "sha256:e62b74ebfebe92b3a28b3d1d3f6e4f983e787dc0601e141043f03bd2a6e89c12",
  );
  assert.equal(
    await canaryDigest("WVXC-ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"),
    await canaryDigest("wvxc-abcdefghijklmnopqrstuvwxyz234567"),
  );
});

test("created tokens have the shape the agent scans for and differ", () => {
  const first = createCanary();
  const second = createCanary();
  assert.ok(isCanary(first), first);
  assert.ok(isCanary(second), second);
  assert.notEqual(first, second);
  assert.equal(
    createCanary((bytes) => bytes.fill(255)),
    "wvxc-77777777777777777777777777777777",
  );
  assert.equal(isCanary("wvxc-abc"), false);
  assert.equal(isCanary("wvxc-abcdefghijklmnopqrstuvwxyz234561"), false);
});

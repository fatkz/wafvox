import assert from "node:assert/strict";
import { test } from "node:test";
import { isClientAddress } from "./events.ts";

test("only IPv4 and IPv6 addresses are accepted as a client address filter", () => {
  for (const value of ["203.0.113.7", "10.0.0.1", "2001:db8::1", "::1", "fe80::1:2:3"]) {
    assert.equal(isClientAddress(value), true, value);
  }
  for (const value of [
    "",
    "203.0.113",
    "203.0.113.256",
    "1.2.3.4.5",
    "example.com",
    "2001:db8::1/64",
    "a:b",
    "1:2:3:4:5:6:7:8:9",
  ]) {
    assert.equal(isClientAddress(value), false, value);
  }
});

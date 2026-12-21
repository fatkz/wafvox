import assert from "node:assert/strict";
import { test } from "node:test";
import { bodyText, headerLines, isMasked } from "./mask.ts";
import samples from "./testdata/unicode_samples.json" with { type: "json" };
import {
  addressProblem,
  isReason,
  isRefKey,
  isRouteId,
  isScopePath,
  isSecretLikeKey,
  isSecretLikeValue,
  isSecretRef,
  isSettingKey,
  isSettingValue,
  isSlug,
  isTtl,
  slugFromName,
} from "./validate.ts";

test("vault reference accepts only the agent://secret/name form", () => {
  for (const value of [
    "agent://secret/cf-token",
    "agent://secret/a",
    "agent://secret/aws_role-1",
    `agent://secret/${"a".repeat(64)}`,
  ]) {
    assert.equal(isSecretRef(value), true, value);
  }
  for (const value of [
    "",
    "cf-token",
    "agent://secret/",
    "agent://secret/Token",
    "agent://secret/a b",
    "agent://secret/a/b",
    "agent://secrets/a",
    "https://secret/a",
    " agent://secret/a",
    "agent://secret/a\n",
    `agent://secret/${"a".repeat(65)}`,
    "sk_live_51H8xYzAbCdEf",
    "Bearer eyJhbGciOi",
  ]) {
    assert.equal(isSecretRef(value), false, JSON.stringify(value));
  }
});

test("setting names that look secret are caught, _ref fields are exempt", () => {
  for (const key of ["api_token", "client_secret", "password", "access_key", "credential", "apikey"]) {
    assert.equal(isSecretLikeKey(key), true, key);
  }
  for (const key of ["token_ref", "credential_ref", "zone_id", "list_id", "region"]) {
    assert.equal(isSecretLikeKey(key), false, key);
  }
  for (const value of [
    "Bearer abc",
    "basic dXNlcjpwYXNz",
    "Token 123",
    ["-----BEGIN", "PRIVATE KEY-----"].join(" "),
  ]) {
    assert.equal(isSecretLikeValue(value), true, value);
  }
  for (const value of ["zone-7", "eu-central-1", "bearer", "token_bucket"]) {
    assert.equal(isSecretLikeValue(value), false, value);
  }
  assert.equal(isRefKey("token_ref"), true);
  assert.equal(isRefKey("token"), false);
});

test("setting name, value, short name and path shapes", () => {
  assert.equal(isSettingKey("zone_id"), true);
  assert.equal(isSettingKey("Zone"), false);
  assert.equal(isSettingKey("a"), false);
  assert.equal(isSettingValue("abc"), true);
  assert.equal(isSettingValue(""), false);
  assert.equal(isSettingValue("a\nb"), false);
  assert.equal(isSettingValue("a".repeat(513)), false);
  assert.equal(isSlug("cf-main"), true);
  assert.equal(isSlug("1cf"), false);
  assert.equal(isSlug("ab"), false);
  assert.equal(isScopePath("/api/login"), true);
  assert.equal(isScopePath("/users/{id}"), true);
  assert.equal(isScopePath("api"), false);
  assert.equal(isScopePath("/a b"), false);
  assert.equal(isRouteId("login"), true);
  assert.equal(isRouteId(""), false);
  assert.equal(isRouteId("a b"), false);
});

test("reason and duration limits", () => {
  assert.equal(isReason("tiny"), false);
  assert.equal(isReason("enough"), true);
  assert.equal(isReason("a".repeat(251)), false);
  assert.equal(isReason("line\nbreak"), false);
  assert.equal(isTtl(60), true);
  assert.equal(isTtl(3600), true);
  assert.equal(isTtl(59), false);
  assert.equal(isTtl(3601), false);
  assert.equal(isTtl(90.5), false);
});

test("short name is derived from the name", () => {
  assert.equal(slugFromName("Cloudflare Main Account"), "cloudflare-main-account");
  for (const sample of samples.slugs) {
    assert.equal(slugFromName(sample.name), sample.slug, sample.slug);
  }
  assert.equal(slugFromName("9 Floors"), "floors");
  assert.equal(slugFromName("!!"), "");
});

test("address must be single and public", () => {
  for (const value of ["203.0.113.7", "8.8.8.8", "2001:db8::1", "2a00:1450:4001:81b::200e"]) {
    assert.equal(addressProblem(value), null, value);
  }
  for (const value of [
    "",
    "203.0.113.0/24",
    "203.0.113",
    "256.1.1.1",
    "01.2.3.4",
    "2001:DB8::1",
    "2001:db8::/32",
    "fe80::1%eth0",
    "example.com",
    "1:2:3:4:5:6:7:8:9",
    "1::2::3",
  ]) {
    assert.equal(addressProblem(value), "shape", value);
  }
  for (const value of [
    "10.0.0.1",
    "172.16.5.4",
    "192.168.1.1",
    "127.0.0.1",
    "169.254.1.1",
    "224.0.0.1",
    "100.64.0.1",
    "240.0.0.1",
    "0.0.0.0",
    "::1",
    "::",
    "fe80::1",
    "fd00::1",
    "ff02::1",
  ]) {
    assert.equal(addressProblem(value), "range", value);
  }
});

test("panel masks sensitive headers that arrive unmasked", () => {
  const lines = headerLines({
    Authorization: "Bearer abc.def",
    "X-Api-Key": "[REDACTED]",
    Cookie: "sid=1",
    "Content-Type": "application/json",
  });
  const byName = Object.fromEntries(lines.map((line) => [line.name, line]));
  assert.deepEqual(byName.Authorization, { name: "Authorization", value: "", forced: true });
  assert.deepEqual(byName.Cookie, { name: "Cookie", value: "", forced: true });
  assert.equal(byName["X-Api-Key"]?.forced, false);
  assert.equal(byName["Content-Type"]?.value, "application/json");
  assert.deepEqual(headerLines(null), []);
  assert.equal(headerLines({ Authorization: "Bearer [HIDDEN]" })[0]?.value, "Bearer [HIDDEN]");
  assert.equal(isMasked("Bearer [REDACTED]"), true);
  assert.equal(isMasked("[MASKED]"), true);
  assert.equal(isMasked("Bearer abc[1]def"), false);
  assert.equal(isMasked("[two words]"), false);
});

test("body is turned into text unchanged", () => {
  assert.equal(bodyText(undefined), "");
  assert.equal(bodyText("raw"), "raw");
  assert.equal(bodyText({ ip: "203.0.113.7" }), '{\n  "ip": "203.0.113.7"\n}');
});

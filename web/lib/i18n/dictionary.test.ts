import assert from "node:assert/strict";
import { test } from "node:test";
import en from "../../locales/en.json" with { type: "json" };
import tr from "../../locales/tr.json" with { type: "json" };
import { ADDRESS_REFUSALS, CONNECTION_SOURCES, TEST_OUTCOMES } from "../api/provider.ts";
import {
  PROBE_MODEL_STATES,
  PROBE_OUTCOMES,
  TEST_FAILURES,
  TEST_FAMILIES,
  TEST_ITEM_ERRORS,
  TEST_PROVIDER_STATES,
  TEST_SKIP_REASONS,
} from "../api/sitetest.ts";
import { ROLES } from "../permissions.ts";
import { RANGE_PRESETS } from "../range.ts";
import { SCENARIOS } from "../simulation.ts";
import { formatDuration, hasKey, placeholders, translate, translateDynamic } from "./index.ts";

const english: Record<string, string> = en;
const turkish: Record<string, string> = tr;

test("both locale files have exactly the same key set", () => {
  assert.deepEqual(Object.keys(turkish).sort(), Object.keys(english).sort());
  assert.ok(Object.keys(english).length > 300);
});

test("no translation is empty and placeholders match in both locales", () => {
  for (const key of Object.keys(english)) {
    assert.equal(typeof english[key], "string", key);
    assert.equal(typeof turkish[key], "string", key);
    assert.notEqual((english[key] ?? "").trim(), "", key);
    assert.notEqual((turkish[key] ?? "").trim(), "", key);
    assert.deepEqual(placeholders(turkish[key] ?? ""), placeholders(english[key] ?? ""), key);
  }
});

test("labels that are built from values at run time exist in both locales", () => {
  const dynamic = [
    ...ROLES.map((role) => `role.${role}`),
    ...RANGE_PRESETS.map((preset) => `range.${preset}`),
    ...SCENARIOS.flatMap((item) => [`demo.scenario.${item.id}`, `demo.reason.${item.id}`]),
    ...["allow", "block", "rate_limit"].map((action) => `eventAction.${action}`),
    ...["local", "celeris", "openai_compatible"].map((provider) => `aiProvider.${provider}`),
    ...CONNECTION_SOURCES.map((source) => `aiSource.${source}`),
    ...TEST_OUTCOMES.map((outcome) => `aiOutcome.${outcome}`),
    ...ADDRESS_REFUSALS.map((refusal) => `aiRefusal.${refusal}`),
    ...[
      "PROVIDER_CONNECTION_MISSING",
      "PROVIDER_KEY_UNREADABLE",
      "ENDPOINT_URL_INVALID",
      "ENDPOINT_TARGET_FORBIDDEN",
      "MODEL_INVALID",
      "PRICE_INVALID",
      "PROVIDER_KEY_INVALID",
      "PROVIDER_KEY_REQUIRED",
      "PROVIDER_KEY_NOT_STORED",
      "CONNECTION_FIELD_FIXED",
      "CONNECTION_NOT_STORED",
      "CONNECTION_KIND_UNKNOWN",
      "CONNECTIONS_UNAVAILABLE",
      "PANEL_CONNECTIONS_FORBIDDEN",
      "PROTECTION_TEST_RUNNING",
      "PROTECTION_TEST_RATE_LIMITED",
      "PROTECTION_TEST_UNKNOWN",
      "NO_PUBLISHED_ROUTE",
      "NO_TESTABLE_ROUTE",
      "AGENT_UNAVAILABLE",
      "SITE_NOT_VERIFIED",
    ].map((code) => `error.${code}`),
    ...PROBE_OUTCOMES.map((outcome) => `testOutcome.${outcome}`),
    ...[...TEST_FAMILIES, "other"].map((family) => `testFamily.${family}`),
    ...[...TEST_SKIP_REASONS, "other"].map((reason) => `testSkip.${reason}`),
    ...[...TEST_FAILURES, "other"].map((code) => `testFailure.${code}`),
    ...[...TEST_ITEM_ERRORS, "other"].map((error) => `testItemError.${error}`),
    ...TEST_PROVIDER_STATES.map((state) => `testProvider.${state}`),
    ...[...PROBE_MODEL_STATES, "other"].map((state) => `testModel.${state}`),
    ...["disabled", "local", "ready", "unauthorized", "payment_required", "rate_limited", "unavailable"].map(
      (state) => `aiConnection.${state}`,
    ),
    ...["open", "dismissed", "approved"].map((state) => `recState.${state}`),
    ...["rule_may_be_too_strict", "field_accepts_contradicting_values"].map((kind) => `recKind.${kind}`),
    ...[
      "PROVIDER_KEY_MISSING",
      "EXTERNAL_CALLS_REQUIRED",
      "ACKNOWLEDGEMENT_REQUIRED",
      "PRIVACY_CONFIRMATION_REQUIRED",
      "MONTHLY_CAP_REQUIRED",
      "PROVIDER_INVALID",
      "MONTHLY_CAP_INVALID",
      "SAMPLING_INVALID",
      "LIMITS_INVALID",
    ].map((code) => `error.${code}`),
  ];
  for (const key of dynamic) {
    assert.equal(hasKey(key), true, key);
    assert.equal(Object.hasOwn(turkish, key), true, key);
  }
});

test("sentences of the new screens are translated, not copied from English", () => {
  const sentences = Object.keys(english).filter(
    (key) =>
      /^(site|demo|docs|open|onboarding|overview|recs|ai|usage)\./.test(key) &&
      / .* .* /.test(english[key] ?? ""),
  );
  assert.ok(sentences.length > 150);
  for (const key of sentences) {
    assert.notEqual(turkish[key], english[key], key);
  }
});

test("no screen states a price and no text announces a missing data source", () => {
  for (const [key, value] of Object.entries(english)) {
    assert.doesNotMatch(value, /[$€£]\s?\d|\d\s?(USD|EUR)\b|per (seat|month|user)\b/i, key);
    assert.doesNotMatch(value, /data source (is )?(not )?connected/i, key);
  }
  assert.deepEqual(
    Object.keys(english).filter((key) => key.startsWith("state.noSource")),
    [],
  );
});

test("placeholders are filled, a missing value stays as written", () => {
  assert.equal(translate("en", "connector.versionN", { n: 3 }), "Version 3");
  assert.equal(translate("tr", "connector.versionN", { n: 3 }), tr["connector.versionN"].replace("{n}", "3"));
  assert.notEqual(
    translate("tr", "connector.versionN", { n: 3 }),
    translate("en", "connector.versionN", { n: 3 }),
  );
  assert.equal(translate("en", "connector.versionN", {}), "Version {n}");
});

test("the three evidence kinds carry different labels in both locales", () => {
  for (const lang of ["en", "tr"] as const) {
    const labels = ["accepted", "membership_checked", "enforcement_checked"].map((level) =>
      translateDynamic(lang, "evidence", level),
    );
    assert.equal(new Set(labels).size, 3);
    const hints = ["accepted", "membership_checked", "enforcement_checked"].map((level) =>
      translateDynamic(lang, "evidenceHint", level),
    );
    assert.equal(new Set(hints).size, 3);
  }
});

test("the lead of a panel page or section stays short in both languages", () => {
  const leads = Object.keys(english).filter(
    (key) => /\.lead$/.test(key) && !/^(docs|site|open|demo)\./.test(key),
  );
  assert.ok(leads.length > 30);
  for (const key of leads) {
    assert.ok((english[key] ?? "").length <= 160, `${key} en ${(english[key] ?? "").length}`);
    assert.ok((turkish[key] ?? "").length <= 160, `${key} tr ${(turkish[key] ?? "").length}`);
  }
});

test("unknown value is shown raw or with the fallback text", () => {
  assert.equal(translateDynamic("en", "targetState", "odd"), "odd");
  assert.equal(
    translateDynamic("en", "staleReason", "X_CODE", "restriction.staleOther"),
    "agent code X_CODE",
  );
  assert.equal(hasKey("error.REAUTH_REQUIRED"), true);
  assert.equal(hasKey("error.NOPE"), false);
  assert.equal(hasKey("toString"), false);
});

test("duration format", () => {
  assert.equal(formatDuration("en", 0), "0 s");
  assert.equal(formatDuration("en", 600), "10 min");
  assert.equal(formatDuration("en", 3725), "1 h 2 min 5 s");
  assert.equal(formatDuration("en", -5), "0 s");
  assert.equal(formatDuration("tr", 600), tr["unit.minutes"].replace("{n}", "10"));
});

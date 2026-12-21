import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError } from "../api/client.ts";
import { isReasonCode } from "./events.ts";
import { grantState, healthSections, searchOrganizations, staffProblem, staffState } from "./platform.ts";

const session = (staff: string | null, mfa: boolean) => ({
  staff_role: staff,
  user: { mfa_enabled: mfa },
});

test("the staff area is closed to others and asks staff for the second sign-in step first", () => {
  assert.equal(staffState(session(null, true)), "none");
  assert.equal(staffState(session("", true)), "none");
  assert.equal(staffState(session("support", false)), "mfa");
  assert.equal(staffState(session("operator", true)), "ready");
  assert.equal(staffState(undefined), "none");
});

test("organizations are found by name, slug or identifier, whatever the letter case", () => {
  const items = [
    { id: "0b8f5a52-5f0e-4f3e-9d53-0d0f5a3a1c11", slug: "example", name: "Example Inc." },
    { id: "22222222-2222-4222-8222-222222222222", slug: "second", name: "Second Ltd." },
  ];
  assert.deepEqual(
    searchOrganizations(items, " EXAMPLE ").map((item) => item.slug),
    ["example"],
  );
  assert.deepEqual(
    searchOrganizations(items, "2222").map((item) => item.slug),
    ["second"],
  );
  assert.equal(searchOrganizations(items, "").length, 2);
  assert.equal(searchOrganizations(items, "nothing").length, 0);
});

test("a staff refusal is told apart so that each one shows its own way forward", () => {
  assert.equal(staffProblem(new ApiError(404, "NOT_FOUND", "req-1")), "none");
  assert.equal(staffProblem(new ApiError(403, "MFA_REQUIRED_FOR_STAFF", "req-1")), "mfa");
  assert.equal(staffProblem(new ApiError(403, "REAUTH_REQUIRED", "req-1")), "reauth");
  assert.equal(staffProblem(new ApiError(403, "SUPPORT_GRANT_REQUIRED", "req-1")), "grant");
  assert.equal(staffProblem(new ApiError(503, "STORE_UNAVAILABLE", "req-1")), "other");
  assert.equal(staffProblem(new Error("offline")), "other");
  assert.equal(staffProblem(undefined), "");
});

test("customer events are shown only under a grant and a missing grant is a refusal, not an empty list", () => {
  assert.equal(grantState(undefined, undefined), "loading");
  assert.equal(grantState({ grant_id: "g1", items: [] }, undefined), "granted");
  assert.equal(grantState(undefined, new ApiError(403, "SUPPORT_GRANT_REQUIRED", "req-1")), "missing");
  assert.equal(grantState(undefined, new ApiError(403, "REAUTH_REQUIRED", "req-1")), "error");
});

test("a reason filter is an exact reason code and nothing else", () => {
  for (const code of ["PAGE_RANGE", "A", "SECURITY_XSS_2", `A${"B".repeat(63)}`]) {
    assert.equal(isReasonCode(code), true, code);
  }
  for (const code of ["", "page_range", "1PAGE", "PAGE RANGE", "PAGE-RANGE", "PAGE%", `A${"B".repeat(64)}`]) {
    assert.equal(isReasonCode(code), false, code);
  }
});

test("installation health is a list of counts with their own time and the ones worth a look marked", () => {
  const at = "2026-12-18T12:00:00Z";
  const view = {
    organizations: { active: 3, suspended: 1, deleted: 0, computed_at: at },
    agents: {
      active: 5,
      seen_recently: 4,
      seen_window_seconds: 300,
      certificates_expiring: 1,
      certificate_window_days: 14,
      computed_at: at,
    },
    migrations: { applied: 42, latest: "0042_staff_health", computed_at: at },
    alert_deliveries: { queued: 2, sending: 0, failed_last_hour: 0, computed_at: at },
    usage: { open_gaps: 0, minute_rows_last_hour: 120, computed_at: at },
    review: { halted: true, halted_organizations: 1, queued: 7, reviewing: 1, computed_at: at },
    build: { version: "dev", computed_at: "2026-12-18T11:59:55Z" },
  };
  const sections = healthSections(view);
  assert.deepEqual(
    sections.map((section) => section.id),
    ["organizations", "agents", "migrations", "alert_deliveries", "usage", "review", "build"],
  );
  const figures = (id: string) =>
    Object.fromEntries(
      (sections.find((section) => section.id === id)?.figures ?? []).map((figure) => [
        figure.id,
        [figure.value, figure.marked],
      ]),
    );
  assert.deepEqual(figures("organizations"), {
    active: [3, false],
    suspended: [1, false],
    deleted: [0, false],
  });
  assert.deepEqual(figures("agents"), {
    active: [5, false],
    seen_recently: [4, true],
    certificates_expiring: [1, true],
  });
  assert.deepEqual(figures("alert_deliveries"), {
    queued: [2, false],
    sending: [0, false],
    failed_last_hour: [0, false],
  });
  assert.deepEqual(figures("usage"), { open_gaps: [0, false], minute_rows_last_hour: [120, false] });
  assert.deepEqual(figures("review"), {
    halted_organizations: [1, true],
    queued: [7, false],
    reviewing: [1, false],
  });
  assert.deepEqual(figures("migrations"), { applied: [42, false], latest: ["0042_staff_health", false] });
  assert.deepEqual(figures("build"), { version: ["dev", false] });
  assert.equal(sections.find((section) => section.id === "build")?.computed_at, "2026-12-18T11:59:55Z");
  const calm = healthSections({
    ...view,
    agents: { ...view.agents, seen_recently: 5, certificates_expiring: 0 },
    alert_deliveries: { ...view.alert_deliveries, failed_last_hour: 3 },
    usage: { ...view.usage, open_gaps: 2 },
    review: { ...view.review, halted: false, halted_organizations: 0 },
  });
  const marked = calm.flatMap((section) =>
    section.figures.filter((figure) => figure.marked).map((figure) => `${section.id}.${figure.id}`),
  );
  assert.deepEqual(marked, ["alert_deliveries.failed_last_hour", "usage.open_gaps"]);
});

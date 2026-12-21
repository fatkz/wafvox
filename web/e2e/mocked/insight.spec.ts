import { readFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import type { BrowserContext } from "@playwright/test";
import { ORG, PASSWORD, TOTP } from "./backend";
import { expect, expectAccessible, tabTo, test as base } from "./fixtures";
import { ALIAS, JOIN_TOKEN, NOW, SCORE_NOTE, Workspace, overflow, settled } from "./sample";

const turkish = JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;

const test = base.extend<{ workspace: Workspace }>({
  workspace: [
    async ({ context, backend }, provide) => {
      const workspace = new Workspace();
      await workspace.install(context);
      await backend.signIn();
      await provide(workspace);
    },
    { auto: true },
  ],
});

function setRole(backend: { memberships: { role: string }[] }, role: string): void {
  const first = backend.memberships[0];
  if (first) {
    first.role = role;
  }
}

interface Staff {
  grant: boolean;
  stale: boolean;
  failing?: boolean;
  calls: string[];
}

async function platform(context: BrowserContext, staff: Staff): Promise<void> {
  await context.route(/\/api\/v1\/platform\/.+/, async (route) => {
    const path = new URL(route.request().url()).pathname.replace("/api/v1/platform/", "");
    staff.calls.push(`${route.request().method()} ${path}`);
    const answer = (status: number, body: unknown) =>
      route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
    const refuse = (status: number, code: string) =>
      answer(status, { error: "error", code, request_id: "req-sample-9" });
    if (staff.stale) {
      return refuse(403, "REAUTH_REQUIRED");
    }
    if (path === "organizations") {
      return answer(200, {
        items: [
          {
            id: ORG,
            slug: "example",
            name: "Example Inc.",
            status: "active",
            created_at: NOW,
            members: 2,
            sites: 1,
            agents: 1,
          },
          {
            id: "22222222-2222-4222-8222-222222222222",
            slug: "second",
            name: "Second Ltd.",
            status: "suspended",
            created_at: NOW,
            members: 5,
            sites: 3,
            agents: 0,
          },
        ],
      });
    }
    if (path === `organizations/${ORG}/events`) {
      if (!staff.grant) {
        return refuse(403, "SUPPORT_GRANT_REQUIRED");
      }
      return answer(200, {
        grant_id: "99999999-9999-4999-8999-000000000001",
        grant: {
          id: "99999999-9999-4999-8999-000000000001",
          organization_id: ORG,
          staff_user_id: "u1",
          reason: "Investigating a refused checkout",
          created_at: NOW,
          expires_at: "2026-12-18T15:00:00Z",
          remaining_seconds: 9000,
        },
        items: [
          {
            id: 104,
            environment_id: "e1",
            site_id: "s1",
            agent_id: "a1",
            request_id: "req-sample-104",
            decision_id: "dec-sample-104",
            route_id: "search-v1",
            policy_version: "rev-7",
            mode: "enforce",
            action: "block",
            would_action: "block",
            origin: "contract",
            severity: "low",
            reason_code: "PAGE_RANGE",
            rule_id: "sample-rule-v1",
            field: "query.page",
            http_status: 400,
            client_address: "203.0.113.0/24",
            at: NOW,
          },
        ],
      });
    }
    if (path === "health") {
      return answer(200, {
        organizations: { active: 3, suspended: 1, deleted: 0, computed_at: NOW },
        agents: {
          active: 5,
          seen_recently: 4,
          seen_window_seconds: 300,
          certificates_expiring: 0,
          certificate_window_days: 14,
          computed_at: NOW,
        },
        migrations: { applied: 14, latest: "0014_platform_health", computed_at: NOW },
        alert_deliveries: {
          queued: 2,
          sending: 0,
          failed_last_hour: staff.failing ? 3 : 0,
          computed_at: NOW,
        },
        usage: { open_gaps: 0, minute_rows_last_hour: 120, computed_at: NOW },
        review: { halted: false, halted_organizations: 0, queued: 7, reviewing: 1, computed_at: NOW },
        build: { version: "dev", computed_at: NOW },
      });
    }
    return refuse(404, "NOT_FOUND");
  });
}

test("the event drawer reaches the rule, reason, site, agent, restrictions with tasks and the session history", async ({
  page,
}) => {
  await page.goto("/app/events?event=104");
  await settled(page);
  const drawer = page.getByTestId("event-drawer");
  await expect(drawer.getByTestId("event-open-rule")).toHaveAttribute(
    "href",
    "/app/endpoints?route=search-v1",
  );
  await expect(drawer.getByTestId("event-open-reason")).toHaveAttribute(
    "href",
    "/app/events?reason=PAGE_RANGE",
  );
  await expect(drawer.getByTestId("event-open-reason")).toContainText("PAGE_RANGE");
  await expect(drawer.getByTestId("event-open-site")).toHaveAttribute("href", "/app/integrations");
  await expect(drawer.getByTestId("event-open-agent")).toContainText("edge-1");
  await expect(drawer.getByTestId("route-removed")).toHaveCount(0);
  await expect(drawer.getByTestId("version-drift")).toHaveCount(0);
  const restriction = drawer.getByTestId("linked-restriction");
  await expect(restriction).toContainText("198.51.100.24");
  await expect(restriction).toContainText("Linked by: this event, the same address");
  await expect(restriction.getByRole("list", { name: "Firewall tasks" }).getByRole("listitem")).toHaveCount(
    2,
  );
  await expect(restriction).toContainText("Failed");
  await expect(drawer.getByTestId("event-open-restriction")).toHaveAttribute(
    "href",
    "/panel/restrictions/res_sample_1",
  );
  const history = drawer.getByTestId("session-history").getByRole("listitem");
  await expect(history).toHaveCount(3);
  await expect(history.last()).toHaveAttribute("aria-current", "true");
  await expect(drawer).toContainText("Earlier events exist");
  await expect(drawer.getByTestId("event-open-session")).toHaveAttribute(
    "href",
    `/app/sessions?session=${ALIAS}`,
  );
  await expectAccessible(page);

  await drawer.getByTestId("history-open").first().click();
  await expect(page).toHaveURL(/event=102$/);
  await expect(drawer).toContainText("req-sample-102");
  await expect(drawer.getByTestId("restrictions-none")).toBeVisible();
  await expect(drawer.getByTestId("event-open-reason")).toHaveCount(0);
});

test("a removed route, a withheld section and an event without session each say so", async ({
  page,
  workspace,
}) => {
  workspace.routeRemoved = true;
  workspace.noSession = true;
  workspace.withheld = ["agent", "restrictions"];
  await page.goto("/app/events?event=104");
  await settled(page);
  const drawer = page.getByTestId("event-drawer");
  await expect(drawer.getByTestId("route-removed")).toContainText("search-v1");
  await expect(drawer.getByTestId("route-removed")).toContainText("rev-9");
  await expect(drawer.getByTestId("version-drift")).toHaveText("Decided by rev-7; the site now runs rev-9.");
  await expect(drawer.getByTestId("event-open-rule")).toHaveAttribute("href", "/app/endpoints?view=versions");
  await expect(drawer.getByTestId("withheld-agent")).toHaveText("Your role cannot read this part.");
  await expect(drawer.getByTestId("withheld-restrictions")).toBeVisible();
  await expect(drawer.getByTestId("event-open-agent")).toHaveCount(0);
  await expect(drawer.getByTestId("linked-restriction")).toHaveCount(0);
  await expect(drawer.getByTestId("restrictions-none")).toHaveCount(0);
  await expect(drawer.getByTestId("session-none")).toBeVisible();
  await expect(drawer.getByTestId("event-open-session")).toHaveCount(0);
  await expect(drawer.getByTestId("event-open-site")).toBeVisible();
  await expectAccessible(page);
});

test("the session view is opened from an event row and shows counts, routes, restrictions and paged events", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/events");
  await settled(page);
  await expect(page.getByTestId("event-session").first()).toHaveText("5e5e5e5e5e5e…");
  await page.getByTestId("event-session").first().click();
  await expect(page).toHaveURL(new RegExp(`/app/sessions\\?session=${ALIAS}$`));
  await settled(page);
  await expect(page.getByTestId("session-ref")).toHaveText(ALIAS);
  await expect(page.getByTestId("session-total")).toContainText("4");
  await expect(page.getByTestId("session-block")).toContainText("1");
  await expect(page.getByTestId("session-rate_limit")).toContainText("1");
  await expect(page.getByTestId("session-restriction")).toContainText("Yes, in range");
  await expect(page.getByTestId("session-routes")).toContainText("login-v1");
  await expect(page.getByTestId("session-restrictions")).toContainText("198.51.100.24");
  await expect(page.getByTestId("session-timeline").getByRole("listitem")).toHaveCount(3);
  await expect(page.getByRole("main")).not.toContainText("203.0.113.7");
  await expectAccessible(page);
  await page.getByTestId("page-next").click();
  await expect(page).toHaveURL(/before=102$/);
  await expect(page.getByTestId("session-timeline").getByRole("listitem")).toHaveCount(1);
  expect(workspace.find("GET", /^sessions[/]/).at(-1)?.query).toContain("before=102");
  await page.getByTestId("session-open-event").first().click();
  await expect(page).toHaveURL(/\/app\/events\?event=101$/);

  workspace.withheld = ["restrictions"];
  await page.goto(`/app/sessions?session=${ALIAS}`);
  await settled(page);
  await expect(page.getByTestId("session-restriction")).toContainText("Role cannot see");
  await expect(page.getByTestId("withheld-restrictions")).toBeVisible();
});

test("only a stored alias is accepted and an unknown one has its own state", async ({ page, workspace }) => {
  await page.goto("/app/sessions");
  await settled(page);
  await expect(page.getByTestId("sessions-pick")).toBeVisible();
  for (const raw of ["203.0.113.7", "session=abc123", ALIAS.toUpperCase()]) {
    await page.getByTestId("session-alias").fill(raw);
    await page.getByTestId("session-submit").click();
    await expect(page.getByTestId("session-search").getByRole("alert")).toContainText("64-character alias");
    await expect(page).toHaveURL(/\/app\/sessions$/);
  }
  await page.goto("/app/sessions?session=203.0.113.7");
  await settled(page);
  await expect(page.getByTestId("sessions-pick")).toBeVisible();
  expect(workspace.find("GET", /^sessions[/]/)).toHaveLength(0);

  const other = "ab".repeat(32);
  await page.getByTestId("session-alias").fill(other);
  await page.getByTestId("session-submit").click();
  await expect(page.getByTestId("session-unknown")).toContainText("No session with this alias");
  expect(workspace.find("GET", /^sessions[/]/).at(-1)?.path).toBe(`sessions/${other}`);
  await expectAccessible(page);
  workspace.refusal = { pattern: /^GET sessions[/]/, status: 400, code: "RANGE_TOO_LARGE" };
  await page.goto(`/app/sessions?session=${ALIAS}`);
  await settled(page);
  await expect(page.getByTestId("load-error")).toHaveAttribute("data-code", "RANGE_TOO_LARGE");
});

test("review quality shows the comparison, the note of the backend and the possibly missed values", async ({
  page,
  workspace,
  backend,
}) => {
  await page.goto("/app/ai");
  await settled(page);
  const quality = page.getByTestId("quality");
  await expect(quality.getByTestId("quality-note")).toContainText(SCORE_NOTE);
  await expect(quality.getByTestId("quality-reviewed")).toContainText("50");
  await expect(quality.getByTestId("quality-reviewed")).toContainText("of 60 samples");
  await expect(quality.getByTestId("quality-agreed")).toContainText("82.0% of reviewed");
  await expect(quality.getByTestId("quality-missed")).toContainText("2");
  await expect(quality.getByTestId("quality-possible-false")).toContainText("3");
  await expect(quality.getByTestId("quality-bounds")).toContainText("0.20");
  await expect(quality.getByTestId("quality-bounds")).toContainText("0.80");
  const matrix = quality.getByRole("table", { name: "Decision matrix" });
  await expect(matrix.getByRole("row")).toHaveCount(3);
  await expect(matrix).toContainText("disagrees");
  await expect(quality.getByTestId("quality-models")).toContainText("sample-model");
  await expect(quality.getByTestId("missed-score")).toHaveText("0.91");
  await expect(quality.getByTestId("missed-table")).toContainText("wireless [EMAIL] headphones");
  await expect(quality.getByTestId("missed-recommendation")).toHaveAttribute(
    "href",
    "/app/ai/recommendations",
  );
  await expect(quality).not.toContainText(/confirmed false|calibrated confidence of/i);
  await expect(page.locator("[data-testid^='no-source-']")).toHaveCount(0);
  await expectAccessible(page);
  await quality.getByTestId("quality-site").selectOption({ label: "shop.example.com" });
  await expect.poll(() => workspace.find("GET", /^ai\/comparison$/).at(-1)?.query).toContain("site=");
  await expect.poll(() => workspace.find("GET", /^ai\/missed$/).at(-1)?.query).toContain("site=");
  expect(workspace.find("GET", /^ai\/comparison$/).at(-1)?.query).toMatch(/from=.+&to=/);

  workspace.emptyOrg = true;
  await page.reload();
  await settled(page);
  await expect(quality.getByTestId("quality-empty")).toBeVisible();
  await expect(quality.getByTestId("missed-empty")).toBeVisible();
  await expect(quality.getByTestId("quality-note")).toBeVisible();

  workspace.emptyOrg = false;
  workspace.forbidden = /^ai\/(comparison|missed)$/;
  setRole(backend, "developer");
  await page.reload();
  await settled(page);
  await expect(quality.getByTestId("forbidden").first()).toContainText("Not allowed for your role");
});

test("the chart carries deployment markers with a list alternative and the restriction figures", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/overview");
  await settled(page);
  const chart = page.getByTestId("time-series");
  await expect(chart.getByTestId("chart-marker")).toHaveCount(2);
  await expect(chart).toContainText("Restricted (in blocked)");
  const markers = page.getByRole("list", { name: "Deployments in this range" }).getByRole("listitem");
  await expect(markers).toHaveText([/Rolled out\s*rev-7/, /Rolled back\s*rev-8\s*restores rev-6/]);
  await expect(page.getByTestId("tile-restricted")).toContainText("3");
  await expect(page.getByTestId("tile-restricted")).toContainText("Last hour");
  await expect(page.getByTestId("tile-restricted")).toContainText(
    "2 addresses · 1 operator restrictions active",
  );
  await expect(page.getByTestId("refusal-breakdown")).toContainText("Restriction");
  await expect(page.getByRole("table", { name: "Latency by stage" })).not.toContainText(/ingress|hop/i);
  expect(workspace.find("GET", /^traffic\/restrictions$/).at(-1)?.query).toContain("window=1h");
  await expectAccessible(page);

  workspace.noMarkers = true;
  workspace.withheld = ["restrictions"];
  await page.reload();
  await settled(page);
  await expect(chart.getByTestId("chart-marker")).toHaveCount(0);
  await expect(page.getByTestId("markers-empty")).toBeVisible();
  await expect(page.getByTestId("tile-restricted")).toContainText("hidden from your role");

  workspace.refusal = {
    pattern: /^GET traffic\/(markers|restrictions)$/,
    status: 503,
    code: "STORE_UNAVAILABLE",
  };
  await page.reload();
  await settled(page);
  await expect(page.getByTestId("markers-failed")).toBeVisible();
  await expect(page.getByTestId("tile-restricted")).toContainText("Could not be loaded");
  await expect(chart).toBeVisible();
});

test("a join token is created, shown once, listed with its uses and revoked", async ({
  page,
  workspace,
  backend,
}) => {
  await page.goto("/app/integrations");
  await settled(page);
  await expect(page.getByTestId("agent-origin")).toContainText("Join token");
  await expect(page.getByTestId("agent-origin")).toContainText("autoscaling group");
  await expect(page.getByTestId("agent-inactive")).toHaveCount(0);
  const section = page.getByTestId("join-tokens");
  await expect(section.getByTestId("join-empty")).toBeVisible();
  await section.getByTestId("join-submit").click();
  await expect(section.getByTestId("join-create").getByRole("alert")).toHaveCount(1);
  await section.getByTestId("join-label").fill("canary pool");
  await section.getByTestId("join-hours").fill("0");
  await section.getByTestId("join-max-uses").fill("abc");
  await section.getByTestId("join-submit").click();
  await expect(section.getByTestId("join-create").getByRole("alert")).toHaveCount(2);
  expect(workspace.find("POST", /join-tokens$/)).toHaveLength(0);
  await section.getByTestId("join-hours").fill("24");
  await section.getByTestId("join-max-uses").fill("5");
  const submit = section.getByTestId("join-submit");
  await tabTo(page, submit);
  await page.keyboard.press("Enter");
  const dialog = page.getByTestId("join-token-dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog.getByTestId("join-token-once")).toContainText("shown only once");
  await expect(dialog.getByTestId("join-token-value")).toHaveValue(JOIN_TOKEN);
  await expectAccessible(page);
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(page.getByTestId("join-token-value")).toHaveCount(0);
  expect(await page.content()).not.toContain(JOIN_TOKEN);
  expect(workspace.find("POST", /join-tokens$/)[0]?.body).toEqual({
    label: "canary pool",
    expires_in_hours: 24,
    max_uses: 5,
  });
  await expect(section.getByTestId("join-table")).toContainText("0 / 5");
  await expect(section.getByTestId("join-status")).toHaveText("Active");
  await section.getByTestId("join-revoke").click();
  const revoke = page.getByTestId("join-revoke-dialog");
  await revoke.getByTestId("join-revoke-reason").fill("Rotated after the rollout");
  await revoke.getByTestId("join-revoke-confirm").click();
  await expect(revoke).toBeHidden();
  await expect(section.getByTestId("join-status")).toHaveText("Revoked");
  await expect(section.getByTestId("join-revoke")).toHaveCount(0);
  expect(workspace.find("POST", /join-tokens\/[^/]+\/revoke$/)[0]?.body).toEqual({
    reason: "Rotated after the rollout",
  });

  setRole(backend, "developer");
  await page.reload();
  await settled(page);
  await expect(section.getByTestId("join-read-only")).toBeVisible();
  await expect(section.getByTestId("join-create")).toHaveCount(0);
  await expect(section.getByTestId("join-table")).toBeVisible();
});

test("support access is granted for hours, listed with its expiry and revoked, and only by an owner or admin", async ({
  page,
  workspace,
  backend,
}) => {
  await page.goto("/app/settings?tab=support");
  await settled(page);
  await expect(page.getByTestId("support-empty")).toBeVisible();
  await page.getByTestId("support-submit").click();
  await expect(page.getByTestId("support-form").getByRole("alert")).toHaveCount(2);
  await page.getByTestId("support-email").fill("staff@example.com");
  await page.getByTestId("support-hours").selectOption("24");
  await page.getByTestId("support-reason").fill("Ticket 4821 on refused logins");
  await page.getByTestId("support-submit").click();
  await expect(page.getByTestId("toast").last()).toContainText("Support access granted");
  expect(workspace.find("POST", /^support-grants$/)[0]?.body).toEqual({
    staff_email: "staff@example.com",
    reason: "Ticket 4821 on refused logins",
    hours: 24,
  });
  await expect(page.getByTestId("support-state")).toHaveText("Active");
  await expect(page.getByTestId("support-table")).toContainText("Ticket 4821");
  await expectAccessible(page);
  await page.getByTestId("support-revoke").click();
  await expect(page.getByTestId("support-state")).toHaveText("Revoked");
  await expect(page.getByTestId("support-revoke")).toHaveCount(0);

  setRole(backend, "security_analyst");
  await page.reload();
  await settled(page);
  await expect(page.getByTestId("support-forbidden")).toBeVisible();
  await expect(page.getByTestId("support-form")).toHaveCount(0);
});

test("granting support access asks for the password again when the sign-in is no longer recent", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/settings?tab=support");
  await settled(page);
  workspace.refusal = { pattern: /^POST support-grants$/, status: 403, code: "REAUTH_REQUIRED" };
  await page.getByTestId("support-email").fill("staff@example.com");
  await page.getByTestId("support-reason").fill("Ticket 4822 on a refused upload");
  await page.getByTestId("support-submit").click();
  const again = page.getByRole("dialog", { name: "Confirm identity again" });
  await expect(again).toBeVisible();
  await expect(page.getByTestId("support-error")).toHaveCount(0);
  await expect(page.getByTestId("support-reason")).toHaveValue("Ticket 4822 on a refused upload");
  workspace.refusal = null;
  await again.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await again.getByRole("button", { name: "Verify and continue" }).click();
  await expect(again).toBeHidden();
  await expect(page.getByTestId("toast").last()).toContainText("Support access granted");
  await expect(page.getByTestId("support-table")).toContainText("Ticket 4822");
  expect(workspace.find("POST", /^support-grants$/)).toHaveLength(2);

  workspace.refusal = { pattern: /^POST support-grants$/, status: 403, code: "REAUTH_REQUIRED" };
  await page.getByTestId("support-email").fill("staff@example.com");
  await page.getByTestId("support-reason").fill("Ticket 4823 closed without access");
  await page.getByTestId("support-submit").click();
  await expect(again).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(again).toBeHidden();
  await expect(page.getByTestId("support-error")).toBeVisible();
  await expect(page.getByTestId("support-table")).not.toContainText("Ticket 4823");
});

test("a password is reset through the mailed link and an invitation is accepted or used to register", async ({
  page,
  context,
  backend,
}) => {
  const calls: { path: string; body: unknown }[] = [];
  let invitation = true;
  await context.route(/\/api\/v1\/(auth\/password|invitations)\/.+/, async (route) => {
    const url = new URL(route.request().url());
    const body: unknown = route.request().postData() ? JSON.parse(route.request().postData() ?? "{}") : null;
    calls.push({ path: url.pathname + url.search, body });
    const answer = (status: number, payload: unknown) =>
      route.fulfill({ status, contentType: "application/json", body: JSON.stringify(payload) });
    if (url.pathname.endsWith("/password/forgot")) {
      return answer(202, { status: "reset_sent" });
    }
    if (url.pathname.endsWith("/password/reset")) {
      return (body as { token?: string }).token === "rst_used_link"
        ? answer(400, { error: "error", code: "TOKEN_INVALID", request_id: "req-sample-3" })
        : answer(200, { status: "password_reset" });
    }
    if (url.pathname.endsWith("/invitations/lookup")) {
      return invitation
        ? answer(200, {
            organization_name: "Example Inc.",
            email: "operator@example.com",
            role: "security_analyst",
          })
        : answer(404, { error: "error", code: "INVITATION_INVALID", request_id: "req-sample-4" });
    }
    return answer(url.pathname.endsWith("/register") ? 201 : 200, { organization_id: ORG });
  });
  const chosen = ["reset", "check", "phrase", "2026"].join("-");

  await context.clearCookies();
  backend.signedIn = false;
  await page.goto("/login");
  await page.getByTestId("signin-forgot").click();
  await expect(page).toHaveURL(/\/reset-password$/);
  await page.getByTestId("reset-submit").click();
  await expect(page.getByTestId("reset-form").getByRole("alert")).toHaveCount(1);
  await page.getByTestId("reset-email").fill("operator@example.com");
  await page.getByTestId("reset-submit").click();
  await expect(page.getByTestId("reset-sent")).toBeVisible();
  await expect(page.getByTestId("page-title")).toHaveText("Check your inbox");
  expect(calls.at(-1)).toEqual({
    path: "/api/v1/auth/password/forgot",
    body: { email: "operator@example.com" },
  });
  await expectAccessible(page);

  await page.goto("/reset-password?token=rst_used_link");
  await page.getByTestId("reset-password").fill("short");
  await page.getByTestId("reset-submit").click();
  await expect(page.getByTestId("reset-form").getByRole("alert")).toContainText("At least 12 characters");
  await page.getByTestId("reset-password").fill(chosen);
  await page.getByTestId("reset-submit").click();
  await expect(page.getByTestId("reset-error")).toHaveAttribute("data-code", "TOKEN_INVALID");
  await page.goto("/reset-password?token=rst_fresh_link");
  await page.getByTestId("reset-password").fill(chosen);
  await page.getByTestId("reset-submit").click();
  await expect(page.getByTestId("reset-done")).toBeVisible();
  expect(calls.at(-1)).toEqual({
    path: "/api/v1/auth/password/reset",
    body: { token: "rst_fresh_link", password: chosen },
  });
  expect(await page.content()).not.toContain(chosen);

  await page.goto("/accept-invitation");
  await expect(page.getByTestId("invite-invalid")).toBeVisible();
  await page.goto("/accept-invitation?token=inv_sample_link");
  await expect(page.getByTestId("invite-organization")).toHaveText("Example Inc.");
  await expect(page.getByRole("main")).toContainText("Security analyst");
  await expect(page.getByTestId("invite-login")).toHaveAttribute(
    "href",
    "/login?next=%2Faccept-invitation%3Ftoken%3Dinv_sample_link",
  );
  await page.getByTestId("invite-register-submit").click();
  await expect(page.getByTestId("invite-register").getByRole("alert")).toHaveCount(2);
  await page.getByTestId("invite-name").fill("Sam Analyst");
  await page.getByTestId("invite-password").fill(chosen);
  await expectAccessible(page);
  await page.getByTestId("invite-register-submit").click();
  await expect(page.getByTestId("invite-done")).toContainText("Account created");
  expect(calls.at(-1)).toEqual({
    path: "/api/v1/invitations/register",
    body: { token: "inv_sample_link", name: "Sam Analyst", password: chosen },
  });

  await backend.signIn();
  await page.goto("/accept-invitation?token=inv_sample_link");
  await page.getByTestId("invite-accept").click();
  await expect(page.getByTestId("invite-done")).toContainText("available in your workspace");
  expect(calls.at(-1)).toEqual({ path: "/api/v1/invitations/accept", body: { token: "inv_sample_link" } });

  invitation = false;
  await page.goto("/accept-invitation?token=inv_expired_link");
  await expect(page.getByTestId("invite-invalid")).toContainText("expired, revoked, used or incomplete");
});

test("the platform area is closed to members and asks staff for the second step before anything is read", async ({
  page,
  context,
  backend,
}) => {
  const staff: Staff = { grant: false, stale: false, calls: [] };
  await platform(context, staff);
  await page.goto("/app/overview");
  await settled(page);
  await expect(page.getByTestId("open-platform")).toHaveCount(0);
  await page.goto("/platform");
  await expect(page.getByTestId("platform-none")).toContainText("Area for installation staff");
  await expect(page.getByTestId("platform-nav-organizations")).toHaveCount(0);
  expect(staff.calls).toEqual([]);
  await expectAccessible(page);

  backend.staffRole = "support";
  await context.route(/\/api\/v1\/auth\/mfa\/(enroll|activate)$/, async (route) => {
    const enroll = route.request().url().endsWith("/enroll");
    const code = enroll ? "" : (JSON.parse(route.request().postData() ?? "{}") as { code?: string }).code;
    if (!enroll && code !== TOTP) {
      return route.fulfill({
        status: 401,
        contentType: "application/json",
        body: JSON.stringify({ error: "error", code: "MFA_INVALID", request_id: "req-sample-5" }),
      });
    }
    if (!enroll) {
      backend.mfaEnabled = true;
    }
    return route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(
        enroll
          ? {
              secret: "JBSWY3DPEHPK3PXP",
              otpauth_uri: "otpauth://totp/Test%20Shield:operator?issuer=Test%20Shield",
            }
          : { recovery_codes: ["aaaa-bbbb-cccc", "dddd-eeee-ffff"] },
      ),
    });
  });
  await page.reload();
  await expect(page.getByTestId("platform-mfa")).toContainText("Turn on second step first");
  expect(staff.calls).toEqual([]);
  await page.getByTestId("second-step-start").click();
  await expect(page.getByTestId("second-step-secret")).toHaveText("JBSWY3DPEHPK3PXP");
  await page.getByTestId("second-step-code").fill("000000");
  await page.getByTestId("second-step-activate").click();
  await expect(page.getByTestId("second-step-error")).toHaveAttribute("data-code", "MFA_INVALID");
  await expect(page).toHaveURL(/\/platform$/);
  await page.getByTestId("second-step-code").fill(TOTP);
  await page.getByTestId("second-step-activate").click();
  await expect(page.getByTestId("second-step-codes").getByRole("listitem")).toHaveCount(2);
  await expectAccessible(page);
  await page.getByTestId("second-step-done").click();
  await expect(page.getByTestId("platform-organizations")).toBeVisible();
  await expect(page.getByTestId("platform-user")).toContainText("Support");
});

test("staff search organizations, read customer events only under a grant and confirm their identity when asked", async ({
  page,
  context,
  backend,
}) => {
  const staff: Staff = { grant: false, stale: false, calls: [] };
  await platform(context, staff);
  backend.staffRole = "operator";
  backend.mfaEnabled = true;
  backend.pendingMfa = false;
  await page.goto("/app/overview");
  await settled(page);
  await expect(page.getByTestId("open-platform")).toHaveAttribute("href", "/platform");
  await page.goto("/platform");
  await expect(page.getByTestId("platform-user")).toContainText("Operator");
  const table = page.getByTestId("platform-organizations");
  await expect(table.getByRole("row")).toHaveCount(3);
  await expect(page.getByTestId("platform-status")).toHaveText(["Active", "Suspended"]);
  await page.getByTestId("platform-search").fill("second");
  await expect(table.getByRole("row")).toHaveCount(2);
  await expect(page.getByTestId("platform-count")).toHaveText("1 of 2 organizations");
  await page.getByTestId("platform-search").fill("nothing here");
  await expect(page.getByTestId("platform-empty")).toContainText("No organization matches");
  await page.getByTestId("platform-search").fill("");
  await expect(page.getByRole("main")).not.toContainText(/limit|quota|profile|pricing|billing/i);
  await expect(page.getByRole("banner").getByRole("link")).toHaveText(["Organizations", "Service health"]);
  await expectAccessible(page);

  await page.getByTestId("platform-open").first().click();
  await expect(page).toHaveURL(new RegExp(`/platform/organizations/${ORG}$`));
  await expect(page.getByTestId("page-title")).toHaveText("Example Inc.");
  await expect(page.getByTestId("back-link")).toHaveAttribute("href", "/platform");
  await expect(page.getByTestId("back-link")).toHaveText("Organizations");
  await expect(page.getByTestId("grant-missing")).toContainText("Support access");
  await expect(page.getByTestId("platform-events")).toHaveCount(0);
  await expect(page.getByRole("main").locator("form, input, select, textarea")).toHaveCount(0);
  await expectAccessible(page);

  staff.grant = true;
  await page.reload();
  await expect(page.getByTestId("grant-id")).toHaveText("99999999-9999-4999-8999-000000000001");
  await expect(page.getByTestId("grant-active")).toContainText("Newest 200 events");
  await expect(page.getByTestId("grant-reason")).toHaveText("Investigating a refused checkout");
  await expect(page.getByTestId("grant-expires")).not.toBeEmpty();
  await expect(page.getByTestId("grant-remaining")).toHaveText("2 h 30 min left at page load");
  await expect(page.getByTestId("platform-events")).toContainText("PAGE_RANGE");
  await expect(page.getByTestId("platform-events")).toContainText("203.0.113.0/24");
  await expect(page.getByRole("main").getByRole("button")).toHaveCount(0);

  staff.stale = true;
  await page.goto("/platform");
  await expect(page.getByTestId("platform-reauth")).toContainText("recent sign-in");
  await page.getByTestId("platform-reauth-open").click();
  const again = page.getByRole("dialog", { name: "Confirm identity again" });
  await expect(again).toBeVisible();
  staff.stale = false;
  await again.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await again.getByLabel("Verification code", { exact: true }).fill(TOTP);
  await again.getByRole("button", { name: "Verify and continue" }).click();
  await expect(page.getByTestId("platform-organizations")).toBeVisible();

  await page.goto("/platform/organizations/33333333-3333-4333-8333-333333333333");
  await expect(page.getByTestId("platform-unknown")).toBeVisible();
  const malformed = await page.request.get("/platform/organizations/not-an-id", { maxRedirects: 0 });
  expect(malformed.status()).toBe(404);
});

test("the reason filter narrows events to one reason code and refuses anything that is not a code", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/events?event=104");
  await settled(page);
  await page.getByTestId("event-drawer").getByTestId("event-open-reason").click();
  await expect(page).toHaveURL(/\/app\/events\?reason=PAGE_RANGE$/);
  await settled(page);
  await expect(page.getByTestId("filter-reason")).toHaveValue("PAGE_RANGE");
  await expect(page.getByTestId("event-open")).toHaveCount(1);
  expect(workspace.find("GET", /^events$/).at(-1)?.query).toContain("reason=PAGE_RANGE");

  await page.getByTestId("filter-reason").fill("SECURITY_XSS");
  await page.getByTestId("filter-route").fill("search-v1");
  await page.getByTestId("filter-action").selectOption("allow");
  await page.getByTestId("filter-apply").click();
  await expect(page).toHaveURL(/action=allow&route_id=search-v1&reason=SECURITY_XSS$/);
  await expect(page.getByTestId("event-open")).toHaveCount(1);
  const narrowed = workspace.find("GET", /^events$/).at(-1)?.query ?? "";
  for (const part of ["action=allow", "route_id=search-v1", "reason=SECURITY_XSS"]) {
    expect(narrowed).toContain(part);
  }

  const before = workspace.find("GET", /^events$/).length;
  await page.getByTestId("filter-reason").fill("page range; drop");
  await page.getByTestId("filter-apply").click();
  await expect(page.getByRole("alert").filter({ hasText: "exact reason code" })).toBeVisible();
  await expect(page).toHaveURL(/reason=SECURITY_XSS$/);
  expect(workspace.find("GET", /^events$/).length).toBe(before);
  await expectAccessible(page);

  await page.goto("/app/events?reason=page_range%27--");
  await settled(page);
  await expect(page.getByTestId("filter-reason")).toHaveValue("");
  expect(workspace.find("GET", /^events$/).at(-1)?.query ?? "").not.toContain("reason=");
  await page.getByTestId("filter-reason").fill("NO_SUCH_REASON");
  await page.getByTestId("filter-apply").click();
  await expect(page.getByTestId("events-empty")).toBeVisible();
  await page.getByTestId("filter-clear").click();
  await expect(page).toHaveURL(/\/app\/events$/);
  await expect(page.getByTestId("filter-reason")).toHaveValue("");
});

test("filters chosen or typed while an earlier navigation is still loading are all kept", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/events");
  await settled(page);
  let held = 0;
  const first = Promise.withResolvers<void>();
  let gate = first.promise;
  await page.route(
    (url) => url.pathname.startsWith("/app/"),
    async (route) => {
      if (route.request().headers().rsc !== undefined) {
        held += 1;
        await gate;
      }
      await route.fallback();
    },
  );
  await page.getByTestId("filter-action").selectOption("allow");
  await expect(page.getByTestId("filter-action")).toHaveValue("allow");
  await page.getByTestId("filter-route").fill("search-v1");
  await page.getByTestId("filter-reason").fill("SECURITY_XSS");
  await page.getByTestId("filter-apply").click();
  await page.getByTestId("filter-session").fill(ALIAS);
  expect(new URL(page.url()).search, "the first navigation is still loading").toBe("");
  gate = sleep(700);
  first.resolve();
  await expect(page).toHaveURL(/\/app\/events\?action=allow&route_id=search-v1&reason=SECURITY_XSS$/);
  expect(held).toBeGreaterThan(0);
  await expect(page.getByTestId("filter-action")).toHaveValue("allow");
  await expect(page.getByTestId("filter-route")).toHaveValue("search-v1");
  await expect(page.getByTestId("filter-reason")).toHaveValue("SECURITY_XSS");
  await expect(page.getByTestId("filter-session")).toHaveValue(ALIAS);
  const sent = workspace.find("GET", /^events$/).at(-1)?.query ?? "";
  for (const part of ["action=allow", "route_id=search-v1", "reason=SECURITY_XSS"]) {
    expect(sent).toContain(part);
  }

  await page.getByTestId("filter-apply").click();
  await page.getByTestId("filter-action").selectOption("block");
  await page.getByTestId("filter-clear").click();
  await page.getByTestId("filter-route").fill("login-v1");
  await expect(page).toHaveURL(/\/app\/events$/);
  await expect(page.getByTestId("filter-action")).toHaveValue("");
  await expect(page.getByTestId("filter-route")).toHaveValue("login-v1");
  await expect(page.getByTestId("filter-session")).toHaveValue("");

  await page.goto("/app/endpoints");
  await settled(page);
  await page.getByTestId("route-query").fill("login");
  await page.getByTestId("route-search-submit").click();
  await page.getByTestId("route-query").fill("login-v1");
  await expect(page).toHaveURL(/\/app\/endpoints\?q=login$/);
  await expect(page.getByTestId("route-query")).toHaveValue("login-v1");
  await expect(page.getByTestId("route-open")).toHaveText(["/api/login"]);

  await page.goto("/app/sessions");
  await settled(page);
  await page.getByTestId("session-alias").fill(ALIAS);
  await page.getByTestId("session-submit").click();
  await page.getByTestId("session-alias").fill(ALIAS.slice(0, -1));
  await expect(page).toHaveURL(new RegExp(`/app/sessions\\?session=${ALIAS}$`));
  await expect(page.getByTestId("session-alias")).toHaveValue(ALIAS.slice(0, -1));
});

test("service health shows installation-wide counts with their time and says what it is not", async ({
  page,
  context,
  backend,
}) => {
  const staff: Staff = { grant: false, stale: false, calls: [] };
  await platform(context, staff);
  backend.staffRole = "support";
  backend.mfaEnabled = true;
  backend.pendingMfa = false;
  await page.goto("/platform");
  await page.getByTestId("platform-nav-health").click();
  await expect(page).toHaveURL(/\/platform\/health$/);
  await expect(page.getByTestId("page-title")).toHaveText("Service health");
  await expect(page.getByTestId("health-note")).toContainText("not a monitoring system");
  await expect(page.getByTestId("health-note")).toContainText("up to 10 seconds old");
  await expect(page.getByTestId("health").locator("[data-testid^='health-']").first()).toBeVisible();
  await expect(page.getByTestId("health-organizations-active")).toContainText("3");
  await expect(page.getByTestId("health-agents")).toContainText("within 5 min");
  await expect(page.getByTestId("health-agents")).toContainText("within 14 days");
  await expect(page.getByTestId("health-agents-seen_recently")).toContainText("Worth a look");
  await expect(page.getByTestId("health-migrations-latest")).toContainText("0014_platform_health");
  await expect(page.getByTestId("health-build-version")).toContainText("dev");
  await expect(page.getByTestId("health-computed")).toHaveCount(7);
  await expect(page.getByTestId("health-marked")).toHaveCount(1);
  await expect(page.getByRole("main")).not.toContainText(/healthy|all systems|uptime|operational/i);
  await expect(page.getByRole("main").locator("form, input, select, textarea")).toHaveCount(0);
  expect(staff.calls).not.toContain(`GET organizations/${ORG}/events`);
  await expectAccessible(page);

  staff.failing = true;
  await tabTo(page, page.getByTestId("health-refresh"));
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("health-alert_deliveries-failed_last_hour")).toContainText("Worth a look");
  await expect(page.getByTestId("health-marked")).toHaveCount(2);

  staff.stale = true;
  await page.reload();
  await expect(page.getByTestId("platform-reauth")).toBeVisible();
  await expect(page.getByTestId("health")).toHaveCount(0);

  backend.staffRole = null;
  staff.stale = false;
  await page.goto("/platform/health");
  await expect(page.getByTestId("platform-none")).toBeVisible();
  await expect(page.getByTestId("platform-nav-health")).toHaveCount(0);
});

test("the new screens are translated and fit a phone", async ({ page, context, baseURL, backend }) => {
  const staff: Staff = { grant: true, stale: false, calls: [] };
  await platform(context, staff);
  backend.staffRole = "support";
  backend.mfaEnabled = true;
  backend.pendingMfa = false;
  await context.addCookies([{ name: "waf_lang", value: "tr", url: baseURL ?? "" }]);
  await page.setViewportSize({ width: 390, height: 900 });
  for (const [path, key] of [
    [`/app/sessions?session=${ALIAS}`, "sessions.title"],
    ["/app/events?event=104", "events.title"],
    ["/app/ai", "ai.title"],
    ["/app/settings?tab=support", "settings.title"],
    ["/platform", "platform.organizations"],
    ["/platform/health", "platform.health"],
    [`/platform/organizations/${ORG}`, ""],
    ["/reset-password", "reset.askTitle"],
  ] as const) {
    await page.goto(path);
    await settled(page);
    if (key !== "") {
      await expect(page.getByTestId("page-title")).toHaveText(turkish[key] ?? "");
    }
    expect(await overflow(page), `${path} horizontal overflow`).toBeLessThanOrEqual(1);
    await expectAccessible(page);
  }
  await expect(page.getByRole("link", { name: turkish["signin.submit"] })).toBeVisible();
});

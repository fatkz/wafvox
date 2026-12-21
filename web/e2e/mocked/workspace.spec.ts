import { readFileSync } from "node:fs";
import { ORG_B } from "./backend";
import { expect, expectAccessible, tabTo, test as base } from "./fixtures";
import { ALIAS, THEMES, WIDTHS, Workspace, clipped, overflow, settled, useTheme } from "./sample";

const turkish = JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;

const SCREENS = [
  "/app/onboarding",
  "/app/overview",
  "/app/endpoints",
  "/app/endpoints?view=versions",
  "/app/events",
  `/app/sessions?session=${ALIAS}`,
  "/app/waf-actions",
  "/app/integrations",
  "/app/ai",
  "/app/ai/recommendations",
  "/app/settings",
  "/app/settings?tab=audit",
  "/app/settings?tab=alerts",
  "/app/settings?tab=retention",
  "/app/settings?tab=support",
  "/app/events?event=104",
  "/app/alerts",
  "/app/alerts?tab=rules",
  "/app/alerts?tab=webhooks",
  "/app/alerts?tab=deliveries",
  "/app/usage",
  "/app/usage?view=routes",
  "/app/usage?view=gaps",
  "/app/usage?view=reconcile",
  "/app/team",
];

const test = base.extend<{ workspace: Workspace }>({
  workspace: [
    async ({ context, backend }, provide) => {
      const workspace = new Workspace();
      await workspace.install(context);
      await backend.signIn();
      backend.seedConnector("cf-main");
      backend.seedRestriction("partial");
      await provide(workspace);
    },
    { auto: true },
  ],
});

for (const theme of THEMES) {
  for (const width of WIDTHS) {
    test(`workspace screens at ${width} pixels in the ${theme} theme have no overflow, clipping or accessibility finding`, async ({
      page,
      context,
      baseURL,
    }) => {
      test.setTimeout(120_000);
      await useTheme(context, baseURL, theme);
      await page.setViewportSize({ width, height: 900 });
      for (const path of SCREENS) {
        await page.goto(path);
        await settled(page);
        await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
        expect(await overflow(page), `${path} horizontal overflow`).toBeLessThanOrEqual(1);
        expect(await clipped(page), `${path} clipped content`).toEqual([]);
        await expectAccessible(page);
      }
    });
  }
}

test("a workspace request without a session goes to sign-in and returns to the requested screen", async ({
  page,
  context,
}) => {
  await context.clearCookies();
  const response = await page.request.get("/app/events?action=block", { maxRedirects: 0 });
  expect(response.status()).toBe(307);
  expect(response.headers().location).toMatch(/\/login\?next=%2Fapp%2Fevents%3Faction%3Dblock$/);
});

test("the workspace entry opens the overview for an organization with a site and setup for one without", async ({
  page,
  backend,
}) => {
  const second = backend.memberships[1];
  if (second) {
    second.role = "admin";
  }
  await page.goto("/app");
  await expect(page).toHaveURL(/\/app\/overview$/);
  await expect(page.getByTestId("page-title")).toHaveText("Overview");
  await page.getByTestId("org-switcher").selectOption(ORG_B);
  await page.goto("/app");
  await expect(page).toHaveURL(/\/app\/overview$/);
  await page.goto("/app/onboarding");
  await expect(page.getByTestId("onboarding-progress")).toHaveText("0 of 5 steps done");
  await expect(page.getByTestId("step-site")).toHaveAttribute("aria-current", "step");
  await expect(page.getByTestId("site-form")).toBeVisible();
});

test("the setup checklist resumes from the server state and evaluates a sample request", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/onboarding");
  await settled(page);
  const steps = page.getByTestId("onboarding-steps").locator("> li");
  await expect(steps).toHaveCount(5);
  await expect(steps).toHaveText([
    /Add a site/,
    /Register an agent/,
    /Verify the connection/,
    /Create first endpoint/,
    /See a sample result/,
  ]);
  for (const done of ["site", "agent", "connection", "endpoint"]) {
    await expect(page.getByTestId(`step-${done}`)).toHaveAttribute("data-done", "true");
  }
  await expect(page.getByTestId("step-sample")).toHaveAttribute("aria-current", "step");
  await page.getByTestId("sample-run").click();
  await expect(page.getByTestId("sample-action")).toHaveText("Allowed");
  expect(workspace.find("POST", /policy\/simulate$/)[0]?.body).toEqual({
    requests: [
      { name: "search-v1", method: "GET", path: "/search", query: [{ name: "q", value: "example" }] },
    ],
  });
  await expect(page.getByTestId("onboarding-complete")).toBeVisible();
  await page.reload();
  await settled(page);
  await expect(page.getByTestId("onboarding-progress")).toHaveText("5 of 5 steps done");
});

test("the navigation is reachable by keyboard, links the firewall panel and its collapsed state persists", async ({
  page,
  context,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/app/overview");
  await settled(page);
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  const navigation = page.getByRole("navigation", { name: "Main navigation" });
  for (const name of [
    "Connect site",
    "Overview",
    "Endpoints",
    "Events",
    "Sessions",
    "WAF actions",
    "Integrations",
    "AI review",
    "Recommendations",
    "Usage",
    "Team",
    "Settings",
    "Firewalls",
    "Restrictions",
  ]) {
    await expect(navigation.getByRole("link", { name, exact: true })).toBeVisible();
  }
  await expect(page.getByTestId("nav-overview")).toHaveAttribute("aria-current", "page");
  await tabTo(page, page.getByTestId("nav-events"));
  expect(
    await page.evaluate(() => getComputedStyle(document.activeElement ?? document.body).outlineStyle),
  ).toBe("solid");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/app\/events$/);
  await expect(page.getByTestId("nav-events")).toHaveAttribute("aria-current", "page");

  await page.getByTestId("nav-collapse").click();
  await expect(page.getByTestId("sidebar")).toHaveAttribute("data-collapsed", "true");
  await expect(page.getByTestId("nav-events")).toHaveAccessibleName("Events");
  expect((await context.cookies()).find((item) => item.name === "waf_nav")?.value).toBe("collapsed");
  await page.reload();
  await expect(page.getByTestId("sidebar")).toHaveAttribute("data-collapsed", "true");
  await expectAccessible(page);
  await page.getByTestId("nav-collapse").click();
  await expect(page.getByTestId("sidebar")).toHaveAttribute("data-collapsed", "false");

  await page.getByTestId("nav-firewalls").click();
  await expect(page).toHaveURL(/\/panel\/integrations\/firewalls$/);
  await expect(page.getByTestId("page-title")).toHaveText("Firewalls");
  await page.getByTestId("nav-overview").click();
  await expect(page).toHaveURL(/\/app\/overview$/);
});

test("on a phone the menu opens as a dialog that traps focus and closes with Escape", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/app/overview");
  await settled(page);
  await expect(page.getByTestId("sidebar")).toBeHidden();
  await page.getByTestId("menu-open").click();
  const drawer = page.getByRole("dialog", { name: "Main navigation" });
  await expect(drawer).toBeVisible();
  for (let presses = 0; presses < 30; presses += 1) {
    await page.keyboard.press("Tab");
    expect(await page.evaluate(() => document.activeElement?.closest("dialog") !== null)).toBe(true);
  }
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(page.getByTestId("menu-open")).toBeFocused();
  await page.getByTestId("menu-open").click();
  await page.getByTestId("menu-events").click();
  await expect(page).toHaveURL(/\/app\/events$/);
  await expect(drawer).toBeHidden();
});

test("the command search opens with the keyboard, filters screens and navigates", async ({ page }) => {
  await page.goto("/app/overview");
  await settled(page);
  await page.keyboard.press("Control+k");
  const palette = page.getByTestId("command-palette");
  await expect(palette).toBeVisible();
  await expect(page.getByTestId("command-input")).toBeFocused();
  await page.keyboard.type("sess");
  await expect(palette.getByRole("option")).toHaveCount(1);
  await expect(palette.getByRole("option", { selected: true })).toHaveText(/Sessions/);
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/app\/sessions$/);
  await expect(palette).toBeHidden();
  await page.getByTestId("command-open").click();
  await page.keyboard.type("zzz");
  await expect(palette.getByRole("status")).toHaveText("No screen matches.");
  await page.keyboard.press("Escape");
  await expect(palette).toBeHidden();
  await expect(page.getByTestId("command-open")).toBeFocused();
});

test("the top bar shows organization, environment, date range and last update, and pauses live views", async ({
  page,
  workspace,
}) => {
  await page.clock.install({ time: new Date("2026-12-18T09:00:00Z") });
  await page.goto("/app/overview");
  await settled(page);
  await expect(page.getByTestId("org-switcher")).toBeVisible();
  await expect(page.getByTestId("environment-switcher")).toContainText("All environments");
  await expect(page.getByTestId("last-updated")).toHaveText(/^Updated \d{2}:\d{2}:\d{2}$/);
  const before = workspace.find("GET", /^traffic\/summary$/).length;
  await page.clock.fastForward(16_000);
  await expect.poll(() => workspace.find("GET", /^traffic\/summary$/).length).toBeGreaterThan(before);
  await page.getByTestId("live-toggle").click();
  await expect(page.getByTestId("live-toggle")).toHaveAttribute("aria-checked", "false");
  await expect(page.getByTestId("live-toggle")).toHaveText("Live updates paused");
  const paused = workspace.find("GET", /^traffic\/summary$/).length;
  await page.clock.fastForward(60_000);
  expect(workspace.find("GET", /^traffic\/summary$/).length).toBe(paused);
  await page.getByTestId("live-toggle").click();
  await page.clock.fastForward(16_000);
  await expect.poll(() => workspace.find("GET", /^traffic\/summary$/).length).toBeGreaterThan(paused);

  await page.getByTestId("range-open").click();
  const dialog = page.getByTestId("range-dialog");
  await expect(dialog).toBeVisible();
  await dialog.getByTestId("range-24h").check();
  await dialog.getByTestId("range-apply").click();
  await expect(page).toHaveURL(/\/app\/overview\?range=24h$/);
  await expect(page.getByTestId("range-open")).toContainText("Last 24 hours");
  const span = (name: RegExp) => {
    const query = new URLSearchParams(workspace.find("GET", name).at(-1)?.query ?? "");
    return Date.parse(query.get("to") ?? "") - Date.parse(query.get("from") ?? "");
  };
  await expect.poll(() => span(/^traffic\/summary$/)).toBe(24 * 3600 * 1000);
  await page.getByTestId("range-open").click();
  await dialog.getByTestId("range-7d").check();
  await dialog.getByTestId("range-apply").click();
  await expect.poll(() => span(/^traffic\/series$/)).toBe(7 * 24 * 3600 * 1000);
});

test("the overview reads counters, refusals and latency from the usage ledger", async ({ page }) => {
  await page.goto("/app/overview");
  await settled(page);
  await expect(page.getByTestId("tile-rate")).toContainText("0.28");
  await expect(page.getByTestId("tile-rate")).toContainText("1,000 requests in the range");
  await expect(page.getByTestId("tile-blocked")).toContainText("20");
  await expect(page.getByTestId("tile-would-block")).toContainText("30");
  await expect(page.getByTestId("tile-p99")).toContainText("61.5");
  await expect(page.getByTestId("provisional")).toHaveCount(0);
  await expect(page.locator("[data-testid^='no-source-']")).toHaveCount(0);
  const chart = page.getByTestId("time-series");
  await expect(chart).toContainText("Unit: requests");
  await expect(chart).toContainText("Source: usage ledger");
  await expect(chart).toContainText("Complete counters, not sampled");
  await expect(page.getByTestId("refusal-breakdown")).toContainText("Validation");
  await expect(page.getByRole("list", { name: "Reasons" })).toContainText("PAGE_RANGE");
  const latency = page.getByRole("table", { name: "Latency by stage" });
  await expect(latency.getByRole("row")).toHaveCount(4);
  await expect(latency).toContainText("Local inspection");
  await expect(page.getByRole("table", { name: "Latest events" }).getByRole("row")).toHaveCount(5);
});

test("event filters live in the URL, survive a reload and reject values outside the schema", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/events");
  await settled(page);
  await expect(page.getByTestId("event-action")).toHaveText([
    "Blocked",
    "Would block (observe)",
    "Allowed",
    "Rate limited",
  ]);
  await page.getByTestId("filter-action").selectOption("block");
  await expect(page).toHaveURL(/\/app\/events\?action=block$/);
  await expect(page.getByTestId("event-action")).toHaveText(["Blocked"]);
  await page.getByTestId("filter-route").fill("search-v1");
  await page.getByTestId("filter-apply").click();
  await expect(page).toHaveURL(/action=block&route_id=search-v1$/);
  await page.reload();
  await settled(page);
  await expect(page.getByTestId("filter-action")).toHaveValue("block");
  await expect(page.getByTestId("filter-route")).toHaveValue("search-v1");
  const last = workspace.find("GET", /^events$/).at(-1)?.query ?? "";
  expect(last).toContain("action=block");
  expect(last).toContain("route_id=search-v1");
  expect(last).toMatch(/from=2026-|from=\d{4}-/);

  await page.goto("/app/events?action=drop%20table&route_id=..%2F..%2Fetc&before=-5&event=%3Cscript%3E");
  await settled(page);
  await expect(page.getByTestId("filter-action")).toHaveValue("");
  await expect(page.getByTestId("filter-route")).toHaveValue("");
  const clean = workspace.find("GET", /^events$/).at(-1)?.query ?? "";
  expect(clean).not.toMatch(/action=|route_id=|before=/);
  await page.getByTestId("filter-clear").click();
  await expect(page).toHaveURL(/\/app\/events$/);
});

test("one click on an event opens the detail drawer and two clicks reach the rule and the rollback screen", async ({
  page,
}) => {
  await page.goto("/app/events?action=block");
  await settled(page);
  await page.getByTestId("event-open").first().click();
  const drawer = page.getByRole("dialog", { name: "Event detail" });
  await expect(drawer).toBeVisible();
  await expect(page).toHaveURL(/action=block&event=104$/);
  await expect(drawer).toContainText("req-sample-104");
  await expect(drawer).toContainText("PAGE_RANGE");
  await expect(drawer).toContainText("query.page");
  await expect(drawer).toContainText("rev-7");
  await expect(drawer).not.toContainText("203.0.113.7");
  await expect(page.locator("[data-testid^='no-source-']")).toHaveCount(0);
  await expect(drawer.getByTestId("context-policy")).toContainText("Running now");
  await expect(drawer.getByTestId("linked-restriction")).toContainText("cloudflare");
  await expect(drawer.getByTestId("session-history").getByRole("listitem")).toHaveCount(3);
  await expectAccessible(page);
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(/\/app\/events\?action=block$/);
  await expect(page.getByTestId("event-open").first()).toBeFocused();

  await page.getByTestId("event-open").first().click();
  await drawer.getByTestId("event-open-rule").click();
  await expect(page).toHaveURL(/\/app\/endpoints\?route=search-v1$/);
  await expect(page.getByRole("dialog", { name: "GET /search" })).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(/action=block&event=104$/);
  await expect(page.getByTestId("filter-action")).toHaveValue("block");
  await drawer.getByTestId("event-open-rollback").click();
  await expect(page).toHaveURL(/\/app\/endpoints\?view=versions$/);
  await expect(page.getByTestId("rollback-open")).toBeVisible();
});

test("events page through the cursor and tables scroll inside their own area on a phone", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/app/events");
  await settled(page);
  const table = page.getByTestId("events-table");
  const sizes = await table.evaluate((node) => ({ inner: node.scrollWidth, outer: node.clientWidth }));
  expect(sizes.inner).toBeGreaterThan(sizes.outer);
  expect(await overflow(page)).toBeLessThanOrEqual(1);
  await table.focus();
  await expect(table).toBeFocused();
  await expect(page.getByTestId("page-previous")).toBeDisabled();
  await page.getByTestId("page-next").click();
  await expect(page).toHaveURL(/before=101$/);
  await expect(page.getByTestId("event-action")).toHaveCount(1);
  await page.getByTestId("page-previous").click();
  await expect(page).toHaveURL(/\/app\/events$/);
  await expect(page.getByTestId("event-action")).toHaveCount(4);
});

test("an empty result, a refused request and a lost connection each have their own state", async ({
  page,
  workspace,
}) => {
  workspace.emptyEvents = true;
  await page.goto("/app/events");
  await settled(page);
  await expect(page.getByTestId("events-empty")).toContainText("No event matches");

  workspace.emptyEvents = false;
  workspace.forbidden = /^(audit|ai\/settings)$/;
  await page.goto("/app/ai");
  await settled(page);
  await expect(page.getByTestId("forbidden")).toContainText("Not allowed for your role");
  await expect(page.getByTestId("ai-status")).toBeVisible();

  workspace.forbidden = null;
  await page.goto("/app/events");
  await settled(page);
  await expect(page.getByTestId("disconnected")).toHaveCount(0);
  workspace.offline = true;
  await page.getByTestId("filter-action").selectOption("block");
  await expect(page.getByTestId("offline")).toContainText("Connection lost");
  await expect(page.getByTestId("disconnected")).toContainText("Last data:");
  await expect(page.getByTestId("disconnected")).toContainText(/\d{2}:\d{2}:\d{2}/);
  await expectAccessible(page);
  workspace.offline = false;
  await page.getByTestId("disconnected-retry").click();
  await expect(page.getByTestId("disconnected")).toHaveCount(0);
  await expect(page.getByTestId("event-action")).toHaveText(["Blocked"]);
});

test("the endpoints screen searches routes, shows field rules and keeps publishing as separate steps", async ({
  page,
}) => {
  await page.goto("/app/endpoints");
  await settled(page);
  await expect(page.getByTestId("route-open")).toHaveText(["/search", "/api/login"]);
  await page.getByTestId("route-query").fill("login");
  await page.getByTestId("route-search-submit").click();
  await expect(page).toHaveURL(/\/app\/endpoints\?q=login$/);
  await expect(page.getByTestId("route-open")).toHaveText(["/api/login"]);
  await page.getByTestId("route-query").fill("");
  await page.getByTestId("route-search-submit").click();
  await expect(page.getByTestId("route-open")).toHaveText(["/search", "/api/login"]);
  await page.getByTestId("route-open").first().click();
  const drawer = page.getByRole("dialog", { name: "GET /search" });
  await expect(drawer.getByRole("table", { name: "Fields" })).toContainText("query.q");
  await expect(drawer.getByRole("table", { name: "Fields" })).toContainText("max_length=100");
  await drawer.getByTestId("route-sample").click();
  await expect(drawer.getByTestId("sample-draft")).toContainText("Allowed");
  await page.keyboard.press("Escape");
  await page.getByTestId("tab-versions").click();
  await expect(page).toHaveURL(/view=versions$/);
  await expect(page.getByTestId("rollout-active")).toHaveText("rev-7");
  await expect(page.getByTestId("version-state")).toHaveText(["Published"]);
  await expect(page.getByTestId("publish-impact")).toBeVisible();
  await page.keyboard.press("ArrowLeft");
  await expect(page.getByTestId("tab-routes")).toBeFocused();
  await expect(page.getByTestId("tab-routes")).toHaveAttribute("aria-selected", "true");
});

test("WAF actions and integrations read the real management endpoints and link to the firewall panel", async ({
  page,
}) => {
  await page.goto("/app/waf-actions");
  await settled(page);
  const table = page.getByRole("table", { name: "WAF actions" });
  await expect(table.getByRole("row")).toHaveCount(4);
  await expect(page.getByTestId("action-state")).toHaveText(["Confirmed", "Failed", "Submitted"]);
  await expect(table).toContainText("AUTH_REJECTED");
  await expect(table).toContainText("Membership checked");
  await expect(page.getByTestId("queue-halt")).toHaveText("Enforcement running");
  await page.getByTestId("action-open").first().click();
  await expect(page).toHaveURL(/\/panel\/restrictions\/[0-9a-f-]+$/);
  await expect(page.getByTestId("page-title")).toHaveText("Restriction: 203.0.113.7");

  await page.goto("/app/integrations");
  await settled(page);
  await expect(page.getByRole("table", { name: "Agents" })).toContainText("edge-1");
  await expect(page.getByTestId("agent-link")).toHaveText(["Connected"]);
  await expect(page.getByRole("table", { name: "Firewall connections" })).toContainText("Cloudflare Main");
  await page.getByTestId("agent-revoke").click();
  const dialog = page.getByRole("dialog", { name: "Revoke agent?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
});

test("settings tabs, the team table and the usage screen show roles, the audit trail and no price", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/settings");
  await settled(page);
  await expect(page.getByRole("tab")).toHaveText([
    "Members and roles",
    "Retention",
    "Alerts",
    "Mail",
    "Support access",
    "Audit trail",
    "Usage",
  ]);
  await expect(page.getByRole("table", { name: "Members" })).toContainText("analyst@example.com");
  await page.getByTestId("tab-audit").click();
  await expect(page).toHaveURL(/tab=audit$/);
  await expect(page.getByRole("table", { name: "Audit trail" })).toContainText("policy.rollout");
  await page.getByTestId("tab-retention").click();
  await expect(page.getByTestId("retention-event_days")).toHaveValue("30");
  await expect(page.getByTestId("tab-quotas")).toHaveCount(0);
  await page.getByTestId("tab-alerts").click();
  await expect(page.getByTestId("rules-table")).toContainText("Refusal series");

  await page.goto("/app/team");
  await settled(page);
  await page.getByTestId("invite-email").fill("new.member@example.com");
  await page.getByTestId("invite-role").selectOption("developer");
  await page.getByTestId("invite-submit").click();
  await expect(page.getByTestId("toast")).toContainText("new.member@example.com");
  expect(workspace.find("POST", /^invitations$/)[0]?.body).toEqual({
    email: "new.member@example.com",
    role: "developer",
  });

  for (const gone of ["/app/billing", "/pricing"]) {
    const answer = await page.request.get(gone, { maxRedirects: 0 });
    expect(answer.status(), gone).toBe(404);
  }
  await page.goto("/app/usage");
  await settled(page);
  await expect(page.getByTestId("ledger-requests")).toContainText("1,000");
  await expect(page.getByTestId("limits-table")).toHaveCount(0);
  await expect(page.locator("[data-testid^='no-source-']")).toHaveCount(0);
  await expect(page.getByRole("main")).not.toContainText(
    /[$€£]\s?\d|per month|subscribe|upgrade|invoice|billing|pricing|quota|limits?\b/i,
  );
  await expect(page.getByRole("navigation").first()).not.toContainText(/pricing|billing|quota|limits|plans/i);
});

test("workspace labels come from the Turkish locale file and motion collapses when reduced", async ({
  page,
  context,
  baseURL,
}) => {
  await context.addCookies([{ name: "waf_lang", value: "tr", url: baseURL ?? "" }]);
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("/app/overview");
  await settled(page);
  await expect(page.locator("html")).toHaveAttribute("lang", "tr");
  await expect(page.getByTestId("page-title")).toHaveText(turkish["overview.title"] ?? "");
  await expect(page.getByTestId("nav-events")).toHaveText(turkish["nav.events"] ?? "");
  await expect(page.getByTestId("time-series")).toContainText(turkish["traffic.unsampled"] ?? "");
  await expect(page.getByRole("table", { name: turkish["traffic.latency"] })).toContainText(
    turkish["latencyStage.origin_wait"] ?? "",
  );
  await expectAccessible(page);
  await page.goto("/app/events");
  await settled(page);
  await page.getByTestId("event-open").first().click();
  const drawer = page.getByTestId("event-drawer");
  await expect(drawer).toBeVisible();
  expect(
    Number.parseFloat(await drawer.evaluate((node) => getComputedStyle(node).animationDuration)),
  ).toBeLessThan(0.001);
  const toggle = page.getByTestId("live-toggle").locator("span").first();
  expect(
    Number.parseFloat(await toggle.evaluate((node) => getComputedStyle(node).transitionDuration)),
  ).toBeLessThan(0.001);
});

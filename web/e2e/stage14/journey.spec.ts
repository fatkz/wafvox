import { expect, test } from "@playwright/test";
import { expectAccessible } from "../mocked/fixtures";
import { THEMES, WIDTHS, overflow, settled } from "../mocked/sample";
import {
  ADDRESS,
  HOSTNAME,
  ORIGIN_URL,
  ROUTE_ID,
  RULE_TEXT,
  WAIT_MS,
  WEBHOOK_URL,
  check,
  env,
  eventually,
  expectFocusRing,
  expectTrapped,
  keyboardTo,
  need,
  organizationName,
  prefer,
  readState,
  saveState,
  secondStepCode,
  shot,
  signIn,
  stepUp,
  sweep,
  turkish,
  watch,
} from "./support";

const email = () => need("E2E_EMAIL");
const password = () => need("E2E_PASSWORD");
const organization = () => organizationName(email());

test(
  "a visitor signs up with the keyboard and is told to confirm the address",
  { tag: "@signup" },
  async ({ page, context, baseURL }) => {
    const seen = watch(page);
    const words = turkish();
    for (const theme of THEMES) {
      await prefer(context, baseURL, { theme, lang: "en" });
      for (const width of WIDTHS) {
        await page.setViewportSize({ width, height: 900 });
        await page.goto("/signup");
        await check(page, "signup");
        await page.goto("/login");
        await check(page, "login");
      }
    }
    await prefer(context, baseURL, { theme: "light", lang: "tr" });
    await page.setViewportSize({ width: 390, height: 900 });
    await page.goto("/signup");
    await check(page, "signup");
    await expect(page.getByTestId("page-title")).toHaveText(words["signup.title"] ?? "");
    await expect(page.getByTestId("signup-submit")).toHaveText(words["signup.submit"] ?? "");

    await prefer(context, baseURL, { theme: "light", lang: "en" });
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/login");
    await settled(page);
    await keyboardTo(page, page.getByTestId("signin-signup"));
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/signup$/);
    await settled(page);

    await page.getByTestId("signup-submit").click();
    await expect(page.getByRole("alert").first()).toBeVisible();
    await expectAccessible(page);
    await shot(page, "signup-invalid");

    await keyboardTo(page, page.getByTestId("signup-name"));
    await page.keyboard.type("Stage Fourteen Owner");
    await page.keyboard.press("Tab");
    await expect(page.getByTestId("signup-email")).toBeFocused();
    await page.keyboard.type(email());
    await page.keyboard.press("Tab");
    await expect(page.getByTestId("signup-organization")).toBeFocused();
    await page.keyboard.type(organization());
    await page.keyboard.press("Tab");
    await expect(page.getByTestId("signup-password")).toBeFocused();
    await page.keyboard.type(password());
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("signup-sent")).toBeVisible();
    await expect(page.getByTestId("page-title")).toHaveText("Check your inbox");
    await check(page, "signup-sent");
    await expect(page.getByRole("main")).not.toContainText(/[$€£]\s?\d|per month|subscribe|upgrade|invoice/i);
    expect(seen.problems).toEqual([]);
  },
);

test(
  "the owner confirms the address, sees empty states and connects a site up to agent enrolment",
  { tag: "@connect" },
  async ({ page, context, baseURL }) => {
    const seen = watch(page);
    await prefer(context, baseURL, { theme: "light", lang: "en" });
    await page.setViewportSize({ width: 1440, height: 900 });

    await page.goto("/verify-email");
    await expect(page.getByTestId("verify-missing")).toBeVisible();
    await page.goto(`/verify-email?token=${encodeURIComponent(need("E2E_VERIFY_TOKEN"))}`);
    await check(page, "verify-email");
    await page.getByTestId("verify-password").fill(password());
    await page.getByTestId("verify-submit").click();
    await expect(page.getByTestId("verify-done")).toBeVisible();
    await page.getByTestId("verify-to-login").click();
    await expect(page).toHaveURL(/\/login\?next=/);
    await page.getByTestId("signin-email").fill(email());
    await page.getByTestId("signin-password").fill(password());
    await page.getByTestId("signin-submit").click();
    await expect(page).toHaveURL(/\/app\/onboarding$/);
    await settled(page);

    const empty: [string, string, string][] = [
      ["/app/overview", "overview-setup", "empty-overview"],
      ["/app/events", "events-empty", "empty-events"],
      ["/app/alerts", "alerts-empty", "empty-alerts"],
      ["/app/alerts?tab=webhooks", "webhooks-empty", "empty-webhooks"],
      ["/app/alerts?tab=deliveries", "deliveries-empty", "empty-deliveries"],
      ["/app/usage", "ledger-empty", "empty-usage"],
      ["/app/usage?view=gaps", "gaps-empty", "empty-gaps"],
    ];
    for (const width of [WIDTHS[0], WIDTHS[3]]) {
      await page.setViewportSize({ width, height: 900 });
      for (const [path, marker, name] of empty) {
        await page.goto(path);
        await settled(page);
        await expect(page.getByTestId(marker), `${path} shows its empty state`).toBeVisible();
        await check(page, name);
      }
    }
    await page.goto("/app/usage");
    await settled(page);
    await expect(page.locator("[data-testid*='limit'], [data-testid*='quota']")).toHaveCount(0);
    for (const gone of ["/pricing", "/app/billing"]) {
      expect((await page.request.get(gone, { maxRedirects: 0 })).status(), gone).toBe(404);
    }
    await page.goto("/app/alerts?tab=rules");
    await settled(page);
    await expect(page.getByTestId("rules-table")).toContainText("Refusal disputed");

    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/app/onboarding");
    await settled(page);
    await check(page, "onboarding-site");
    await keyboardTo(page, page.getByTestId("site-project"));
    await page.keyboard.type("web");
    await page.getByTestId("site-environment").fill("test");
    await page.getByTestId("site-kind").selectOption("test");
    await page.getByTestId("site-name").fill("lab");
    await page.getByTestId("site-hostname").fill(HOSTNAME);
    await page.getByTestId("site-origin").fill(ORIGIN_URL);
    await page.getByTestId("site-profile").selectOption("inline");
    await keyboardTo(page, page.getByTestId("site-submit"));
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("verify-demo")).toBeVisible();
    await check(page, "onboarding-verify");
    await page.getByTestId("verify-demo").click();
    await expect(page.getByTestId("code-issue")).toBeVisible();
    await keyboardTo(page, page.getByTestId("code-issue"));
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("code-shown")).toBeVisible();
    const code = (await page.getByTestId("enroll-code").innerText()).trim();
    expect(code.length).toBeGreaterThan(8);
    saveState({ enroll_code: code });
    for (const width of WIDTHS) {
      await page.setViewportSize({ width, height: 900 });
      expect(await overflow(page), "enrolment step horizontal overflow").toBeLessThanOrEqual(1);
    }
    await expectAccessible(page);
    expect(seen.problems).toEqual([]);
  },
);

test(
  "the owner writes a rule in the policy editor, tests it and publishes the version",
  { tag: "@policy" },
  async ({ page, context, baseURL }) => {
    const seen = watch(page);
    await prefer(context, baseURL, { theme: "light", lang: "en" });
    await page.setViewportSize({ width: 1440, height: 900 });
    await signIn(page, email(), password(), "/app/onboarding");
    await settled(page);
    await expect(page.getByTestId("no-agents")).toHaveCount(0);
    await check(page, "onboarding-agent-connected");

    await page.goto("/app/endpoints");
    await settled(page);
    await check(page, "endpoints-empty");
    const add = page.getByTestId("route-add");
    await keyboardTo(page, add);
    await page.keyboard.press("Enter");
    const dialog = page.getByTestId("route-add-dialog");
    await expect(dialog).toBeVisible();
    await expectTrapped(page, dialog);
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(add).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(dialog).toBeVisible();
    await dialog.getByTestId("assist-id").fill(ROUTE_ID);
    await dialog.getByTestId("assist-method-GET").check();
    await dialog.getByTestId("assist-path").fill("/search");
    await dialog.getByTestId("assist-text").fill(RULE_TEXT);
    await dialog.getByTestId("assist-suggest").click();
    await expect(dialog.getByTestId("assist-result")).toBeVisible();
    await expectAccessible(page);
    await shot(page, "endpoint-suggestion");
    await dialog.getByTestId("assist-save").click();
    await expect(page.getByTestId("toast").last()).toContainText("Saved in observe mode.");
    await expect(dialog).toBeHidden();

    await page.getByTestId("route-open").first().click();
    const drawer = page.getByTestId("route-drawer");
    await expect(drawer).toBeVisible();
    await expect(drawer.getByTestId("route-fields")).toContainText("query.page");
    const observe = drawer.getByTestId("route-observe");
    if ((await observe.getAttribute("aria-checked")) === "true") {
      await observe.click();
      await expect(page.getByTestId("toast").last()).toContainText("Mode saved to draft");
    }
    await expect(observe).toHaveAttribute("aria-checked", "false");
    await drawer.getByTestId("route-sample").click();
    await expect(drawer.getByTestId("sample-draft")).toBeVisible();
    await drawer.getByTestId("route-save-test").click();
    await expect(page.getByTestId("toast").last()).toContainText("saved as test");
    await check(page, "endpoint-rule");
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();

    await page.getByTestId("tab-versions").click();
    await expect(page).toHaveURL(/view=versions/);
    await page.getByTestId("build-note").fill("Stage 14 journey rule");
    await page.getByTestId("build-submit").click();
    await page.getByTestId("version-test").first().click();
    await expect(page.getByTestId("version-state").first()).toHaveText(/Tested/i, { timeout: 60_000 });
    seen.expected.push(/\/versions\/[^/]+\/rollout$/);
    await page.getByTestId("version-full").first().click();
    await stepUp(
      page,
      password(),
      page
        .getByTestId("version-state")
        .filter({ hasText: /Published/i })
        .first(),
      WAIT_MS,
    );
    const active = page.getByTestId("rollout-active").locator("code");
    await expect(active).not.toHaveText("—", { timeout: WAIT_MS });
    const label = (await active.innerText()).trim();
    expect(label, "the active version label is shown").not.toBe("");
    saveState({ version_label: label });
    await check(page, "versions-published");
    expect(seen.problems).toEqual([]);
  },
);

test(
  "the refusal reaches events, is disputed, becomes a firewall task and is rolled back",
  { tag: "@operate" },
  async ({ page, context, baseURL }) => {
    test.setTimeout(1_500_000);
    const seen = watch(page);
    seen.expected.push(/\/management\/v1\/restrictions\/[^/]+\/approve$/);
    await prefer(context, baseURL, { theme: "light", lang: "en" });
    await page.setViewportSize({ width: 1440, height: 900 });
    await signIn(page, email(), password(), "/app/events?action=block");
    await settled(page);

    await test.step("the refused request appears under events", async () => {
      await eventually(page, page.getByTestId("event-open"), "the refused request");
      await check(page, "events-refusal");
      const open = page.getByTestId("event-open").first();
      await keyboardTo(page, open);
      await page.keyboard.press("Enter");
      const drawer = page.getByTestId("event-drawer");
      await expect(drawer).toBeVisible();
      await expect(drawer).toContainText(ROUTE_ID);
      await expect(drawer.getByTestId("event-decision")).toHaveText(/Blocked/);
      await expect(drawer).toContainText(String(env("E2E_REFUSED_STATUS", "400")));
      await expectTrapped(page, drawer);
      await page.keyboard.press("Escape");
      await expect(drawer).toBeHidden();
      await expect(open).toBeFocused();
    });

    await test.step("the event context reaches the rule, the site, the agent and the session history", async () => {
      await page.getByTestId("event-open").first().click();
      const drawer = page.getByTestId("event-drawer");
      await expect(drawer.getByTestId("context-policy")).toContainText(readState().version_label ?? "");
      await expect(drawer.getByTestId("route-removed")).toHaveCount(0);
      await expect(drawer.getByTestId("event-open-rule")).toHaveAttribute(
        "href",
        `/app/endpoints?route=${ROUTE_ID}`,
      );
      await expect(drawer.getByTestId("event-open-site")).toBeVisible();
      await expect(drawer.getByTestId("event-open-agent")).toBeVisible();
      await expect(drawer.locator("[data-testid^='withheld-']")).toHaveCount(0);
      await check(page, "event-context");
      const history = drawer.getByTestId("event-open-session");
      if ((await history.count()) > 0) {
        await history.click();
        await settled(page);
        await expect(page).toHaveURL(/\/app\/sessions\?session=[0-9a-f]{64}$/);
        await expect(page.getByTestId("session-ref")).toHaveText(/^[0-9a-f]{64}$/);
        await expect(page.getByTestId("session-timeline").getByRole("listitem").first()).toBeVisible();
        await check(page, "session-history");
        await page.goto("/app/events?action=block");
        await settled(page);
      } else {
        await expect(drawer.getByTestId("session-none")).toBeVisible();
        await page.keyboard.press("Escape");
      }
    });

    await test.step("the publish step is a deployment marker on the traffic chart", async () => {
      await page.goto("/app/overview");
      await settled(page);
      const markers = page.getByTestId("marker-list");
      await expect(markers).toContainText(readState().version_label ?? "", { timeout: 60_000 });
      await expect(page.getByTestId("tile-restricted")).toBeVisible();
      await check(page, "overview-marker");
      await page.goto("/app/events?action=block");
      await settled(page);
    });

    await test.step("the refusal is disputed", async () => {
      await page.getByTestId("event-open").first().click();
      const drawer = page.getByTestId("event-drawer");
      await expect(drawer.getByTestId("dispute-form")).toBeVisible();
      await drawer
        .getByTestId("dispute-note")
        .fill("A valid page number was refused during the journey check");
      await check(page, "event-dispute");
      await drawer.getByTestId("dispute-submit").click();
      await expect(drawer.getByTestId("event-disputed")).toBeVisible();
      await expect(drawer.getByTestId("dispute-form")).toHaveCount(0);
      await check(page, "event-disputed");
      await page.keyboard.press("Escape");
    });

    await test.step("a restriction for the address creates a firewall task", async () => {
      await page.goto("/panel/restrictions/new");
      const field = (name: string) => page.getByRole("textbox", { name, exact: true });
      const site = page.getByRole("combobox", { name: "Site", exact: true });
      if (env("E2E_SITE_ID") !== "" && (await site.count()) > 0) {
        await site.selectOption(env("E2E_SITE_ID"));
      }
      await field("IP address").fill(ADDRESS);
      await field("Route id").fill(ROUTE_ID);
      await page.getByRole("combobox", { name: "Method", exact: true }).selectOption("GET");
      await field("Route path").fill("/search");
      await field("Reason").fill("Stage 14 journey restriction");
      await page.getByRole("button", { name: "Preview", exact: true }).click();
      await expect(page.getByRole("heading", { name: "Preview", exact: true })).toBeVisible({
        timeout: 60_000,
      });
      await page.getByRole("button", { name: "Approve and apply", exact: true }).click();
      await stepUp(
        page,
        password(),
        page.getByRole("heading", { name: `Restriction: ${ADDRESS}`, exact: true }),
      );
    });

    await test.step("the task is listed under WAF actions and is revoked there", async () => {
      await page.goto("/app/waf-actions");
      await settled(page);
      const table = page.getByTestId("actions-table");
      await expect(table).toContainText(ADDRESS);
      await check(page, "waf-actions-task");
      const revoke = page.getByTestId("action-revoke").first();
      await keyboardTo(page, revoke);
      await page.keyboard.press("Enter");
      const dialog = page.getByTestId("revoke-dialog");
      await expect(dialog).toBeVisible();
      await expectTrapped(page, dialog, 6);
      await page.keyboard.press("Escape");
      await expect(dialog).toBeHidden();
      await expect(revoke).toBeFocused();
      await page.keyboard.press("Enter");
      await dialog.getByTestId("revoke-reason").fill("Stage 14 journey roll back");
      await dialog.getByTestId("revoke-confirm").click();
      await expect(dialog).toBeHidden({ timeout: 60_000 });
      await expect(page.getByTestId("toast").last()).toContainText("Revoke started");
      await expect(table).toContainText(/Revoking|Revoked/, { timeout: WAIT_MS });
      await expect(table).toContainText("Revoked", { timeout: WAIT_MS });
      await expect(page.getByTestId("action-revoke")).toHaveCount(0);
      await check(page, "waf-actions-revoked");
    });

    await test.step("a webhook is created, its secret is shown once, and the dispute alert is muted", async () => {
      await page.goto("/app/alerts?tab=webhooks");
      await settled(page);
      await page.getByTestId("webhook-url").fill("http://insecure.example.com/hook");
      await page.getByTestId("webhook-create-submit").click();
      await expect(page.getByRole("alert").first()).toContainText("https");
      await page.getByTestId("webhook-url").fill(WEBHOOK_URL);
      await keyboardTo(page, page.getByTestId("webhook-create-submit"));
      await page.keyboard.press("Enter");
      const secret = page.getByTestId("secret-dialog");
      await expect(secret).toBeVisible();
      await expect(secret.getByTestId("secret-once")).toContainText("shown only once");
      const value = await secret.getByTestId("secret-value").inputValue();
      expect(value.length).toBeGreaterThan(16);
      await expectTrapped(page, secret, 6);
      await expectAccessible(page);
      await secret.getByTestId("secret-stored").click();
      await expect(secret).toBeHidden();
      await expect(page.getByTestId("webhooks-table")).toContainText("/***");
      expect(await page.content()).not.toContain(value);
      await page.reload();
      await settled(page);
      expect(await page.content()).not.toContain(value);
      await page.getByTestId("webhook-test").first().click();
      await expect(page.getByTestId("webhook-test-result")).toBeVisible({ timeout: 60_000 });
      await check(page, "alerts-webhooks");
      await page.getByTestId("tab-deliveries").click();
      await expect(page.getByTestId("deliveries-table")).toContainText("Test", { timeout: 60_000 });
      await check(page, "alerts-deliveries");

      await page.goto("/app/alerts?kind=refusal_disputed");
      await settled(page);
      await eventually(page, page.getByTestId("alert-mute"), "the alert raised by the dispute");
      const mute = page.getByTestId("alert-mute").first();
      await keyboardTo(page, mute);
      await page.keyboard.press("Enter");
      const dialog = page.getByTestId("mute-dialog");
      await expect(dialog).toBeVisible();
      await expectTrapped(page, dialog, 6);
      await page.keyboard.press("Escape");
      await expect(dialog).toBeHidden();
      await expect(mute).toBeFocused();
      await page.keyboard.press("Enter");
      await dialog.getByTestId("mute-minutes").selectOption("60");
      await dialog.getByTestId("mute-reason").fill("Handled during the journey check");
      await dialog.getByTestId("mute-submit").click();
      await expect(dialog).toBeHidden();
      await expect(page.getByTestId("alert-state").first()).toContainText("Muted");
      await expect(page.getByTestId("alert-unmute").first()).toBeVisible();
      await check(page, "alerts-muted");
    });

    await test.step("usage reads the ledger only and retention is validated", async () => {
      await page.goto("/app/usage");
      await settled(page);
      await expect(page.getByTestId("ledger-totals")).toBeVisible();
      await expect(page.locator("[data-testid*='limit'], [data-testid*='quota']")).toHaveCount(0);
      await expect(page.getByRole("main")).not.toContainText(
        /[$€£]\s?\d|per month|subscribe|upgrade|invoice|billing|pricing|quota|limits?\b/i,
      );
      await page.getByTestId("tab-reconcile").click();
      await page.getByTestId("reconcile-submit").click();
      await expect(page.getByTestId("reconcile-verdict")).toBeVisible({ timeout: 60_000 });
      await check(page, "usage-reconcile");
      await page.goto("/app/settings?tab=retention");
      await settled(page);
      await page.getByTestId("retention-event_days").fill("0");
      await expect(page.getByTestId("retention-save")).toBeDisabled();
      await expect(page.getByRole("alert").first()).toBeVisible();
      await page.reload();
      await settled(page);
      await expect(page.getByTestId("retention-form")).toBeVisible();
    });

    await test.step("every screen holds at four widths, in both themes and both locales", async () => {
      await sweep(page, context, baseURL, [
        { name: "overview", path: "/app/overview", title: "overview.title" },
        { name: "events", path: "/app/events", title: "events.title" },
        { name: "endpoints", path: "/app/endpoints" },
        { name: "versions", path: "/app/endpoints?view=versions" },
        { name: "waf-actions", path: "/app/waf-actions", title: "wafActions.title" },
        { name: "alerts", path: "/app/alerts", title: "alerts.title" },
        { name: "alert-rules", path: "/app/alerts?tab=rules" },
        { name: "alert-webhooks", path: "/app/alerts?tab=webhooks" },
        { name: "alert-deliveries", path: "/app/alerts?tab=deliveries" },
        { name: "usage", path: "/app/usage", title: "usage.title" },
        { name: "usage-routes", path: "/app/usage?view=routes" },
        { name: "usage-gaps", path: "/app/usage?view=gaps" },
        { name: "settings-retention", path: "/app/settings?tab=retention", title: "settings.title" },
        { name: "settings-support", path: "/app/settings?tab=support" },
        { name: "sessions", path: "/app/sessions", title: "sessions.title" },
        { name: "integrations", path: "/app/integrations" },
        { name: "ai-review", path: "/app/ai", title: "ai.title" },
      ]);
    });

    await test.step("the main navigation works with the keyboard alone", async () => {
      await page.goto("/app/overview");
      await settled(page);
      for (const target of ["nav-events", "nav-alerts", "nav-usage"]) {
        await keyboardTo(page, page.getByTestId(target));
        await page.keyboard.press("Enter");
        await settled(page);
        await expectFocusRing(page);
      }
      await expect(page).toHaveURL(/\/app\/usage$/);
    });

    await test.step("a security analyst is invited", async () => {
      await page.goto("/app/team");
      await settled(page);
      await page.getByTestId("invite-email").fill(need("E2E_ANALYST_EMAIL"));
      await page.getByTestId("invite-role").selectOption("security_analyst");
      seen.expected.push(/\/invitations$/);
      await page.getByTestId("invite-submit").click();
      await stepUp(
        page,
        password(),
        page
          .getByTestId("toast")
          .filter({ hasText: need("E2E_ANALYST_EMAIL") })
          .last(),
      );
    });
    expect(seen.problems).toEqual([]);

    await test.step("the owner signs out and a protected page leads back to sign-in", async () => {
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.goto("/app/events");
      await settled(page);
      await page.locator("aside").getByTestId("sign-out").click();
      await expect(page).toHaveURL(/\/login(\?|$)/);
      await expect(page.getByTestId("signin-submit")).toBeVisible();
      await page.goto("/app/events");
      await expect(page).toHaveURL(/\/login\?next=%2Fapp%2Fevents$/);
      await expect(page.getByTestId("signin-submit")).toBeVisible();
    });
  },
);

test(
  "a security analyst reads everything, has no write control and a write call is refused",
  { tag: "@analyst" },
  async ({ page, context, baseURL }) => {
    const seen = watch(page);
    seen.expected.push(/\/api\/v1\/orgs\/[^/]+\/(alert-webhooks|usage\/retention|events\/\d+\/dispute)$/);
    const mail = need("E2E_ANALYST_EMAIL");
    const registered = await page.request.post("/api/v1/invitations/register", {
      data: { token: need("E2E_INVITE_TOKEN"), name: "Stage Fourteen Reader", password: password() },
    });
    expect([200, 201]).toContain(registered.status());
    await prefer(context, baseURL, { theme: "light", lang: "en" });
    await page.setViewportSize({ width: 1440, height: 900 });
    await signIn(page, mail, password(), "/app/events?action=block");
    await settled(page);

    await page.getByTestId("event-open").first().click();
    const drawer = page.getByTestId("event-drawer");
    await expect(drawer.getByTestId("event-disputed")).toBeVisible();
    await expect(drawer.getByTestId("dispute-form")).toHaveCount(0);
    await check(page, "reader-event");
    await page.keyboard.press("Escape");

    await page.goto("/app/alerts");
    await settled(page);
    await expect(page.getByTestId("alerts-read-only")).toBeVisible();
    await expect(page.getByTestId("alerts-table")).toBeVisible();
    await expect(page.getByTestId("alert-mute")).toHaveCount(0);
    await expect(page.getByTestId("alert-unmute")).toHaveCount(0);
    await check(page, "reader-alerts");
    await page.getByTestId("tab-rules").click();
    await expect(page.getByTestId("rules-table")).toBeVisible();
    await expect(page.getByTestId("rule-create")).toHaveCount(0);
    await expect(page.getByTestId("rule-edit")).toHaveCount(0);
    await expect(page.getByTestId("rule-enabled")).toHaveCount(0);
    await page.getByTestId("tab-webhooks").click();
    await expect(page.getByTestId("webhooks-table")).toBeVisible();
    await expect(page.getByTestId("webhook-create")).toHaveCount(0);
    await expect(page.getByTestId("webhook-rotate")).toHaveCount(0);
    await check(page, "reader-webhooks");

    await page.goto("/app/usage");
    await settled(page);
    await expect(page.getByTestId("ledger-totals")).toBeVisible();
    await expect(page.locator("[data-testid*='limit'], [data-testid*='quota']")).toHaveCount(0);
    await check(page, "reader-usage");

    await page.goto("/app/settings?tab=support");
    await settled(page);
    await expect(page.getByTestId("support-forbidden")).toBeVisible();
    await page.goto("/app/integrations");
    await settled(page);
    await expect(page.getByTestId("join-read-only")).toBeVisible();
    await expect(page.getByTestId("join-create")).toHaveCount(0);
    await page.goto("/platform");
    await expect(page.getByTestId("platform-none")).toBeVisible();
    await check(page, "reader-platform");

    await page.goto("/app/settings?tab=retention");
    await settled(page);
    await expect(page.getByTestId("retention-read-only")).toBeVisible();
    await expect(page.getByTestId("retention-save")).toHaveCount(0);
    await expect(page.getByTestId("retention-event_days")).not.toBeEditable();
    await check(page, "reader-retention");

    await page.goto("/app/waf-actions");
    await settled(page);
    await expect(page.getByTestId("action-revoke")).toHaveCount(0);
    await page.goto("/app/endpoints");
    await settled(page);
    await expect(page.getByTestId("route-add")).toHaveCount(0);
    await page.goto("/app/team");
    await settled(page);
    await expect(page.getByTestId("invite-submit")).toHaveCount(0);
    await check(page, "reader-team");

    const refused = await page.evaluate(async () => {
      const token = window.sessionStorage.getItem("waf.csrf") ?? "";
      const session = (await (await fetch("/api/v1/auth/session")).json()) as {
        memberships?: { organization_id: string }[];
      };
      const org = session.memberships?.[0]?.organization_id ?? "";
      const call = async (method: string, path: string, body: unknown) => {
        const response = await fetch(`/api/v1/orgs/${org}${path}`, {
          method,
          headers: { "Content-Type": "application/json", "X-CSRF-Token": token },
          body: JSON.stringify(body),
        });
        const parsed = (await response.json().catch(() => ({}))) as { code?: string };
        return { status: response.status, code: parsed.code ?? "" };
      };
      return [
        await call("POST", "/alert-webhooks", { url: "https://receiver.example.com/hook" }),
        await call("PUT", "/usage/retention", { event_days: 7 }),
      ];
    });
    for (const answer of refused) {
      expect(answer.status).toBe(403);
      expect(answer.code).toBe("PERMISSION_DENIED");
    }
    expect(seen.problems).toEqual([]);
  },
);

test(
  "a staff account turns on the second step and reads customer events only under a support grant",
  { tag: "@staff" },
  async ({ page, context, baseURL }) => {
    const seen = watch(page);
    seen.expected.push(
      /\/api\/v1\/platform\/organizations\/[^/]+\/events$/,
      /\/api\/v1\/auth\/mfa\/activate$/,
    );
    await prefer(context, baseURL, { theme: "light", lang: "en" });
    await page.setViewportSize({ width: 1440, height: 900 });
    await signIn(page, email(), password(), "/platform");
    await expect(page).toHaveURL(/\/platform$/);

    await test.step("the area asks for the second sign-in step first", async () => {
      await expect(page.getByTestId("platform-mfa")).toBeVisible();
      await expect(page.getByTestId("platform-nav-organizations")).toHaveCount(0);
      await check(page, "platform-second-step");
      await keyboardTo(page, page.getByTestId("second-step-start"));
      await page.keyboard.press("Enter");
      const secret = (await page.getByTestId("second-step-secret").innerText()).trim();
      for (let attempt = 0; attempt < 2; attempt += 1) {
        await page.getByTestId("second-step-code").fill(secondStepCode(secret));
        await page.getByTestId("second-step-activate").click();
        const codes = page.getByTestId("second-step-codes");
        const failed = page.getByTestId("second-step-error");
        await expect(codes.or(failed).first()).toBeVisible();
        if (await codes.isVisible()) {
          break;
        }
        await page.waitForTimeout(31_000);
      }
      await expect(page.getByTestId("second-step-codes").getByRole("listitem").first()).toBeVisible();
      await page.getByTestId("second-step-done").click();
    });

    await test.step("organizations are listed and searched, and nothing offers a limit or a price", async () => {
      await expect(page.getByTestId("platform-organizations")).toContainText(organization());
      await expect(page.getByTestId("platform-user")).toContainText("Support");
      await page.getByTestId("platform-search").fill("no such organization");
      await expect(page.getByTestId("platform-empty")).toBeVisible();
      await page.getByTestId("platform-search").fill(organization());
      await expect(page.getByTestId("platform-open")).toHaveCount(1);
      await expect(page.getByRole("main")).not.toContainText(/limits?\b|quota|profile|pricing|billing/i);
      for (const width of WIDTHS) {
        await page.setViewportSize({ width, height: 900 });
        await check(page, "platform-organizations");
      }
      await page.setViewportSize({ width: 1440, height: 900 });
    });

    await test.step("service health shows installation-wide counts and says it is not monitoring", async () => {
      await keyboardTo(page, page.getByTestId("platform-nav-health"));
      await page.keyboard.press("Enter");
      await expect(page).toHaveURL(/\/platform\/health$/);
      await expect(page.getByTestId("health-note")).toContainText("not a monitoring system");
      await expect(page.getByTestId("health-organizations-active")).toContainText(/[1-9]/);
      await expect(page.getByTestId("health-agents-active")).toContainText(/[1-9]/);
      await expect(page.getByTestId("health-migrations-applied")).toContainText(/[1-9]/);
      await expect(page.getByTestId("health-build-version")).not.toBeEmpty();
      await expect(page.getByTestId("health-computed")).toHaveCount(7);
      await expect(page.getByRole("main").locator("form, input, select, textarea")).toHaveCount(0);
      for (const width of WIDTHS) {
        await page.setViewportSize({ width, height: 900 });
        await check(page, "platform-health");
      }
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.getByTestId("platform-nav-organizations").click();
      await expect(page.getByTestId("platform-organizations")).toBeVisible();
    });

    await test.step("customer events are refused without a grant", async () => {
      await page.getByTestId("platform-search").fill(organization());
      await expect(page.getByTestId("platform-open")).toHaveCount(1);
      await page.getByTestId("platform-open").click();
      await expect(page.getByTestId("page-title")).toHaveText(organization());
      await expect(page.getByTestId("grant-missing")).toBeVisible();
      await expect(page.getByTestId("platform-events")).toHaveCount(0);
      await expect(page.getByRole("main").locator("form, input, select, textarea")).toHaveCount(0);
      await check(page, "platform-grant-missing");
      saveState({ platform_organization: page.url() });
    });

    await test.step("the owner grants support access and the events appear with masked addresses", async () => {
      await page.goto("/app/settings?tab=support");
      await settled(page);
      await page.getByTestId("support-email").fill(email());
      await page.getByTestId("support-hours").selectOption("1");
      await page.getByTestId("support-reason").fill("Stage 14 journey support check");
      await page.getByTestId("support-submit").click();
      await expect(page.getByTestId("support-state").first()).toHaveText("Active");
      await check(page, "support-granted");
      await page.goto(readState().platform_organization ?? "/platform");
      await expect(page.getByTestId("grant-active")).toBeVisible();
      await expect(page.getByTestId("grant-reason")).toHaveText("Stage 14 journey support check");
      await expect(page.getByTestId("grant-remaining")).toContainText("left at page load");
      await expect(page.getByTestId("platform-events")).toContainText(ROUTE_ID);
      await expect(page.getByTestId("platform-events")).toContainText("Client address (masked)");
      await expect(page.getByRole("main").getByRole("button")).toHaveCount(0);
      await check(page, "platform-events");
    });

    await test.step("revoking the grant closes the view again", async () => {
      await page.goto("/app/settings?tab=support");
      await settled(page);
      await page.getByTestId("support-revoke").first().click();
      await expect(page.getByTestId("support-state").first()).toHaveText("Revoked");
      await page.goto(readState().platform_organization ?? "/platform");
      await expect(page.getByTestId("grant-missing")).toBeVisible();
    });
    expect(seen.problems).toEqual([]);
  },
);

import { readFileSync } from "node:fs";
import { expect, expectAccessible, tabTo, test as base } from "./fixtures";
import { Workspace, overflow, settled } from "./sample";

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

test("a refusal is opened from its address, disputed once, and the dispute stays visible", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/events?event=104");
  await settled(page);
  const drawer = page.getByTestId("event-drawer");
  await expect(drawer).toContainText("req-sample-104");
  await expect(page.locator("[data-testid^='no-source-']")).toHaveCount(0);
  const note = drawer.getByTestId("dispute-note");
  await note.fill("x".repeat(501));
  await expect(drawer.getByTestId("dispute-submit")).toBeDisabled();
  await expect(drawer.getByRole("alert")).toContainText("at most 500 characters");
  await note.fill("The page number was valid");
  await expectAccessible(page);
  await drawer.getByTestId("dispute-submit").click();
  await expect(drawer.getByTestId("event-disputed")).toContainText("The page number was valid");
  await expect(drawer.getByTestId("dispute-form")).toHaveCount(0);
  expect(workspace.find("POST", /^events\/104\/dispute$/)[0]?.body).toEqual({
    note: "The page number was valid",
  });

  await page.goto("/app/events?event=102");
  await settled(page);
  await expect(drawer).toContainText("req-sample-102");
  await expect(drawer.getByTestId("dispute-form")).toHaveCount(0);
  await expect(drawer.getByTestId("dispute-forbidden")).toHaveCount(0);

  await page.goto("/app/events?event=999");
  await settled(page);
  await expect(drawer.getByTestId("load-error")).toHaveAttribute("data-code", "EVENT_UNKNOWN");
});

test("a member without the audit permission cannot dispute and is told who can", async ({
  page,
  backend,
}) => {
  setRole(backend, "developer");
  await page.goto("/app/events?event=104");
  await settled(page);
  const drawer = page.getByTestId("event-drawer");
  await expect(drawer.getByTestId("dispute-forbidden")).toContainText("owner, admin or security analyst");
  await expect(drawer.getByTestId("dispute-form")).toHaveCount(0);
  await page.goto("/app/alerts");
  await settled(page);
  await expect(page.getByTestId("forbidden")).toBeVisible();
  await expect(page.getByTestId("alerts-table")).toHaveCount(0);
});

test("an alert is muted and unmuted with the keyboard and the dialog returns focus", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/alerts");
  await settled(page);
  await expect(page.getByTestId("alert-state")).toHaveText([
    "Open · Warning",
    "Open · Critical",
    "Recovered · Warning",
  ]);
  await page.getByTestId("alerts-state").selectOption("open");
  await expect(page).toHaveURL(/state=open$/);
  await expect(page.getByTestId("alert-state")).toHaveCount(2);
  const mute = page.getByTestId("alert-mute").first();
  await tabTo(page, mute);
  await page.keyboard.press("Enter");
  const dialog = page.getByTestId("mute-dialog");
  await expect(dialog).toBeVisible();
  for (let presses = 0; presses < 8; presses += 1) {
    await page.keyboard.press("Tab");
    expect(await dialog.evaluate((node) => node.contains(document.activeElement))).toBe(true);
  }
  await expectAccessible(page);
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(mute).toBeFocused();
  await page.keyboard.press("Enter");
  await dialog.getByTestId("mute-minutes").selectOption("240");
  await dialog.getByTestId("mute-reason").fill("Known maintenance");
  await dialog.getByTestId("mute-submit").click();
  await expect(dialog).toBeHidden();
  expect(workspace.find("POST", /^alerts\/alr_sample_1\/mute$/)[0]?.body).toEqual({
    minutes: 240,
    reason: "Known maintenance",
  });
  await page.getByTestId("alerts-state").selectOption("muted");
  await expect(page.getByTestId("alert-state")).toHaveText(["Muted · Warning"]);
  await page.getByTestId("alert-unmute").click();
  await expect(page.getByTestId("toast").last()).toContainText("unmuted");
  expect(workspace.find("POST", /^alerts\/alr_sample_1\/unmute$/)).toHaveLength(1);
});

test("a webhook secret is shown once, a test delivery is logged and the secret can be rotated", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/alerts?tab=webhooks");
  await settled(page);
  await expect(page.getByTestId("webhooks-empty")).toBeVisible();
  await page.getByTestId("webhook-url").fill("http://receiver.example.com/hook");
  await page.getByTestId("webhook-create-submit").click();
  await expect(page.getByTestId("webhook-create").getByRole("alert")).toHaveText("Use an https address.");
  expect(workspace.find("POST", /^alert-webhooks$/)).toHaveLength(0);
  await page.getByTestId("webhook-url").fill("https://receiver.example.com/hook?token=abc");
  await page.getByTestId("webhook-create-submit").click();
  const secret = page.getByTestId("secret-dialog");
  await expect(secret).toBeVisible();
  await expect(secret.getByTestId("secret-once")).toContainText("shown only once");
  const first = await secret.getByTestId("secret-value").inputValue();
  expect(first).toMatch(/^whsec_/);
  await expectAccessible(page);
  await page.keyboard.press("Escape");
  await expect(secret).toBeHidden();
  await expect(page.getByTestId("secret-value")).toHaveCount(0);
  expect(await page.content()).not.toContain(first);
  const table = page.getByTestId("webhooks-table");
  await expect(table).toContainText("https://receiver.example.com/***");
  await expect(table).not.toContainText("token=abc");
  await page.getByTestId("webhook-test").click();
  await expect(page.getByTestId("webhook-test-result")).toContainText("delivered");
  await page.getByTestId("webhook-rotate").click();
  await expect(secret).toBeVisible();
  const second = await secret.getByTestId("secret-value").inputValue();
  expect(second).not.toBe(first);
  await secret.getByTestId("secret-stored").click();
  await page.getByTestId("tab-deliveries").click();
  await expect(page.getByTestId("deliveries-table")).toContainText("Delivered");

  workspace.refusal = { pattern: /^POST alert-webhooks$/, status: 409, code: "WEBHOOK_LIMIT_REACHED" };
  await page.getByTestId("tab-webhooks").click();
  await page.getByTestId("webhook-url").fill("https://second.example.com/hook");
  await page.getByTestId("webhook-create-submit").click();
  await expect(page.getByTestId("webhooks-error")).toHaveAttribute("data-code", "WEBHOOK_LIMIT_REACHED");
  await expect(page.getByTestId("webhooks-error")).toContainText("Maximum number of webhook endpoints");
});

test("alert rules are switched, edited and removed, and an analyst only reads them", async ({
  page,
  workspace,
  backend,
}) => {
  await page.goto("/app/alerts?tab=rules");
  await settled(page);
  await expect(page.getByTestId("rules-table").getByRole("row")).toHaveCount(4);
  await page.getByTestId("rule-enabled").first().click();
  await expect
    .poll(() => workspace.find("PATCH", /^alert-rules\/rul_sample_1$/)[0]?.body)
    .toEqual({
      enabled: false,
    });
  await page.getByTestId("rule-edit").first().click();
  const dialog = page.getByTestId("rule-dialog");
  await expect(dialog).toBeVisible();
  await dialog.getByTestId("rule-threshold-count").fill("40");
  await dialog.getByTestId("rule-severity").selectOption("critical");
  await dialog.getByTestId("rule-channel-email").check();
  await expectAccessible(page);
  await dialog.getByTestId("rule-save").click();
  await expect(dialog).toBeHidden();
  expect(workspace.find("PATCH", /^alert-rules\/rul_sample_1$/).at(-1)?.body).toEqual({
    severity: "critical",
    cooldown_seconds: 900,
    resolve_after: 2,
    channels: ["in_app", "webhook", "email"],
    thresholds: { count: 40 },
  });
  await page.getByTestId("rule-kind").selectOption("task_backlog");
  await page.getByTestId("rule-create-submit").click();
  await expect(page.getByTestId("rules-table").getByRole("row")).toHaveCount(5);
  await page.getByTestId("rule-remove").last().click();
  await page.getByTestId("rule-remove-confirm").click();
  await expect(page.getByTestId("rules-table").getByRole("row")).toHaveCount(4);

  setRole(backend, "security_analyst");
  await page.goto("/app/alerts");
  await settled(page);
  await expect(page.getByTestId("alerts-read-only")).toBeVisible();
  await expect(page.getByTestId("alerts-table")).toBeVisible();
  for (const control of ["alert-mute", "alert-unmute"]) {
    await expect(page.getByTestId(control)).toHaveCount(0);
  }
  await page.getByTestId("tab-rules").click();
  for (const control of ["rule-create", "rule-edit", "rule-remove", "rule-enabled"]) {
    await expect(page.getByTestId(control)).toHaveCount(0);
  }
  await page.getByTestId("tab-webhooks").click();
  for (const control of ["webhook-create", "webhook-test", "webhook-rotate", "webhook-remove"]) {
    await expect(page.getByTestId(control)).toHaveCount(0);
  }
  await expectAccessible(page);
});

test("usage shows ledger counts with a provisional notice, and no allowance, quota or price", async ({
  page,
  workspace,
}) => {
  workspace.openGaps = 2;
  await page.goto("/app/usage");
  await settled(page);
  await expect(page.getByTestId("provisional")).toContainText("2 ledger gaps open");
  await expect(page.getByTestId("ledger-requests")).toContainText("1,000");
  await expect(page.getByTestId("usage-retention")).toHaveAttribute("href", "/app/settings?tab=retention");
  for (const gone of ["limits-table", "usage-paused", "usage-requests", "usage-open-source"]) {
    await expect(page.getByTestId(gone)).toHaveCount(0);
  }
  expect(workspace.find("GET", /^(limits|usage)$/)).toHaveLength(0);
  await expect(page.getByRole("main")).not.toContainText(
    /[$€£]\s?\d|per month|subscribe|upgrade|invoice|billing|pricing|quota|limits?\b|allowance/i,
  );
  await page.getByTestId("ledger-period").selectOption("month");
  await expect(page).toHaveURL(/period=month$/);
  await expect.poll(() => workspace.find("GET", /^usage\/summary$/).at(-1)?.query).toContain("period=month");
  await page.getByTestId("tab-gaps").click();
  await expect(page.getByTestId("stream-gaps")).toHaveText("2 open");
  await page.getByTestId("tab-reconcile").click();
  await page.getByTestId("reconcile-origin").fill("978");
  await page.getByTestId("reconcile-submit").click();
  await expect(page.getByTestId("reconcile-verdict")).toHaveText("Explained difference");
  const sent = workspace.find("POST", /^usage\/reconcile$/)[0]?.body ?? {};
  expect(sent.origin).toEqual({ requests: 978 });
  expect(String(sent.from)).toMatch(/:00\.000Z$/);
  await expectAccessible(page);

  workspace.settled = false;
  workspace.openGaps = 0;
  await page.goto("/app/overview");
  await settled(page);
  await expect(page.getByTestId("provisional")).toContainText("Latest minutes");
});

test("retention is validated before saving, saved by an owner and read-only for an analyst", async ({
  page,
  workspace,
  backend,
}) => {
  await page.goto("/app/settings?tab=retention");
  await settled(page);
  const form = page.getByTestId("retention-form");
  await expect(form.getByTestId("retention-save")).toBeDisabled();
  await form.getByTestId("retention-event_days").fill("91");
  await expect(form).toContainText("Enter 1 to 90.");
  await expect(form.getByTestId("retention-save")).toBeDisabled();
  await expect(form).not.toContainText(/ceiling|operator/i);
  await form.getByTestId("retention-event_days").fill("14");
  await form.getByTestId("retention-summary_days").fill("90");
  await form.getByTestId("retention-minute_days").fill("120");
  await expect(form).toContainText("Keep summaries at least as long as minute records.");
  await form.getByTestId("retention-minute_days").fill("90");
  await expectAccessible(page);
  await form.getByTestId("retention-save").click();
  await expect(page.getByTestId("toast").last()).toContainText("Retention saved");
  expect(workspace.find("PUT", /^usage\/retention$/)[0]?.body).toEqual({ event_days: 14, summary_days: 90 });
  await expect(page.getByTestId("retention-event_days")).toHaveValue("14");

  workspace.refusal = { pattern: /^PUT usage\/retention$/, status: 400, code: "RETENTION_INVALID" };
  await page.getByTestId("retention-event_days").fill("20");
  await page.getByTestId("retention-save").click();
  await expect(page.getByTestId("retention-error")).toHaveAttribute("data-code", "RETENTION_INVALID");

  setRole(backend, "security_analyst");
  await page.goto("/app/settings?tab=retention");
  await settled(page);
  await expect(page.getByTestId("retention-read-only")).toBeVisible();
  await expect(page.getByTestId("retention-save")).toHaveCount(0);
  await expect(page.getByTestId("retention-event_days")).not.toBeEditable();
  await expect(page.getByTestId("tab-quotas")).toHaveCount(0);
});

test("a new organization sees empty states, a refused read sees the permission state, and Turkish fits at 390 pixels", async ({
  page,
  context,
  baseURL,
  workspace,
}) => {
  workspace.emptyOrg = true;
  workspace.emptyEvents = true;
  await page.goto("/app/overview");
  await settled(page);
  await expect(page.getByTestId("traffic-empty")).toBeVisible();
  await expect(page.getByTestId("tile-p99")).toContainText("No latency samples in range");
  await expect(page.getByTestId("recent-empty")).toBeVisible();
  await page.goto("/app/alerts");
  await settled(page);
  await expect(page.getByTestId("alerts-empty")).toBeVisible();
  await page.goto("/app/usage?view=gaps");
  await settled(page);
  await expect(page.getByTestId("gaps-empty")).toBeVisible();
  await page.goto("/app/usage?view=routes");
  await settled(page);
  await expect(page.getByTestId("routes-empty")).toBeVisible();

  workspace.emptyOrg = false;
  workspace.forbidden = /^(traffic\/|usage|alert)/;
  for (const path of ["/app/overview", "/app/usage", "/app/alerts", "/app/settings?tab=retention"]) {
    await page.goto(path);
    await settled(page);
    await expect(page.getByTestId("forbidden").first(), path).toContainText("Not allowed for your role");
  }
  workspace.forbidden = null;
  workspace.refusal = { pattern: /^GET traffic\/series$/, status: 400, code: "RANGE_TOO_LARGE" };
  await page.goto("/app/overview");
  await settled(page);
  await expect(page.getByTestId("load-error").first()).toContainText("too long for this view");
  workspace.refusal = null;

  await context.addCookies([{ name: "waf_lang", value: "tr", url: baseURL ?? "" }]);
  await page.setViewportSize({ width: 390, height: 900 });
  for (const [path, key] of [
    ["/app/alerts", "alerts.title"],
    ["/app/alerts?tab=rules", "alerts.title"],
    ["/app/usage", "usage.title"],
    ["/app/settings?tab=retention", "settings.title"],
  ] as const) {
    await page.goto(path);
    await settled(page);
    await expect(page.getByTestId("page-title")).toHaveText(turkish[key] ?? "");
    expect(await overflow(page), `${path} horizontal overflow`).toBeLessThanOrEqual(1);
    await expectAccessible(page);
  }
  await expect(page.getByTestId("retention-form")).toContainText(turkish["retention.field.event_days"] ?? "");
});

test("sign-up validates in the browser, sends the form once and the verification page needs a token", async ({
  page,
  context,
}) => {
  const calls: { path: string; body: unknown }[] = [];
  await context.route(/\/api\/v1\/auth\/(signup|verify-email)$/, async (route) => {
    const body: unknown = JSON.parse(route.request().postData() ?? "{}");
    const path = new URL(route.request().url()).pathname;
    calls.push({ path, body });
    const weak =
      path.endsWith("signup") && (body as { organization_name?: string }).organization_name === "!";
    await route.fulfill({
      status: weak ? 400 : path.endsWith("signup") ? 202 : 200,
      contentType: "application/json",
      body: JSON.stringify(
        weak
          ? { error: "error", code: "ORGANIZATION_NAME_INVALID", request_id: "req-sample-2" }
          : { status: path.endsWith("signup") ? "verification_sent" : "verified" },
      ),
    });
  });
  await page.goto("/login");
  await page.getByTestId("signin-signup").click();
  await expect(page).toHaveURL(/\/signup$/);
  await page.getByTestId("signup-submit").click();
  await expect(page.getByTestId("signup-form").getByRole("alert")).toHaveCount(4);
  expect(calls).toHaveLength(0);
  await expectAccessible(page);
  const chosen = ["journey", "check", "phrase", "2026"].join("-");
  await page.getByTestId("signup-name").fill("Dana Operator");
  await page.getByTestId("signup-email").fill("dana@example.com");
  await page.getByTestId("signup-organization").fill("!");
  await page.getByTestId("signup-password").fill(chosen);
  await page.getByTestId("signup-submit").click();
  await expect(page.getByTestId("signup-error")).toHaveAttribute("data-code", "ORGANIZATION_NAME_INVALID");
  await page.getByTestId("signup-organization").fill("Example Inc.");
  await page.getByTestId("signup-submit").click();
  await expect(page.getByTestId("signup-sent")).toBeVisible();
  expect(calls.at(-1)).toEqual({
    path: "/api/v1/auth/signup",
    body: {
      email: "dana@example.com",
      name: "Dana Operator",
      password: chosen,
      organization_name: "Example Inc.",
    },
  });
  expect(await page.content()).not.toContain(chosen);

  await page.goto("/verify-email?token=%3Cscript%3E");
  await expect(page.getByTestId("verify-missing")).toBeVisible();
  const link = ["vrf", "sample", "link", "123456"].join("_");
  await page.goto(`/verify-email?token=${link}`);
  await page.getByTestId("verify-password").fill(chosen);
  await page.getByTestId("verify-submit").click();
  await expect(page.getByTestId("verify-done")).toBeVisible();
  expect(calls.at(-1)).toEqual({
    path: "/api/v1/auth/verify-email",
    body: { token: link, password: chosen },
  });
  await expectAccessible(page);
});

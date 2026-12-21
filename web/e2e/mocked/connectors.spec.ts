import { CATALOGUE_STATUS, ORG, ORG_B, PASSWORD, SITE } from "./backend";
import { FIREWALLS, expect, expectAccessible, tabTo, test } from "./fixtures";

const SETTINGS: Record<string, string> = {
  account_id: "acc-42",
  zone_id: "zone-7",
  list_id: "list-9",
  rule_id: "rule-3",
};

test.beforeEach(async ({ backend }) => {
  await backend.signIn();
});

test("empty state, site picker and organization switch", async ({ page }) => {
  await page.goto(FIREWALLS);
  await expect(page.getByTestId("page-title")).toHaveText("Firewalls");
  await expect(page.getByTestId("connectors-empty")).toContainText("No connections yet");
  await expect(page.getByTestId("site-picker")).toHaveValue(SITE);
  await expect(page.getByTestId("site-picker").locator("option")).toHaveText([
    "Storefront · shop.example.com · Store / production",
  ]);
  await expect(page.getByTestId("nav-firewalls")).toHaveAttribute("aria-current", "page");
  await expectAccessible(page);
  await page.getByTestId("org-switcher").selectOption(ORG_B);
  await expect(page.getByTestId("no-sites")).toContainText("No sites yet");
  await expect(page.getByTestId("add-connection")).toHaveCount(0);
  await page.getByTestId("org-switcher").selectOption(ORG);
  await expect(page.getByTestId("connectors-empty")).toBeVisible();
});

test("a provider is connected through every wizard step", async ({ page, backend }) => {
  await page.goto(FIREWALLS);
  await page.getByTestId("add-connection").click();
  await expect(page).toHaveURL(new RegExp(`${FIREWALLS}/new$`));
  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "provider");
  await expect(page.getByTestId("stepper").getByRole("button")).toHaveCount(7);
  await expect(page.getByTestId("step-provider")).toHaveAttribute("aria-current", "step");
  await expect(page.getByTestId("step-credential")).toBeDisabled();

  const options = page.getByTestId("provider-option");
  await expect(options).toHaveCount(5);
  for (const status of await page.getByTestId("provider-status").allTextContents()) {
    expect(status).toBe(CATALOGUE_STATUS);
  }
  for (const badge of await page.getByTestId("provider-live").all()) {
    await expect(badge).toHaveAttribute("data-live", "false");
    await expect(badge).toContainText("Unverified live");
  }
  await expect(page.getByTestId("wizard")).not.toContainText(/\bready\b/i);
  const cloudflare = options.filter({ has: page.getByTestId("provider-cloudflare") });
  await expect(cloudflare).toContainText("rest");
  await expect(cloudflare).toContainText("account_id, zone_id, list_id, rule_id, token_ref");
  await expectAccessible(page);

  await page.getByTestId("wizard-next").click();
  await expect(page.getByRole("alert").filter({ hasText: "Choose a provider." })).toBeVisible();
  await page.getByTestId("provider-cloudflare").check();
  await page.getByTestId("wizard-next").click();

  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "credential");
  await expect(page.getByTestId("step-title")).toBeFocused();
  await expect(page.getByTestId("vault-note")).toContainText("agent vault");
  await expect(page.locator("input[type='password']")).toHaveCount(0);
  await expect(page.getByTestId("ref-token_ref")).toHaveAttribute("type", "text");
  await page.getByTestId("ref-token_ref").fill("cf_live_9f8e7d6c5b4a");
  await page.getByTestId("wizard-next").click();
  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "credential");
  await expect(page.getByTestId("ref-token_ref")).toHaveAttribute("aria-invalid", "true");
  await expect(
    page.getByText("Use agent://secret/name: lowercase letters, digits, hyphen, underscore."),
  ).toBeVisible();
  await expectAccessible(page);
  await page.getByTestId("ref-token_ref").fill("agent://secret/cf-token");
  await page.getByTestId("wizard-next").click();

  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "settings");
  await page.getByTestId("connector-name").fill("Cloudflare Main Account");
  await expect(page.getByTestId("connector-slug")).toHaveValue("cloudflare-main-account");
  await page.getByTestId("connector-region").fill("eu-central");
  for (const [key, value] of Object.entries(SETTINGS)) {
    await page.getByTestId(`setting-${key}`).fill(value);
  }
  await expect(page.getByTestId("setting-token_ref")).toHaveCount(0);
  await expect(page.getByTestId("mode-dry_run")).toBeChecked();
  await expectAccessible(page);
  await page.getByTestId("wizard-next").click();

  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "scope");
  await expect(page.getByTestId("scope-environment")).toHaveValue("production");
  await expect(page.getByTestId("scope-host")).toHaveValue("shop.example.com");
  await expect(page.getByTestId("scope-host")).toHaveAttribute("readonly", "");
  await page.getByTestId("scope-path").fill("api/login");
  await page.getByTestId("wizard-next").click();
  await expect(page.getByTestId("scope-path")).toHaveAttribute("aria-invalid", "true");
  await page.getByTestId("scope-path").fill("/api/login");
  await page.getByTestId("scope-method").selectOption("POST");
  await page.getByTestId("wizard-next").click();

  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "test");
  await expect(page.getByTestId("wizard-next")).toBeDisabled();
  await page.getByTestId("run-test").click();
  await expect(page.getByTestId("test-report")).toBeVisible();
  await expect(page.getByTestId("version-status")).toHaveAttribute("data-status", "failed");
  await expect(page.getByTestId("report-reachable")).toHaveAttribute("data-value", "true");
  await expect(page.getByTestId("report-authorized")).toHaveAttribute("data-value", "true");
  await expect(page.getByTestId("report-missing")).toContainText("lists:edit");
  await expect(page.getByTestId("report-missing-notice")).toContainText("Missing permissions: 1");
  await expect(page.getByTestId("report-granted")).toContainText("lists:read");
  await expect(page.getByTestId("report-plan")).toHaveText("enterprise");
  await expect(page.getByTestId("report-quota")).toHaveText("12 / 10000");
  await expect(page.getByTestId("report-scope")).toHaveAttribute("data-ok", "true");
  await expect(page.getByTestId("report-available").locator("li")).toHaveText([
    "Blocking an address",
    "Removing the record",
    "Reading membership back",
    "Route scope",
    "Agent-tracked expiry",
    "IPv4",
  ]);
  await expect(page.getByTestId("report-unavailable").locator("li")).toHaveText([
    "Publishing a list",
    "Provider-tracked expiry",
    "IPv6",
  ]);
  await expect(page.getByTestId("report-limits")).toContainText("NO_PROVIDER_EXPIRY");
  await expect(page.getByTestId("report-limits")).toContainText(
    "IPv6 needs a separate list that is not defined on this connection.",
  );
  await expect(page.getByTestId("test-blocked")).toBeVisible();
  await expect(page.getByTestId("wizard-next")).toBeDisabled();
  await expect(page.getByTestId("step-review")).toBeDisabled();
  await expectAccessible(page);

  const created = backend.find("POST", /\/management\/v1\/connectors$/);
  expect(created).toHaveLength(1);
  expect(created[0]?.headers["x-waf-organization"]).toBe(ORG);
  expect(created[0]?.headers["x-csrf-token"]).toBe("csrf_seeded");
  expect(created[0]?.body).toEqual({
    site_id: SITE,
    slug: "cloudflare-main-account",
    provider: "cloudflare",
    name: "Cloudflare Main Account",
    region: "eu-central",
    mode: "dry_run",
    scope: { environment: "production", host: "shop.example.com", method: "POST", path: "/api/login" },
    settings: { ...SETTINGS, token_ref: "agent://secret/cf-token" },
  });

  await expect(page.getByTestId("run-test")).toHaveText("Test again");
  await page.getByTestId("run-test").click();
  await expect(page.getByTestId("version-status")).toHaveAttribute("data-status", "tested");
  await expect(page.getByTestId("report-missing-notice")).toHaveCount(0);
  await expect(page.getByTestId("draft-version")).toHaveText("Saved version: 1");
  expect(backend.find("POST", /\/management\/v1\/connectors$/)).toHaveLength(1);
  expect(backend.find("PATCH", /\/management\/v1\/connectors\/[^/]+$/)).toHaveLength(0);
  await page.getByTestId("wizard-next").click();

  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "review");
  await expect(page.getByTestId("review-version")).toHaveText("1");
  await expect(page.getByTestId("change-table").locator("tbody tr")).toHaveCount(10);
  await expect(page.getByTestId("change-table").locator("tr[data-change='added']")).toHaveCount(10);
  await expect(page.getByTestId("change-table")).toContainText("agent://secret/cf-token");
  await expect(page.getByTestId("review-effect")).toContainText("nothing written to the provider");
  await expect(page.getByTestId("wizard-next")).toBeDisabled();
  await expectAccessible(page);
  await page.getByTestId("review-confirm").check();
  await page.getByTestId("wizard-next").click();

  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "activate");
  await page.getByTestId("activate").click();
  const dialog = page.getByTestId("reauth-dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("heading")).toHaveText("Confirm identity again");
  await expect(page.getByTestId("reauth-password")).toBeFocused();
  await expectAccessible(page);
  await page.getByTestId("reauth-password").fill("wrong");
  await page.getByTestId("reauth-submit").click();
  await expect(page.getByTestId("reauth-error")).toContainText("Wrong email or password.");
  await page.getByTestId("reauth-password").fill(PASSWORD);
  await page.getByTestId("reauth-submit").click();
  await expect(dialog).toBeHidden();
  await expect(page.getByTestId("activate-done")).toContainText(
    "Version 1 delivered to the agent and active.",
  );
  await expect(page.getByTestId("activated-version")).toHaveText("1");
  expect(backend.find("POST", /\/activate$/).map((call) => call.body)).toEqual([
    { version: 1 },
    { version: 1 },
  ]);

  await page.getByTestId("wizard-finish").click();
  await expect(page).toHaveURL(new RegExp(`${FIREWALLS}$`));
  const card = page.getByTestId("connector-card");
  await expect(card).toHaveCount(1);
  await expect(card).toContainText("Cloudflare Main Account");
  await expect(card).toContainText("Cloudflare WAF");
  await expect(card.getByTestId("mode-badge")).toHaveAttribute("data-mode", "dry_run");
  await expect(card.getByTestId("connector-state")).toHaveAttribute("data-state", "active");
  await expect(card.getByTestId("health-badge")).toHaveAttribute("data-health", "ok");
  await expect(card.getByTestId("connector-versions")).toHaveText("1 / 1");
  await expect(card.getByTestId("connector-permissions")).toContainText("lists:edit");
  await expect(card).toContainText("eu-central");
  await expect(card).toContainText("12 / 10000");
  await expectAccessible(page);
});

test("the wizard is completed with the keyboard alone", async ({ page, backend }) => {
  backend.missingOnce = false;
  backend.fresh = true;
  await page.goto(`${FIREWALLS}/new`);
  await expect(page.getByTestId("provider-cloudflare")).toBeVisible();

  await tabTo(page, page.getByTestId("provider-cloudflare"));
  await page.keyboard.press("ArrowDown");
  await expect(page.getByTestId("provider-aws_waf")).toBeChecked();
  await page.keyboard.press("ArrowUp");
  await expect(page.getByTestId("provider-cloudflare")).toBeChecked();
  await page.keyboard.press("Enter");

  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "credential");
  await expect(page.getByTestId("step-title")).toBeFocused();
  await tabTo(page, page.getByTestId("ref-token_ref"));
  await page.keyboard.type("agent://secret/cf-token");
  await page.keyboard.press("Enter");

  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "settings");
  await tabTo(page, page.getByTestId("connector-name"));
  await page.keyboard.type("Keyboard Connection");
  for (const [key, value] of Object.entries(SETTINGS)) {
    await tabTo(page, page.getByTestId(`setting-${key}`));
    await page.keyboard.type(value);
  }
  await tabTo(page, page.getByTestId("mode-dry_run"));
  await tabTo(page, page.getByTestId("wizard-next"));
  await page.keyboard.press("Enter");

  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "scope");
  await tabTo(page, page.getByTestId("scope-method"));
  await page.keyboard.type("G");
  await expect(page.getByTestId("scope-method")).toHaveValue("GET");
  await tabTo(page, page.getByTestId("scope-path"));
  await page.keyboard.press("ControlOrMeta+A");
  await page.keyboard.type("/cart");
  await page.keyboard.press("Enter");

  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "test");
  await tabTo(page, page.getByTestId("run-test"));
  await page.keyboard.press("Space");
  await expect(page.getByTestId("version-status")).toHaveAttribute("data-status", "tested");
  await tabTo(page, page.getByTestId("wizard-next"));
  await page.keyboard.press("Enter");

  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "review");
  await tabTo(page, page.getByTestId("review-confirm"));
  await page.keyboard.press("Space");
  await expect(page.getByTestId("review-confirm")).toBeChecked();
  await tabTo(page, page.getByTestId("wizard-next"));
  await page.keyboard.press("Enter");

  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "activate");
  await tabTo(page, page.getByTestId("activate"));
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("activate-done")).toBeVisible();
  await tabTo(page, page.getByTestId("wizard-finish"));
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(new RegExp(`${FIREWALLS}$`));
  await expect(page.getByTestId("connector-card")).toContainText("Keyboard Connection");
  const created = backend.find("POST", /\/management\/v1\/connectors$/)[0];
  expect(created?.body?.slug).toBe("keyboard-connection");
  expect(created?.body?.scope).toEqual({
    environment: "production",
    host: "shop.example.com",
    method: "GET",
    path: "/cart",
  });
});

test("the re-authentication dialog closes with the keyboard and the action is not applied", async ({
  page,
  backend,
}) => {
  backend.missingOnce = false;
  const connector = backend.seedConnector("cf-main");
  await page.goto(`${FIREWALLS}/${connector.id}/edit`);
  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "credential");
  await page.getByTestId("step-test").click();
  await page.getByTestId("run-test").click();
  await expect(page.getByTestId("version-status")).toHaveAttribute("data-status", "tested");
  await page.getByTestId("wizard-next").click();
  await page.getByTestId("review-confirm").check();
  await page.getByTestId("wizard-next").click();
  await page.getByTestId("activate").focus();
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("reauth-dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByTestId("reauth-dialog")).toBeHidden();
  await expect(page.getByTestId("wizard-error")).toHaveAttribute("data-code", "REAUTH_REQUIRED");
  await expect(page.getByTestId("activate-done")).toHaveCount(0);
  expect(backend.find("POST", /\/activate$/)).toHaveLength(1);
});

test("editing creates a new version with If-Match, a 412 asks for a reload", async ({ page, backend }) => {
  backend.missingOnce = false;
  backend.fresh = true;
  const connector = backend.seedConnector("cf-main");
  await page.goto(FIREWALLS);
  await page.getByTestId("connector-link").click();
  await expect(page.getByTestId("page-title")).toHaveText("Cloudflare Main");
  await expect(page.getByTestId("version-row")).toHaveCount(1);
  await expectAccessible(page);
  await page.getByTestId("connector-edit").click();
  await expect(page).toHaveURL(new RegExp(`${FIREWALLS}/${connector.id}/edit$`));
  await expect(page.getByTestId("ref-token_ref")).toHaveValue("agent://secret/token");

  await page.getByTestId("step-provider").click();
  await expect(page.getByTestId("provider-cloudflare")).toBeChecked();
  await expect(page.getByTestId("provider-cloudflare")).toBeDisabled();
  await page.getByTestId("step-settings").click();
  await expect(page.getByTestId("connector-slug")).toHaveAttribute("readonly", "");
  await page.getByTestId("setting-list_id").fill("list-new");
  await page.getByTestId("step-test").click();
  await expect(page.getByTestId("draft-version")).toContainText("Saving creates version 2.");

  backend.conflictOnce = true;
  await page.getByTestId("run-test").click();
  await expect(page.getByTestId("version-conflict")).toContainText("Connection changed during editing");
  const rejected = backend.find("PATCH", /\/connectors\/[^/]+$/);
  expect(rejected).toHaveLength(1);
  expect(rejected[0]?.headers["if-match"]).toBe('"1"');
  expect(backend.find("POST", /\/test$/)).toHaveLength(0);
  await expectAccessible(page);

  await page.getByTestId("conflict-reload").click();
  await expect(page.getByTestId("version-conflict")).toHaveCount(0);
  await expect(page.getByTestId("reloaded")).toBeVisible();
  await expect(page.getByTestId("draft-version")).toHaveText("Saved version: 2");
  await page.getByTestId("step-settings").click();
  await expect(page.getByTestId("connector-name")).toHaveValue("Changed elsewhere");
  await expect(page.getByTestId("setting-list_id")).toHaveValue("list_id-1");
  await page.getByTestId("setting-list_id").fill("list-new");
  await page.getByTestId("step-test").click();
  await page.getByTestId("run-test").click();
  await expect(page.getByTestId("version-status")).toHaveAttribute("data-status", "tested");
  const accepted = backend.find("PATCH", /\/connectors\/[^/]+$/)[1];
  expect(accepted?.headers["if-match"]).toBe('"2"');
  expect((accepted?.body?.settings as Record<string, string>).list_id).toBe("list-new");
  expect(accepted?.body).not.toHaveProperty("slug");
  expect(accepted?.body).not.toHaveProperty("provider");
  expect(backend.find("POST", /\/test$/)[0]?.body).toEqual({ version: 3 });

  await page.getByTestId("wizard-next").click();
  await expect(page.getByTestId("change-table").locator("tr[data-change='changed']")).toHaveCount(1);
  await expect(page.getByTestId("change-table").locator("tr[data-change='changed']")).toContainText(
    "list-new",
  );
  await expect(page.getByTestId("review-effect")).toContainText("Replaces active version 1.");
  await page.getByTestId("review-confirm").check();
  await page.getByTestId("wizard-next").click();
  await page.getByTestId("activate").click();
  await expect(page.getByTestId("activated-version")).toHaveText("3");
});

test("the test shows a clear error when no agent is connected", async ({ page, backend }) => {
  backend.agentDown = true;
  const connector = backend.seedConnector("cf-main");
  await page.goto(`${FIREWALLS}/${connector.id}/edit`);
  await page.getByTestId("step-test").click();
  await page.getByTestId("run-test").click();
  await expect(page.getByTestId("wizard-error")).toHaveAttribute("data-code", "AGENT_UNAVAILABLE");
  await expect(page.getByTestId("wizard-error")).toContainText("This site has no connected agent.");
  await expect(page.getByTestId("wizard-next")).toBeDisabled();
});

test("a short name clash and a secret-looking setting are rejected clearly", async ({ page, backend }) => {
  backend.seedConnector("cf-main");
  await page.goto(`${FIREWALLS}/new`);
  await page.getByTestId("provider-cloudflare").check();
  await page.getByTestId("wizard-next").click();
  await page.getByTestId("ref-token_ref").fill("agent://secret/cf-token");
  await page.getByTestId("wizard-next").click();
  await page.getByTestId("connector-name").fill("Second Connection");
  await page.getByTestId("connector-slug").fill("cf-main");
  for (const [key, value] of Object.entries(SETTINGS)) {
    await page.getByTestId(`setting-${key}`).fill(value);
  }
  await page.getByTestId("setting-zone_id").fill("Bearer abcdef123456");
  await page.getByTestId("wizard-next").click();
  await expect(page.getByTestId("setting-zone_id")).toHaveAttribute("aria-invalid", "true");
  await expect(page.getByText("Looks like a credential.")).toBeVisible();
  await page.getByTestId("setting-zone_id").fill("zone-7");
  await page.getByTestId("wizard-next").click();
  await page.getByTestId("wizard-next").click();
  await page.getByTestId("run-test").click();
  await expect(page.getByTestId("wizard-error")).toHaveAttribute("data-code", "SLUG_TAKEN");
  await expect(page.getByTestId("wizard-error")).toContainText("Short name already used on this site.");
  expect(backend.find("POST", /\/test$/)).toHaveLength(0);
  await page.getByTestId("step-settings").click();
  await expect(page.getByTestId("connector-slug")).not.toHaveAttribute("readonly", "");
});

test("an active connection is disabled through the confirmation dialog", async ({ page, backend }) => {
  const connector = backend.seedConnector("cf-main");
  await page.goto(`${FIREWALLS}/${connector.id}`);
  await expect(page.getByTestId("connector-state")).toHaveAttribute("data-state", "active");
  await page.getByTestId("connector-disable").click();
  await expect(page.getByTestId("disable-dialog").getByRole("heading")).toHaveText("Disable connection?");
  await expectAccessible(page);
  await page.getByTestId("disable-confirm").click();
  await expect(page.getByTestId("disable-dialog")).toBeHidden();
  await expect(page.getByTestId("connector-state")).toHaveAttribute("data-state", "disabled");
  await expect(page.getByTestId("connector-disable")).toHaveCount(0);
  await expect(page.getByTestId("version-row").getByTestId("version-status")).toHaveAttribute(
    "data-status",
    "superseded",
  );
});

test("a network-wide live version is not activated without the separate acknowledgment", async ({
  page,
  backend,
}) => {
  backend.missingOnce = false;
  backend.fresh = true;
  const connector = backend.seedConnector("fg-edge", "fortigate", "FortiGate Edge");
  await page.goto(`${FIREWALLS}/${connector.id}/edit`);
  await page.getByTestId("step-settings").click();
  await page.getByTestId("mode-live").check();
  await page.getByTestId("step-test").click();
  await page.getByTestId("run-test").click();
  await expect(page.getByTestId("version-status")).toHaveAttribute("data-status", "tested");
  await expect(page.getByTestId("report-scope")).toHaveAttribute("data-ok", "false");
  await expect(page.getByTestId("report-unavailable")).toContainText("Route scope");
  await page.getByTestId("wizard-next").click();

  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "review");
  await expect(page.getByTestId("network-wide-warning")).toContainText("Version affects the whole network");
  await expect(page.getByTestId("network-wide-warning")).toContainText(
    "every route and host behind this device",
  );
  await expect(page.getByTestId("network-wide-warning")).toContainText("Never automated");
  await expect(page.getByTestId("network-wide-warning")).toContainText("only the owner activates.");
  await expect(page.getByTestId("review-live-blocked")).toHaveCount(0);
  await expectAccessible(page);
  await page.getByTestId("review-confirm").check();
  await page.getByTestId("wizard-next").click();

  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "activate");
  await expect(page.getByTestId("network-wide-warning")).toBeVisible();
  await expect(page.getByTestId("network-wide-ack")).not.toBeChecked();
  await expect(page.getByTestId("activate")).toBeDisabled();
  expect(backend.find("POST", /\/activate$/)).toHaveLength(0);
  await expectAccessible(page);
  await page.getByTestId("network-wide-ack").check();
  await expect(page.getByTestId("activate")).toBeEnabled();
  await page.getByTestId("activate").click();
  await expect(page.getByTestId("activate-done")).toBeVisible();
  expect(backend.find("POST", /\/activate$/).map((call) => call.body)).toEqual([
    { version: 2, acknowledge_network_wide: true },
  ]);

  await page.goto(`${FIREWALLS}/${connector.id}`);
  await expect(page.getByTestId("network-wide-warning")).toBeVisible();
  await expect(page.getByTestId("version-row").first().getByTestId("network-wide-badge")).toHaveText(
    "Network wide",
  );
  await expect(page.getByTestId("version-row").nth(1).getByTestId("network-wide-badge")).toHaveCount(0);
  await expectAccessible(page);
});

test("a non-owner cannot activate a network-wide version", async ({ page, backend }) => {
  backend.missingOnce = false;
  backend.fresh = true;
  const first = backend.memberships[0];
  if (first) {
    first.role = "admin";
  }
  const connector = backend.seedConnector("fg-edge", "fortigate", "FortiGate Edge");
  await page.goto(`${FIREWALLS}/${connector.id}/edit`);
  await page.getByTestId("step-settings").click();
  await page.getByTestId("mode-live").check();
  await page.getByTestId("step-test").click();
  await page.getByTestId("run-test").click();
  await page.getByTestId("wizard-next").click();
  await page.getByTestId("review-confirm").check();
  await page.getByTestId("wizard-next").click();
  await expect(page.getByTestId("network-wide-owner-only")).toContainText(
    "Only the organization owner can do this. Your role: Admin.",
  );
  await expect(page.getByTestId("network-wide-ack")).toBeDisabled();
  await expect(page.getByTestId("activate")).toBeDisabled();
});

test("a live version without proven route scope stops at the review step", async ({ page, backend }) => {
  backend.missingOnce = false;
  const connector = backend.seedConnector("cf-main");
  await page.goto(`${FIREWALLS}/${connector.id}/edit`);
  await page.getByTestId("step-settings").click();
  await page.getByTestId("mode-live").check();
  await page.getByTestId("step-test").click();
  await page.getByTestId("run-test").click();
  await expect(page.getByTestId("report-scope")).toHaveAttribute("data-ok", "false");
  await expect(page.getByTestId("report-scope-issues")).toContainText("RULE_NOT_BOUND");
  await page.getByTestId("wizard-next").click();
  await expect(page.getByTestId("review-live-blocked")).toBeVisible();
  await expect(page.getByTestId("network-wide-warning")).toHaveCount(0);
  await page.getByTestId("review-confirm").check();
  await expect(page.getByTestId("wizard-next")).toBeDisabled();
  await expect(page.getByTestId("step-activate")).toBeDisabled();
});

import { APPROVAL, ORG, PASSWORD, SITE } from "./backend";
import { RESTRICTIONS, expect, expectAccessible, test } from "./fixtures";

test.beforeEach(async ({ backend }) => {
  await backend.signIn();
});

test("the preview shows steps per target and approval uses the single-use token", async ({
  page,
  backend,
}) => {
  const first = backend.seedConnector("cf-main");
  const second = backend.seedConnector("aws-backup", "aws_waf", "AWS Backup");
  const draft = backend.seedConnector("nginx-draft", "nginx_plus", "NGINX Draft");
  draft.state = "draft";
  await page.goto(RESTRICTIONS);
  await expect(page.getByTestId("restrictions-empty")).toBeVisible();
  await page.getByTestId("new-restriction").click();
  await expect(page).toHaveURL(new RegExp(`${RESTRICTIONS}/new$`));
  await expect(page.getByTestId("target-option")).toHaveCount(2);
  await expectAccessible(page);

  await page.getByTestId("preview-submit").click();
  await expect(page.getByTestId("restriction-address")).toHaveAttribute("aria-invalid", "true");
  await expect(page.getByTestId("restriction-reason")).toHaveAttribute("aria-invalid", "true");
  await page.getByTestId("restriction-address").fill("10.1.2.3");
  await page.getByTestId("preview-submit").click();
  await expect(
    page.getByText("Private, loopback, link-local and multicast addresses cannot be restricted."),
  ).toBeVisible();
  await page.getByTestId("restriction-address").fill("203.0.113.0/24");
  await page.getByTestId("preview-submit").click();
  await expect(page.getByText("Enter one valid IPv4 or lowercase IPv6 address.")).toBeVisible();
  expect(backend.find("POST", /\/restrictions\/preview$/)).toHaveLength(0);

  await page.getByTestId("restriction-address").fill("203.0.113.7");
  await page.getByTestId("restriction-minutes").fill("15");
  await page.getByTestId("restriction-route").fill("login");
  await page.getByTestId("restriction-method").selectOption("POST");
  await page.getByTestId("restriction-path").fill("/api/login");
  await page.getByTestId("restriction-reason").fill("Password guessing attack");
  for (const option of await page.getByTestId("target-option").all()) {
    await option.check();
  }
  await page.getByTestId("preview-submit").click();

  await expect(page.getByTestId("preview-title")).toBeFocused();
  const request = backend.find("POST", /\/restrictions\/preview$/)[0];
  expect(request?.headers["x-waf-organization"]).toBe(ORG);
  expect(request?.body).toEqual({
    site_id: SITE,
    address: "203.0.113.7",
    route_id: "login",
    scope: { environment: "production", host: "shop.example.com", method: "POST", path: "/api/login" },
    ttl_seconds: 900,
    reason: "Password guessing attack",
    connector_ids: [first.id, second.id],
  });
  await expect(page.getByTestId("preview-change")).toContainText(
    "Approval restricts 203.0.113.7 for 15 min on 1 of 2 targets; 1 skipped.",
  );
  await expect(page.getByTestId("preview-duration")).toHaveText("15 min");
  await expect(page.getByTestId("preview-targets")).toHaveAttribute("data-count", "2");
  await expect(page.getByTestId("preview-applicable")).toHaveAttribute("data-count", "1");
  await expect(page.getByTestId("preview-not-applicable")).toHaveAttribute("data-count", "1");
  const targets = page.getByTestId("preview-target");
  await expect(targets).toHaveCount(2);
  await expect(targets.nth(0).getByTestId("target-applicable")).toHaveAttribute("data-applicable", "true");
  await expect(targets.nth(0).getByTestId("target-steps").getByTestId("step-url")).toHaveText(
    "https://api.cloudflare.com/client/v4/accounts/account_id-1/rules/lists/list_id-1/items",
  );
  await expect(targets.nth(0).getByTestId("target-steps").getByTestId("step-headers")).toContainText(
    "Bearer [REDACTED]",
  );
  await expect(targets.nth(0).getByTestId("target-steps")).toContainText('"ip": "203.0.113.7"');
  await expect(targets.nth(0).getByTestId("target-steps")).toContainText("dry_run: request is not sent");
  await expect(targets.nth(0).getByTestId("target-rollback").getByTestId("step")).toContainText("DELETE");
  await expect(targets.nth(1).getByTestId("target-applicable")).toHaveAttribute("data-applicable", "false");
  await expect(targets.nth(1).getByTestId("target-issues")).toContainText("IPV6_UNSUPPORTED");
  await expect(targets.nth(1).getByTestId("target-steps")).toContainText("No request step for this target.");
  await expectAccessible(page);

  const html = await page.content();
  expect(html).not.toContain(APPROVAL);
  expect(page.url()).not.toContain(APPROVAL);
  const stored = await page.evaluate(() =>
    JSON.stringify([{ ...window.sessionStorage }, { ...window.localStorage }, document.cookie]),
  );
  expect(stored).not.toContain(APPROVAL);

  await page.getByTestId("approve").click();
  await expect(page.getByTestId("reauth-dialog")).toBeVisible();
  await page.getByTestId("reauth-password").fill(PASSWORD);
  await page.getByTestId("reauth-submit").click();
  await expect(page).toHaveURL(new RegExp(`${RESTRICTIONS}/aaaaaaaa-`));
  const approvals = backend.find("POST", /\/approve$/);
  expect(approvals.map((call) => call.body)).toEqual([
    { approval_token: APPROVAL },
    { approval_token: APPROVAL },
  ]);
  await expect(page.getByTestId("restriction-detail")).toHaveAttribute("data-state", "active");
  await expect(page.getByTestId("page-title")).toHaveText("Restriction: 203.0.113.7");
  await expect(page.getByTestId("summary-confirmed")).toHaveAttribute("data-count", "1");
  await expect(page.getByTestId("target-evidence")).toHaveText("Enforcement measured");
});

test("a used preview asks for a new preview", async ({ page, backend }) => {
  backend.fresh = true;
  await page.goto(`${RESTRICTIONS}/new`);
  await expect(page.getByTestId("targets-none")).toBeVisible();
  await page.getByTestId("restriction-address").fill("2001:db8::7");
  await page.getByTestId("restriction-route").fill("login");
  await page.getByTestId("restriction-reason").fill("Local trial restriction");
  await page.getByTestId("preview-submit").click();
  await expect(page.getByTestId("preview-change")).toContainText("locally only");
  for (const preview of backend.previews.values()) {
    preview.used = true;
  }
  await page.getByTestId("approve").click();
  await expect(page.getByTestId("approve-error")).toHaveAttribute("data-code", "PREVIEW_USED");
  await expect(page.getByTestId("approve-error")).toContainText("Preview no longer valid. Preview again.");
  await expect(page.getByTestId("approve")).toBeDisabled();
  await page.getByTestId("preview-back").click();
  await expect(page.getByTestId("restriction-form")).toBeVisible();
  await expect(page.getByTestId("restriction-address")).toHaveValue("2001:db8::7");
});

test("the detail page shows partial success and each evidence kind separately", async ({ page, backend }) => {
  const id = backend.seedRestriction("partial");
  await page.goto(RESTRICTIONS);
  const card = page.getByTestId("restriction-card");
  await expect(card).toHaveCount(1);
  await expect(card.getByTestId("restriction-state")).toHaveAttribute("data-state", "partial");
  await expect(card.getByTestId("restriction-stale")).toHaveText("Stored snapshot");
  await card.getByTestId("restriction-link").click();
  await expect(page).toHaveURL(new RegExp(`${RESTRICTIONS}/${id}$`));

  await expect(page.getByTestId("restriction-detail")).toHaveAttribute("data-state", "partial");
  await expect(page.getByTestId("partial-notice")).toContainText("Partial success");
  await expect(page.getByTestId("partial-notice")).toContainText(
    "3 targets: 1 confirmed, 1 failed, 1 overdue;",
  );
  await expect(page.getByTestId("summary-confirmed")).toHaveText("Confirmed 1 / 3");
  await expect(page.getByTestId("summary-pending")).toHaveAttribute("data-count", "1");
  await expect(page.getByTestId("summary-failed")).toHaveText("Failed 1");
  await expect(page.getByTestId("summary-overdue")).toHaveText("Overdue 1");
  await expect(page.getByTestId("restriction-stale")).toHaveCount(0);
  await expect(page.getByTestId("local-state")).toHaveText("Active");

  const rows = page.getByTestId("target-row");
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0).getByTestId("target-head")).toHaveAttribute("data-state", "confirmed");
  await expect(rows.nth(0).getByTestId("target-evidence")).toHaveText("Membership checked");
  await expect(rows.nth(0)).toContainText(
    "Record read back from the provider's list; blocked traffic not measured.",
  );
  await expect(rows.nth(0).getByTestId("target-remote")).toHaveText("item-7f3a");
  await expect(rows.nth(0).getByTestId("target-overdue")).toHaveCount(0);
  await expect(rows.nth(1).getByTestId("target-head")).toHaveAttribute("data-state", "failed");
  await expect(rows.nth(1).getByTestId("target-evidence")).toHaveText("No evidence");
  await expect(rows.nth(1).getByTestId("target-error")).toHaveText("AUTH_REJECTED");
  await expect(rows.nth(1).getByTestId("target-attempts")).toHaveText("3");
  await expect(rows.nth(2).getByTestId("target-head")).toHaveAttribute("data-state", "submitted");
  await expect(rows.nth(2).getByTestId("target-evidence")).toHaveText("Submission accepted");
  await expect(rows.nth(2)).toContainText("Provider accepted the request; the record was not observed.");
  await expect(rows.nth(2).getByTestId("target-overdue")).toHaveText("Overdue");
  const labels = await page.getByTestId("target-evidence").allTextContents();
  expect(new Set(labels).size).toBe(3);
  await expectAccessible(page);

  backend.staleDetail = true;
  await page.getByTestId("restriction-refresh").click();
  await expect(page.getByTestId("restriction-stale")).toContainText("Showing a stale snapshot");
  await expect(page.getByTestId("restriction-stale")).toContainText("agent not connected");
  await expectAccessible(page);
});

test("revoke needs a reason and is followed until the revoked state", async ({ page, backend }) => {
  const id = backend.seedRestriction("partial");
  await page.goto(`${RESTRICTIONS}/${id}`);
  await page.getByTestId("revoke").click();
  const dialog = page.getByTestId("revoke-dialog");
  await expect(dialog).toBeVisible();
  await expect(page.getByTestId("revoke-reason")).toBeFocused();
  await expectAccessible(page);
  await page.getByTestId("revoke-confirm").click();
  await expect(page.getByTestId("revoke-reason")).toHaveAttribute("aria-invalid", "true");
  expect(backend.find("POST", /\/revoke$/)).toHaveLength(0);
  await page.getByTestId("revoke-reason").fill("False alarm, customer verified");
  await page.getByTestId("revoke-confirm").click();
  await expect(dialog).toBeHidden();
  const revoke = backend.find("POST", /\/revoke$/)[0];
  expect(revoke?.body).toEqual({ reason: "False alarm, customer verified" });
  expect(revoke?.headers["x-csrf-token"]).toBe("csrf_seeded");
  await expect(page.getByTestId("revoke-accepted")).toContainText("Revoke started for 3 targets.");
  await expect(page.getByTestId("revoke-accepted")).toContainText("op_0000000001");
  await expect(page.getByTestId("restriction-detail")).toHaveAttribute("data-state", "revoked", {
    timeout: 15_000,
  });
  await expect(page.getByTestId("revoke")).toBeDisabled();
  await expect(page.getByTestId("target-head").nth(0)).toHaveAttribute("data-state", "revoked");
  await expect(page.getByTestId("target-evidence").nth(0)).toHaveText("Removal checked");
  await expect(page.getByTestId("target-head").nth(1)).toHaveAttribute("data-state", "failed");
});

test("a preview from an event sends event_id and the detail page shows endpoint badges", async ({
  page,
  backend,
}) => {
  const connector = backend.seedConnector("cf-main");
  await page.goto(`${RESTRICTIONS}/new?event=42&address=203.0.113.42&route=search-v1`);
  await expect(page.getByTestId("restriction-form")).toBeVisible();
  await page.getByTestId("restriction-address").fill("203.0.113.42");
  await page.getByTestId("restriction-route").fill("search-v1");
  await page.getByTestId("restriction-reason").fill("Repeated injection from event 42");
  await page.getByTestId("target-option").check();
  await page.getByTestId("preview-submit").click();
  await expect(page.getByTestId("preview-title")).toBeFocused();
  const request = backend.find("POST", /\/restrictions\/preview$/)[0];
  expect(request?.body).toMatchObject({
    event_id: "42",
    connector_ids: [connector.id],
  });
  await expect(page.getByTestId("preview-event")).toContainText("42");
  await page.getByTestId("approve").click();
  await page.getByTestId("reauth-password").fill(PASSWORD);
  await page.getByTestId("reauth-submit").click();
  await expect(page).toHaveURL(new RegExp(`${RESTRICTIONS}/aaaaaaaa-`));
  await expect(page.getByTestId("restriction-detail")).toHaveAttribute("data-state", "active");
  const endpoints = page.getByTestId("target-endpoint");
  await expect(endpoints).toHaveCount(1);
  await expect(endpoints.first()).toHaveAttribute("data-endpoint", "provider");
  await expect(endpoints.first()).toHaveText("Provider endpoint");
  await expectAccessible(page);
});

test("emergency stop needs a reason and re-authentication, the status strip updates", async ({
  page,
  backend,
}) => {
  await page.goto(RESTRICTIONS);
  await expect(page.getByTestId("status-halt")).toHaveAttribute("data-halt", "none");
  await expect(page.getByTestId("status-depth")).toContainText("7");
  await expect(page.getByTestId("status-depth")).toContainText("add: 2 · remove: 1 · verify: 4");
  await expect(page.getByTestId("status-oldest")).toHaveText("1 min 35 s");
  await expect(page.getByTestId("status-overdue")).toHaveText("1");
  await expect(page.getByTestId("status-paused")).toContainText("aws-backup");
  await expect(page.getByTestId("status-alerts")).toHaveText("1");
  await expect(page.getByTestId("alert-list").locator("li")).toHaveCount(1);
  await expect(page.getByTestId("alert-list")).toContainText("AUTH_REJECTED");
  await expectAccessible(page);

  await page.getByTestId("halt-adds").click();
  const dialog = page.getByTestId("halt-dialog");
  await expect(dialog.getByRole("heading")).toHaveText("Halt new additions?");
  await page.getByTestId("halt-confirm").click();
  await expect(page.getByTestId("halt-reason")).toHaveAttribute("aria-invalid", "true");
  await page.getByTestId("halt-reason").fill("Investigating a false positive wave");
  await page.getByTestId("halt-confirm").click();
  await expect(page.getByTestId("reauth-dialog")).toBeVisible();
  await page.getByTestId("reauth-password").fill(PASSWORD);
  await page.getByTestId("reauth-submit").click();
  await expect(dialog).toBeHidden();
  await expect(page.getByTestId("halt-done")).toHaveText("New additions halted.");
  await expect(page.getByTestId("status-halt")).toHaveAttribute("data-halt", "adds");
  await expect(page.getByTestId("status-strip")).toContainText("Investigating a false positive wave");
  const halts = backend.find("POST", /\/enforcement\/halt$/);
  expect(halts.at(-1)?.body).toEqual({
    site_id: SITE,
    level: "adds",
    reason: "Investigating a false positive wave",
  });

  await page.getByTestId("halt-all").click();
  await page.getByTestId("halt-reason").fill("Provider outage in progress");
  await page.getByTestId("halt-confirm").click();
  await expect(page.getByTestId("status-halt")).toHaveAttribute("data-halt", "all");
  await expect(page.getByTestId("status-halt")).toHaveText("All enforcement halted");

  await page.getByTestId("halt-resume").click();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(page.getByTestId("status-halt")).toHaveAttribute("data-halt", "all");
  await page.getByTestId("halt-resume").click();
  await page.getByTestId("halt-reason").fill("Investigation finished");
  await page.getByTestId("halt-confirm").click();
  await expect(page.getByTestId("status-halt")).toHaveAttribute("data-halt", "none");
  expect(backend.find("POST", /\/enforcement\/resume$/)[0]?.body).toEqual({
    site_id: SITE,
    reason: "Investigation finished",
  });
});

test("without an agent the status strip shows the error and the list opens from the stored snapshot", async ({
  page,
  backend,
}) => {
  backend.agentDown = true;
  backend.seedRestriction("active");
  await page.goto(RESTRICTIONS);
  await expect(page.getByTestId("status-error")).toHaveAttribute("data-code", "AGENT_UNAVAILABLE");
  await expect(page.getByTestId("restriction-card")).toHaveCount(1);
  await expect(page.getByTestId("halt-adds")).toBeEnabled();
});

test("a network-wide target is not approved without the second confirmation", async ({ page, backend }) => {
  backend.fresh = true;
  const wide = backend.seedNetworkWide("fg-edge");
  backend.seedConnector("cf-main");
  await page.goto(`${RESTRICTIONS}/new`);
  await page.getByTestId("restriction-address").fill("203.0.113.7");
  await page.getByTestId("restriction-route").fill("login");
  await page.getByTestId("restriction-reason").fill("Urgent restriction on the edge device");
  await page.locator("[data-testid='target-option'][data-slug='fg-edge']").check();
  await page.getByTestId("preview-submit").click();

  const target = page.getByTestId("preview-target");
  await expect(target).toHaveCount(1);
  await expect(target.getByTestId("network-wide-badge")).toHaveText("Network wide");
  await expect(target.getByTestId("mode-badge")).toHaveAttribute("data-mode", "live");
  await expect(page.getByTestId("preview-network-wide")).toHaveAttribute("data-count", "1");
  const confirm = page.getByTestId("network-wide-confirm");
  await expect(confirm).toContainText("Some targets are network wide");
  await expect(confirm).toContainText("every route and host behind each device");
  await expect(page.getByTestId("network-wide-targets").locator("li")).toHaveText([/fg-edge\s*fortigate/]);
  await expect(page.getByTestId("network-wide-confirm-check")).not.toBeChecked();
  await expect(page.getByTestId("approve")).toBeDisabled();
  expect(backend.find("POST", /\/approve$/)).toHaveLength(0);
  await expectAccessible(page);

  await page.getByTestId("network-wide-confirm-check").check();
  await page.getByTestId("approve").click();
  await expect(page).toHaveURL(new RegExp(`${RESTRICTIONS}/aaaaaaaa-`));
  expect(backend.find("POST", /\/approve$/).map((call) => call.body)).toEqual([
    { approval_token: APPROVAL, confirm_network_wide: true },
  ]);
  expect(backend.find("POST", /\/restrictions\/preview$/)[0]?.body?.connector_ids).toEqual([wide.id]);
  await expect(page.getByTestId("target-row")).toHaveCount(1);
  await expect(page.getByTestId("target-row").getByTestId("network-wide-badge")).toHaveText("Network wide");
  await expectAccessible(page);
});

test("a non-owner cannot approve a network-wide restriction, a scoped target needs no second confirmation", async ({
  page,
  backend,
}) => {
  backend.fresh = true;
  const first = backend.memberships[0];
  if (first) {
    first.role = "publisher";
  }
  backend.seedNetworkWide("fg-edge");
  backend.seedConnector("cf-main");
  await page.goto(`${RESTRICTIONS}/new`);
  await page.getByTestId("restriction-address").fill("203.0.113.7");
  await page.getByTestId("restriction-route").fill("login");
  await page.getByTestId("restriction-reason").fill("Urgent restriction on the edge device");
  await page.locator("[data-testid='target-option'][data-slug='fg-edge']").check();
  await page.getByTestId("preview-submit").click();
  await expect(page.getByTestId("network-wide-owner-only")).toContainText("Your role: Publisher.");
  await expect(page.getByTestId("network-wide-confirm-check")).toBeDisabled();
  await expect(page.getByTestId("approve")).toBeDisabled();

  await page.getByTestId("preview-back").click();
  await page.locator("[data-testid='target-option'][data-slug='fg-edge']").uncheck();
  await page.locator("[data-testid='target-option'][data-slug='cf-main']").check();
  await page.getByTestId("preview-submit").click();
  await expect(page.getByTestId("preview-target")).toHaveCount(1);
  await expect(page.getByTestId("network-wide-confirm")).toHaveCount(0);
  await expect(page.getByTestId("network-wide-badge")).toHaveCount(0);
  await expect(page.getByTestId("approve")).toBeEnabled();
});

test("when the server asks for the second confirmation the preview stays usable and the checkbox appears", async ({
  page,
  backend,
}) => {
  backend.fresh = true;
  backend.hideWideFlags = true;
  backend.seedNetworkWide("fg-edge");
  await page.goto(`${RESTRICTIONS}/new`);
  await page.getByTestId("restriction-address").fill("203.0.113.7");
  await page.getByTestId("restriction-route").fill("login");
  await page.getByTestId("restriction-reason").fill("Urgent restriction on the edge device");
  await page.getByTestId("target-option").check();
  await page.getByTestId("preview-submit").click();
  await expect(page.getByTestId("network-wide-confirm")).toHaveCount(0);
  await page.getByTestId("approve").click();
  await expect(page.getByTestId("approve-error")).toHaveAttribute(
    "data-code",
    "NETWORK_WIDE_CONFIRMATION_REQUIRED",
  );
  await expect(page.getByTestId("approve-error")).toContainText("Tick the second confirmation");
  await expect(page.getByTestId("network-wide-confirm")).toBeVisible();
  await expect(page.getByTestId("approve")).toBeDisabled();
  await page.getByTestId("network-wide-confirm-check").check();
  await page.getByTestId("approve").click();
  await expect(page).toHaveURL(new RegExp(`${RESTRICTIONS}/aaaaaaaa-`));
  expect(backend.find("POST", /\/approve$/).map((call) => call.body)).toEqual([
    { approval_token: APPROVAL },
    { approval_token: APPROVAL, confirm_network_wide: true },
  ]);
  expect(backend.find("POST", /\/restrictions\/preview$/)).toHaveLength(1);
});

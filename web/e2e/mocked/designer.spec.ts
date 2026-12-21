import { FIREWALLS, expect, test } from "./fixtures";

test.beforeEach(async ({ backend }) => {
  await backend.signIn();
});

test("discover resources on a cloudflare connector and pick one", async ({ page, backend }) => {
  backend.seedConnector("cf-main", "cloudflare", "Cloudflare Main");
  await page.goto(FIREWALLS);
  await page.getByTestId("connector-link").first().click();
  await page.getByTestId("connector-edit").click();
  await page.getByTestId("step-settings").click();
  await expect(page.getByTestId("discovery-panel")).toBeVisible();
  await page.getByTestId("discovery-run").click();
  await expect(page.getByTestId("discovery-table")).toBeVisible();
  const rows = page.getByTestId("discovery-row");
  await expect(rows).toHaveCount(3);
  const selectable = rows.filter({ has: page.getByRole("button", { name: "Pick" }) });
  await expect(selectable).toHaveCount(2);
  await selectable.first().getByRole("button", { name: "Pick" }).click();
  await expect(page.getByTestId("discovery-picked")).toBeVisible();
});

test("discovery is not shown for providers that do not support it", async ({ page, backend }) => {
  backend.seedConnector("nginx-inner", "nginx_plus", "NGINX Plus");
  await page.goto(FIREWALLS);
  await page.getByTestId("connector-link").first().click();
  await page.getByTestId("connector-edit").click();
  await page.getByTestId("step-settings").click();
  await expect(page.getByTestId("discovery-panel")).toHaveCount(0);
});

test("designer validate and simulate on a custom_rest connector", async ({ page, backend }) => {
  backend.seedConnector("custom-waf", "custom_rest", "Custom WAF");
  await page.goto(FIREWALLS);
  await page.getByTestId("connector-link").first().click();
  await page.getByTestId("connector-edit").click();
  await page.getByTestId("step-settings").click();
  await expect(page.getByTestId("designer-panel")).toBeVisible();

  await page.getByTestId("designer-validate").click();
  await expect(page.getByTestId("designer-valid")).toBeVisible();

  await page.getByTestId("sim-op").selectOption("ban");
  await page.getByTestId("sim-status").fill("201");
  await page.getByTestId("sim-body").fill('{"data":{"id":"r-1001"}}');
  await page.getByTestId("sim-run").click();
  await expect(page.getByTestId("sim-verdict")).toHaveText("pending");
  await expect(page.getByTestId("sim-code")).toHaveText("ACCEPTED_UNCONFIRMED");
  await expect(page.getByTestId("sim-operation")).toHaveText("ban");
});

test("designer export and import round trip", async ({ page, backend }) => {
  backend.seedConnector("custom-waf", "custom_rest", "Custom WAF");
  await page.goto(FIREWALLS);
  await page.getByTestId("connector-link").first().click();
  await page.getByTestId("connector-edit").click();
  await page.getByTestId("step-settings").click();

  await page.getByTestId("designer-export").click();
  const downloadPromise = page.waitForEvent("download");
  await page.getByTestId("designer-export").click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe("template.json");

  const exported = JSON.stringify({
    format: "connector-template/v1",
    connector: "custom_rest",
    sha256: "b".repeat(64),
    template: { version: 1, connector: "custom_rest" },
  });
  await page.getByTestId("designer-import-text").fill(exported);
  await page.getByTestId("designer-import-btn").click();
  await expect(page.getByTestId("designer-valid")).toBeVisible();
});

test("designer rules catalog is loadable", async ({ page, backend }) => {
  backend.seedConnector("custom-waf", "custom_rest", "Custom WAF");
  await page.goto(FIREWALLS);
  await page.getByTestId("connector-link").first().click();
  await page.getByTestId("connector-edit").click();
  await page.getByTestId("step-settings").click();

  await page.getByTestId("designer-rules").click();
  await expect(page.locator("text=connector-template/v1")).toBeVisible();
});

test("designer is not shown for catalogue providers", async ({ page, backend }) => {
  backend.seedConnector("cf-main", "cloudflare", "Cloudflare Main");
  await page.goto(FIREWALLS);
  await page.getByTestId("connector-link").first().click();
  await page.getByTestId("connector-edit").click();
  await page.getByTestId("step-settings").click();
  await expect(page.getByTestId("designer-panel")).toHaveCount(0);
});

test("rollback restores an earlier version as a new version", async ({ page, backend }) => {
  const connector = backend.seedConnector("cf-main", "cloudflare", "Cloudflare Main");
  const v1 = connector.versions[0]!;
  connector.versions.unshift({
    ...v1,
    version: 2,
    mode: "live",
    settings: { ...v1.settings, zone_id: "zone-changed" },
    status: "tested",
    tested_at: "2026-12-18T09:00:00Z",
    report: v1.report,
  });
  connector.active_version = null;
  connector.state = "draft";
  await page.goto(FIREWALLS);
  await page.getByTestId("connector-link").first().click();
  await page.getByTestId("connector-edit").click();
  await page.getByTestId("step-settings").click();
  await expect(page.getByTestId("rollback-list")).toBeVisible();
  const rows = page.getByTestId("rollback-row");
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("Version 1");
  await page.getByTestId("rollback-select-1").click();
  await expect(page.getByText("Restore as new version?")).toBeVisible();
  await page.getByTestId("rollback-confirm").click();
  await expect(page.getByTestId("rollback-done")).toBeVisible();
});

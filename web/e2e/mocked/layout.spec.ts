import { readFileSync } from "node:fs";
import { FIREWALLS, RESTRICTIONS, audit, expect, expectAccessible, test } from "./fixtures";

const turkish = JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;

test.beforeEach(async ({ backend }) => {
  await backend.signIn();
});

for (const theme of ["light", "dark"] as const) {
  test(`at 360 pixels wide the ${theme} theme has no overflow or accessibility finding`, async ({
    page,
    backend,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "waf_theme", value: theme, url: baseURL ?? "" }]);
    await page.setViewportSize({ width: 360, height: 780 });
    const connector = backend.seedConnector("cf-main");
    const restriction = backend.seedRestriction("partial");
    for (const path of [
      FIREWALLS,
      `${FIREWALLS}/new`,
      `${FIREWALLS}/${connector.id}`,
      RESTRICTIONS,
      `${RESTRICTIONS}/new`,
      `${RESTRICTIONS}/${restriction}`,
    ]) {
      await page.goto(path);
      await expect(page.getByTestId("page-title")).toBeVisible();
      await expect(page.getByTestId("loading")).toHaveCount(0);
      await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
      await expectAccessible(page);
    }
  });
}

test("with the Turkish preference the panel labels come from the Turkish locale file", async ({
  page,
  backend,
  context,
  baseURL,
}) => {
  await context.addCookies([{ name: "waf_lang", value: "tr", url: baseURL ?? "" }]);
  const restriction = backend.seedRestriction("partial");
  backend.seedConnector("cf-main");
  await page.goto(FIREWALLS);
  await expect(page.locator("html")).toHaveAttribute("lang", "tr");
  await expect(page.getByTestId("page-title")).toHaveText(turkish["firewalls.title"] ?? "");
  await expect(page.getByTestId("page-title")).not.toHaveText("Firewalls");
  await expect(page.getByTestId("nav-restrictions")).toHaveText(turkish["nav.restrictions"] ?? "");
  await expect(page.getByTestId("mode-badge")).toHaveText(turkish["mode.dry_run"] ?? "");
  await expect(page.getByTestId("add-connection")).toHaveText(turkish["firewalls.add"] ?? "");
  await page.goto(`${RESTRICTIONS}/${restriction}`);
  await expect(page.getByTestId("target-evidence")).toHaveText([
    turkish["evidence.membership_checked"] ?? "",
    turkish["evidence.none"] ?? "",
    turkish["evidence.accepted"] ?? "",
  ]);
  await expect(page.getByTestId("partial-notice")).toContainText(turkish["restriction.partialTitle"] ?? "");
  await expectAccessible(page);
  await page.getByTestId("sidebar").getByTestId("user-menu").click();
  await page.getByTestId("sidebar").getByTestId("lang-en").click();
  await expect(page.getByTestId("partial-notice")).toContainText("Partial success");
  await expect(page.getByTestId("target-evidence")).toHaveText([
    "Membership checked",
    "No evidence",
    "Submission accepted",
  ]);
});

test("the skip link is the first tab stop and focus is visible", async ({ page }) => {
  await page.goto(FIREWALLS);
  await expect(page.getByTestId("page-title")).toBeVisible();
  await page.keyboard.press("Tab");
  const skip = page.getByRole("link", { name: "Skip to content" });
  await expect(skip).toBeFocused();
  await expect(skip).toBeInViewport();
  await page.keyboard.press("Tab");
  const outline = await page.evaluate(
    () => getComputedStyle(document.activeElement ?? document.body).outlineStyle,
  );
  expect(outline).toBe("solid");
});

test("transition durations collapse under the reduced-motion preference", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto(FIREWALLS);
  const duration = await page
    .getByTestId("sign-out")
    .evaluate((node) => getComputedStyle(node).transitionDuration);
  expect(Number.parseFloat(duration)).toBeLessThan(0.001);
});

test("the audit really catches broken markup", async ({ page }) => {
  await page.goto(FIREWALLS);
  await expect(page.getByTestId("connectors-empty")).toBeVisible();
  await expectAccessible(page);
  await page.evaluate(() => {
    const host = document.querySelector("main");
    const holder = document.createElement("div");
    const faint = document.createElement("p");
    faint.textContent = "faint";
    faint.setAttribute("data-testid", "probe-faint");
    faint.style.color = "#9aa3a9";
    faint.style.backgroundColor = "#ffffff";
    const button = document.createElement("button");
    button.setAttribute("data-testid", "probe-button");
    const input = document.createElement("input");
    input.setAttribute("data-testid", "probe-input");
    const image = document.createElement("img");
    image.src = "/brand/mark.svg";
    const wide = document.createElement("div");
    wide.style.width = "4000px";
    wide.style.height = "4px";
    holder.append(faint, button, input, image, wide);
    host?.append(holder);
  });
  const rules = new Set((await audit(page)).map((finding) => finding.rule));
  for (const rule of ["color-contrast", "accessible-name", "image-alt", "horizontal-overflow"]) {
    expect(rules, rule).toContain(rule);
  }
});

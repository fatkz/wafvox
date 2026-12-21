import type { Locator, Page } from "@playwright/test";
import { FIREWALLS, RESTRICTIONS, expect, test as base } from "./fixtures";
import { Workspace, overflow, settled } from "./sample";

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

async function box(target: Locator) {
  const found = await target.boundingBox();
  expect(found, "the element must be rendered").not.toBeNull();
  return found ?? { x: 0, y: 0, width: 0, height: 0 };
}

async function centre(target: Locator): Promise<number> {
  const found = await box(target);
  return found.y + found.height / 2;
}

async function topBar(page: Page): Promise<Locator> {
  const header = page.locator("header").first();
  await expect(header).toBeVisible();
  return header;
}

for (const width of [1440, 1024]) {
  test(`at ${width} pixels the top bar is one 56 pixel row with every control on one centre line`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/app/overview");
    await settled(page);
    const header = await topBar(page);
    const frame = await box(header);
    expect(Math.round(frame.height), "top bar height").toBe(56);
    const line = frame.y + frame.height / 2;
    for (const id of [
      "nav-collapse",
      "org-switcher",
      "environment-switcher",
      "range-open",
      "live-toggle",
      "command-open",
    ]) {
      const control = header.getByTestId(id);
      await expect(control, id).toBeVisible();
      expect(Math.abs((await centre(control)) - line), `${id} centre offset`).toBeLessThanOrEqual(2);
    }
  });
}

for (const [width, height] of [
  [1440, 900],
  [1280, 720],
] as const) {
  test(`at ${width}x${height} the stat values share one line and the sidebar user block is fully visible`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height });
    await page.goto("/app/overview");
    await settled(page);
    const tiles = page.getByTestId("overview-tiles").locator(":scope > div");
    await expect(tiles).toHaveCount(5);
    const rows = new Map<number, number[]>();
    for (const tile of await tiles.all()) {
      const top = Math.round((await box(tile)).y);
      const label = tile.locator("dt");
      expect(await label.getAttribute("title"), "the full label is kept in the title").toBe(
        (await label.textContent())?.trim(),
      );
      expect((await box(label)).height, "the label stays on one line").toBeLessThanOrEqual(20);
      const value = Math.round((await box(tile.locator("dd").first())).y);
      rows.set(top, [...(rows.get(top) ?? []), value]);
    }
    for (const values of rows.values()) {
      expect(Math.max(...values) - Math.min(...values), "values in one row share a top").toBeLessThanOrEqual(
        1,
      );
    }
    const sidebar = page.getByTestId("sidebar");
    for (const id of ["user-menu", "user-email", "user-role", "sign-out"]) {
      await expect(sidebar.getByTestId(id), id).toBeInViewport({ ratio: 1 });
    }
    const last = sidebar.getByTestId("nav-restrictions");
    await last.scrollIntoViewIfNeeded();
    await expect(last).toBeInViewport({ ratio: 1 });
    await expect(sidebar.getByTestId("user-menu")).toBeInViewport({ ratio: 1 });
  });
}

test("the user menu holds language, appearance, settings and sign-out and closes with Escape", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/app/overview");
  await settled(page);
  const trigger = page.getByTestId("sidebar").getByTestId("user-menu");
  await expect(trigger).toHaveAttribute("aria-expanded", "false");
  await trigger.click();
  await expect(trigger).toHaveAttribute("aria-expanded", "true");
  const menu = page.getByTestId("sidebar").getByTestId("user-menu-panel");
  await expect(menu).toBeVisible();
  await expect(menu.getByTestId("lang-tr")).toBeVisible();
  await expect(menu.getByTestId("theme-dark")).toBeVisible();
  await expect(menu.getByTestId("menu-settings")).toHaveAttribute("href", "/app/settings");
  await expect(menu.getByTestId("menu-sign-out")).toBeVisible();
  await menu.getByTestId("theme-dark").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();
  await expect(trigger).toBeFocused();
});

test("the firewall panel renders inside the workspace shell", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  for (const path of [RESTRICTIONS, `${RESTRICTIONS}/new`, FIREWALLS]) {
    await page.goto(path);
    await settled(page);
    const sidebar = page.getByTestId("sidebar");
    await expect(sidebar, path).toBeVisible();
    await expect(sidebar.getByTestId("nav-overview"), path).toBeVisible();
    await expect(page.getByTestId("org-switcher"), path).toBeVisible();
    await expect(page.locator("header"), path).toHaveCount(1);
  }
  await expect(page.getByTestId("nav-firewalls")).toHaveAttribute("aria-current", "page");
});

for (const width of [390, 768, 1024, 1440]) {
  test(`at ${width} pixels the shells have no horizontal overflow`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    for (const path of ["/app/overview", "/app/events", RESTRICTIONS, `${RESTRICTIONS}/new`, "/platform"]) {
      await page.goto(path);
      await settled(page);
      expect(await overflow(page), `${path} horizontal overflow`).toBeLessThanOrEqual(1);
    }
  });
}

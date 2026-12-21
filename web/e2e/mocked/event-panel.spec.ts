import type { Locator, Page } from "@playwright/test";
import { expect, test as base } from "./fixtures";
import { Workspace, settled } from "./sample";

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

interface Spot {
  x: number;
  y: number;
}

async function open(page: Page): Promise<Locator> {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/app/events?event=104");
  await settled(page);
  const drawer = page.getByTestId("event-drawer");
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText("req-sample-104");
  return drawer;
}

async function middle(target: Locator): Promise<Spot> {
  const box = await target.boundingBox();
  if (box === null) {
    throw new Error("the target must be on the page");
  }
  return { x: box.x + Math.min(24, box.width / 2), y: box.y + box.height / 2 };
}

async function beside(page: Page, drawer: Locator): Promise<Spot> {
  const spot = await middle(page.getByTestId("page-title"));
  const panel = await drawer.boundingBox();
  expect(panel, "the panel has a place on the page").not.toBeNull();
  expect(spot.x, "the page title lies beside the panel").toBeLessThan(panel?.x ?? 0);
  return spot;
}

test("a click on the page beside the event panel closes it and takes the event out of the address", async ({
  page,
}) => {
  const drawer = await open(page);
  const spot = await beside(page, drawer);
  await page.mouse.click(spot.x, spot.y);
  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(/\/app\/events$/);
  await expect(page.getByTestId("events-table").locator("tr[aria-selected='true']")).toHaveCount(0);
});

test("Escape closes the event panel and takes the event out of the address", async ({ page }) => {
  const drawer = await open(page);
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(/\/app\/events$/);
});

test("the close control and a click beside the panel leave the same address behind", async ({ page }) => {
  const drawer = await open(page);
  await drawer.getByTestId("drawer-close").click();
  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(/\/app\/events$/);
  const closed = page.url();
  await page.goto("/app/events?event=104");
  await settled(page);
  await expect(drawer).toBeVisible();
  const spot = await beside(page, drawer);
  await page.mouse.click(spot.x, spot.y);
  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(closed);
});

test("clicks inside the event panel and a text selection that ends beside it keep it open", async ({
  page,
}) => {
  const drawer = await open(page);
  await drawer.getByRole("heading", { name: "Event detail" }).click();
  await drawer.getByTestId("event-decision").click();
  await expect(drawer).toBeVisible();
  await expect(page).toHaveURL(/event=104$/);

  const inside = await middle(drawer.getByTestId("event-decision"));
  const outside = await beside(page, drawer);
  await page.mouse.move(inside.x, inside.y);
  await page.mouse.down();
  await page.mouse.move(outside.x, outside.y, { steps: 4 });
  await page.mouse.up();
  await expect(drawer).toBeVisible();
  await expect(page).toHaveURL(/event=104$/);

  await page.mouse.move(outside.x, outside.y);
  await page.mouse.down();
  await page.mouse.move(inside.x, inside.y, { steps: 4 });
  await page.mouse.up();
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText("req-sample-104");
  await expect(page).toHaveURL(/event=104$/);
});

test("a click on another event row beside the panel opens that event instead of only closing", async ({
  page,
}) => {
  const drawer = await open(page);
  const row = page.getByTestId("events-table").locator("tr[data-row='103']");
  const spot = await middle(row);
  const panel = await drawer.boundingBox();
  expect(spot.x, "the row lies beside the panel").toBeLessThan(panel?.x ?? 0);
  await page.mouse.click(spot.x, spot.y);
  await expect(page).toHaveURL(/event=103$/);
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText("req-sample-103");
  await expect(row).toHaveAttribute("aria-selected", "true");

  const head = await middle(page.getByTestId("events-table").locator("thead th").first());
  await page.mouse.click(head.x, head.y);
  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(/\/app\/events$/);
});

import type { Locator } from "@playwright/test";
import { FIREWALLS, RESTRICTIONS, expect, test as base } from "./fixtures";
import { fieldRows } from "./rows";
import { Workspace, overflow, settled } from "./sample";
import { TeamMock } from "./team";

const WIDTHS = [1440, 390] as const;

const PAGES = [
  { path: "/app/sessions", anchor: "session-search" },
  { path: "/app/events", anchor: "event-filters" },
  { path: "/app/alerts", anchor: "alerts-state" },
  { path: "/app/alerts?tab=rules", anchor: "rule-create" },
  { path: "/app/alerts?tab=webhooks", anchor: "webhook-create" },
  { path: "/app/alerts?tab=deliveries", anchor: "deliveries-channel" },
  { path: "/app/usage?view=reconcile", anchor: "reconcile-form" },
  { path: "/app/settings?tab=retention", anchor: "retention-form" },
  { path: "/app/settings?tab=support", anchor: "support-form" },
  { path: FIREWALLS, anchor: "site-picker" },
  { path: `${RESTRICTIONS}/new`, anchor: "restriction-form" },
] as const;

const test = base.extend<{ workspace: Workspace }>({
  workspace: [
    async ({ context, backend }, provide) => {
      const workspace = new Workspace();
      await workspace.install(context);
      await backend.signIn();
      backend.seedConnector("cf-main");
      await provide(workspace);
    },
    { auto: true },
  ],
});

async function level(control: Locator, action: Locator): Promise<void> {
  const left = await control.boundingBox();
  const right = await action.boundingBox();
  if (left === null || right === null) {
    throw new Error("the control and its action must both be on the page");
  }
  expect(
    Math.abs(left.y + left.height / 2 - (right.y + right.height / 2)),
    "vertical centre of the action against its control",
  ).toBeLessThanOrEqual(1);
  expect(
    Math.abs(left.height - right.height),
    "height of the action against its control",
  ).toBeLessThanOrEqual(1);
  expect(right.x, "the action stands beside its control").toBeGreaterThanOrEqual(left.x + left.width);
}

for (const width of WIDTHS) {
  test(`at ${width} pixels the session search button is level with the alias input, also under an error`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/app/sessions");
    await settled(page);
    const form = page.getByTestId("session-search");
    const input = page.getByTestId("session-alias");
    const button = page.getByTestId("session-submit");
    await expect(form.locator("[data-field-row]")).toHaveCount(1);
    await level(input, button);
    await input.fill("not an alias");
    await button.click();
    await expect(form.getByRole("alert")).toBeVisible();
    await level(input, button);
    expect(await overflow(page)).toBeLessThanOrEqual(1);
  });

  test(`at ${width} pixels every action in a field row is level with the controls of its line`, async ({
    page,
  }) => {
    test.setTimeout(120_000);
    await page.setViewportSize({ width, height: 900 });
    for (const screen of PAGES) {
      await page.goto(screen.path);
      await expect(page.getByTestId(screen.anchor), screen.path).toBeVisible();
      await expect(page.getByTestId("loading"), screen.path).toHaveCount(0);
      const report = await fieldRows(page);
      expect(report.rows, `${screen.path} field rows`).toBeGreaterThan(0);
      expect(report.controls, `${screen.path} measured controls`).toBeGreaterThan(0);
      expect(report.findings, `${screen.path} field rows`).toEqual([]);
      expect(await overflow(page), `${screen.path} horizontal overflow`).toBeLessThanOrEqual(1);
    }
  });

  test(`at ${width} pixels the invitation row keeps its button level with the fields`, async ({
    page,
    context,
  }) => {
    const team = new TeamMock();
    await team.install(context);
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/app/team");
    await settled(page);
    await expect(page.getByTestId("invite-form")).toBeVisible();
    const report = await fieldRows(page);
    expect(report.rows).toBeGreaterThan(0);
    expect(report.findings).toEqual([]);
    if (width === 1440) {
      await level(page.getByTestId("invite-scope"), page.getByTestId("invite-submit"));
    }
  });
}

test("at 1440 pixels the members table shows its action column without sideways scrolling", async ({
  page,
  context,
}) => {
  const team = new TeamMock();
  await team.install(context);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/app/team");
  await settled(page);
  const table = page.getByTestId("members-table");
  await expect(table).toBeVisible();
  const spare = await table.evaluate((node) => node.clientWidth - node.scrollWidth);
  expect(spare, "room left in the table region").toBeGreaterThanOrEqual(-1);
  await expect(table.getByTestId("member-remove").last()).toBeInViewport();
});

test("an error under one field of a row does not move the controls of that row", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/app/alerts?tab=webhooks");
  await settled(page);
  const form = page.getByTestId("webhook-create");
  await expect(form).toBeVisible();
  await page.getByTestId("webhook-url").fill("http://plain.example.com/hook");
  await page.getByTestId("webhook-create-submit").click();
  await expect(form.getByRole("alert")).toBeVisible();
  await level(page.getByTestId("webhook-url"), page.getByTestId("webhook-create-submit"));
  await level(page.getByTestId("webhook-kind"), page.getByTestId("webhook-url"));
  expect((await fieldRows(page)).findings).toEqual([]);
});

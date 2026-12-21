import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { settled } from "../mocked/sample";
import {
  check,
  keyboardTo,
  need,
  prefer,
  shot,
  signIn,
  stepUp,
  sweep,
  turkish,
  watch,
} from "../stage14/support";

const ROLE = "Scoped reader";
const GRANTED = [
  "member.read",
  "event.read",
  "event.export",
  "restriction.read",
  "project.read",
  "agent.read",
];

interface Seed {
  org_id: string;
  environment_id: string;
  environment_name: string;
  other_site_id: string;
  other_environment_id: string;
  other_environment_name: string;
  refused: number;
}

function seed(): Seed {
  return JSON.parse(readFileSync(need("E2E_SEED_FILE"), "utf8")) as Seed;
}

async function editRole(page: Page, permissions: Record<string, boolean>): Promise<void> {
  await page.goto("/app/team?tab=roles");
  await settled(page);
  await page
    .getByTestId("roles-table")
    .getByRole("row")
    .filter({ hasText: ROLE })
    .getByTestId("role-edit")
    .click();
  const editor = page.getByTestId("role-editor");
  for (const [permission, on] of Object.entries(permissions)) {
    await editor.getByTestId(`role-permission-${permission}`).setChecked(on);
  }
  await editor.getByTestId("role-save").click();
  await expect(page.getByTestId("toast").filter({ hasText: ROLE }).last()).toBeVisible();
}

test(
  "the owner builds a custom role with the keyboard and invites a member limited to one environment",
  { tag: "@team-owner" },
  async ({ page, context, baseURL }) => {
    const seen = watch(page);
    const data = seed();
    const password = need("E2E_PASSWORD");
    await prefer(context, baseURL, { theme: "light", lang: "en" });
    await page.setViewportSize({ width: 1440, height: 900 });
    await signIn(page, need("E2E_EMAIL"), password, "/app/team?tab=roles");
    await settled(page);

    await test.step("a custom role is created in the Roles tab with the keyboard alone", async () => {
      await keyboardTo(page, page.getByTestId("role-create"));
      await page.keyboard.press("Enter");
      const editor = page.getByTestId("role-editor");
      await expect(editor.getByTestId("role-name")).toBeFocused();
      await page.keyboard.type(ROLE);
      await page.keyboard.press("Tab");
      await expect(editor.getByTestId("role-description")).toBeFocused();
      await page.keyboard.type("Reads one environment");
      for (const permission of GRANTED) {
        await keyboardTo(page, editor.getByTestId(`role-permission-${permission}`));
        await page.keyboard.press("Space");
        await expect(editor.getByTestId(`role-permission-${permission}`)).toBeChecked();
      }
      await expect(editor.getByTestId("role-permission-org.delete")).toBeEnabled();
      await shot(page, "team-role-editor");
      await keyboardTo(page, editor.getByTestId("role-save"));
      await page.keyboard.press("Enter");
      await expect(page.getByTestId("toast").filter({ hasText: ROLE })).toBeVisible();
      await expect(page.getByTestId("roles-table")).toContainText(ROLE);
    });

    await test.step("the member is invited with the role and one environment", async () => {
      await page.goto("/app/team");
      await settled(page);
      await page.getByTestId("invite-email").fill(need("E2E_MEMBER_EMAIL"));
      await page.getByTestId("invite-role").selectOption({ label: ROLE });
      await page.getByTestId("invite-scope").selectOption(data.environment_id);
      await page.getByTestId("invite-submit").click();
      await stepUp(
        page,
        password,
        page
          .getByTestId("toast")
          .filter({ hasText: need("E2E_MEMBER_EMAIL") })
          .last(),
      );
      const row = page
        .getByTestId("invitations-table")
        .getByRole("row")
        .filter({ hasText: need("E2E_MEMBER_EMAIL") });
      await expect(row).toContainText(ROLE);
      await expect(row).toContainText(data.environment_name);
      await check(page, "team-invited");
    });

    await test.step("the team screens fit every width in both themes and read Turkish", async () => {
      await sweep(page, context, baseURL, [
        { name: "team-members", path: "/app/team", title: "team.title" },
        { name: "team-roles", path: "/app/team?tab=roles", title: "team.title" },
      ]);
    });
    expect(seen.problems).toEqual([]);
  },
);

test(
  "the invited member sees only the scoped environment, no write control outside the role and a refused write",
  { tag: "@team-member" },
  async ({ page, context, baseURL, browser }) => {
    const seen = watch(page);
    const data = seed();
    const email = need("E2E_MEMBER_EMAIL");
    const password = need("E2E_MEMBER_PASSWORD");
    const words = turkish();
    await prefer(context, baseURL, { theme: "dark", lang: "en" });
    await page.setViewportSize({ width: 1024, height: 900 });

    seen.expected.push(/\/api\/v1\/auth\/session$/);
    await test.step("the member registers through the invitation link", async () => {
      await page.goto(`/accept-invitation?token=${encodeURIComponent(need("E2E_INVITE_TOKEN"))}`);
      await expect(page.getByTestId("invite-role-name")).toHaveText(ROLE);
      await expect(page.getByTestId("invite-scope-name")).toHaveText(data.environment_name);
      await page.getByTestId("invite-name").fill("Scoped Member");
      await page.getByTestId("invite-password").fill(password);
      await page.getByTestId("invite-register-submit").click();
      await expect(page.getByTestId("invite-done")).toBeVisible();
      await shot(page, "team-member-registered");
      await signIn(page, email, password, "/app/events");
      await settled(page);
      await expect(page.getByTestId("user-role")).toHaveText(ROLE);
    });

    await test.step("only the scoped environment's sites and events are visible", async () => {
      const switcher = page.getByTestId("environment-switcher");
      await expect(switcher.locator("option")).toHaveText([/.+/, data.environment_name]);
      await expect(switcher).not.toContainText(data.other_environment_name);
      await expect(page.getByTestId("events-table")).toBeVisible();
      for (const path of [
        `/api/v1/orgs/${data.org_id}/sites/${data.other_site_id}`,
        `/api/v1/orgs/${data.org_id}/environments/${data.other_environment_id}/sites`,
      ]) {
        const answer = await page.request.get(path);
        expect(answer.status(), path).toBe(404);
      }
      const events = (await (
        await page.request.get(`/api/v1/orgs/${data.org_id}/events?limit=200`)
      ).json()) as {
        items: { environment_id: string }[];
      };
      expect(events.items.length).toBeGreaterThanOrEqual(data.refused);
      expect(events.items.every((item) => item.environment_id === data.environment_id)).toBe(true);
      await check(page, "team-member-events");
    });

    await test.step("write controls the role lacks are not offered", async () => {
      await page.goto("/app/team");
      await settled(page);
      await expect(page.getByTestId("invite-forbidden")).toBeVisible();
      await expect(page.getByTestId("member-edit")).toHaveCount(0);
      await expect(page.getByTestId("member-remove")).toHaveCount(0);
      await page.getByTestId("tab-roles").click();
      await expect(page.getByTestId("roles-readonly")).toBeVisible();
      await expect(page.getByTestId("role-create")).toHaveCount(0);
      await check(page, "team-member-roles");
      await page.goto("/app/waf-actions");
      await settled(page);
      await expect(page.getByTestId("action-revoke")).toHaveCount(0);
      await check(page, "team-member-actions");
    });

    await test.step("a write the role no longer allows is refused with the translated message", async () => {
      await prefer(context, baseURL, { theme: "dark", lang: "tr" });
      await page.goto("/app/events");
      await settled(page);
      const exporter = page.getByTestId("events-export");
      await expect(exporter).toBeVisible();
      const owner = await browser.newContext({ baseURL, ignoreHTTPSErrors: true });
      const ownerPage = await owner.newPage();
      await signIn(ownerPage, need("E2E_EMAIL"), need("E2E_PASSWORD"), "/app/team?tab=roles");
      await editRole(ownerPage, { "event.export": false });
      await owner.close();
      seen.expected.push(/\/exports$/);
      await exporter.click();
      await expect(page.getByTestId("export-error")).toContainText(words["error.PERMISSION_DENIED"] ?? "");
      await shot(page, "team-member-refused");
      await page.reload();
      await settled(page);
      await expect(page.getByTestId("events-export")).toHaveCount(0);
    });
    expect(seen.problems).toEqual([]);
  },
);

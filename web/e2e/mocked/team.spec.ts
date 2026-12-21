import { readFileSync } from "node:fs";
import { ORG } from "./backend";
import { expect, expectAccessible, tabTo, test as base } from "./fixtures";
import { THEMES, WIDTHS, Workspace, clipped, overflow, settled, useTheme } from "./sample";
import { TEAM_ENVIRONMENT, TeamMock } from "./team";

const english = JSON.parse(readFileSync("locales/en.json", "utf8")) as Record<string, string>;
const turkish = JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;

const test = base.extend<{ team: TeamMock }>({
  team: [
    async ({ context, backend }, provide) => {
      const workspace = new Workspace();
      await workspace.install(context);
      const team = new TeamMock();
      await team.install(context);
      await backend.signIn();
      await provide(team);
    },
    { auto: true },
  ],
});

function custom(permissions: string[], role = "custom") {
  return {
    organization_id: ORG,
    slug: "example",
    name: "Example Inc.",
    role,
    role_name: "Incident reader",
    custom_role_id: "role-1",
    environment_id: null,
    permissions,
  };
}

test("an owner builds a custom role in the role editor and invites a member with it limited to one environment", async ({
  page,
  team,
}) => {
  await page.goto("/app/team?tab=roles");
  await settled(page);
  await expect(page.getByTestId("roles-empty")).toBeVisible();
  await expect(page.getByTestId("permission-catalogue")).toContainText(
    english["roles.permission.event.export"] ?? "",
  );
  await page.getByTestId("role-create").click();
  const editor = page.getByTestId("role-editor");
  await editor.getByTestId("role-save").click();
  await expect(editor).toContainText(english["roles.problemName"] ?? "");
  await expect(editor).toContainText(english["roles.problemPermissions"] ?? "");
  expect(team.find("POST", /^roles$/)).toHaveLength(0);
  await editor.getByTestId("role-name").fill("Incident reader");
  await editor.getByTestId("role-description").fill("Night shift");
  await editor.getByTestId("role-permission-restriction.read").check();
  await editor.getByTestId("role-permission-event.read").check();
  await expect(editor.getByTestId("role-permission-org.delete")).toBeEnabled();
  await editor.getByTestId("role-save").click();
  await expect(page.getByTestId("toast")).toContainText("Incident reader");
  expect(team.find("POST", /^roles$/)[0]?.body).toEqual({
    name: "Incident reader",
    description: "Night shift",
    permissions: ["event.read", "restriction.read"],
  });
  await expect(page.getByTestId("roles-table")).toContainText("restriction.read");

  await page.getByTestId("role-edit").click();
  await editor.getByTestId("role-permission-event.export").check();
  await editor.getByTestId("role-save").click();
  await expect(page.getByTestId("toast").last()).toContainText("Incident reader");
  expect(team.find("PATCH", /^roles\/role-1$/)[0]?.body).toEqual({
    permissions: ["event.read", "event.export", "restriction.read"],
  });

  await page.getByTestId("tab-members").click();
  await expect(page).toHaveURL(/\/app\/team$/);
  await page.getByTestId("invite-email").fill("reader@example.com");
  await page.getByTestId("invite-role").selectOption("custom:role-1");
  await page.getByTestId("invite-scope").selectOption(TEAM_ENVIRONMENT);
  await page.getByTestId("invite-submit").click();
  await expect(page.getByTestId("toast").last()).toContainText("reader@example.com");
  expect(team.find("POST", /^invitations$/)[0]?.body).toEqual({
    email: "reader@example.com",
    role_id: "role-1",
    environment_id: TEAM_ENVIRONMENT,
  });
  const invitations = page.getByTestId("invitations-table");
  await expect(invitations).toContainText("Incident reader");
  await expect(invitations).toContainText("production");

  await page.getByTestId("tab-roles").click();
  await page.getByTestId("role-delete").click();
  await page.getByTestId("role-delete-confirm").click();
  await expect(page.getByTestId("roles-error")).toHaveAttribute("data-code", "ROLE_IN_USE");
  await expect(page.getByTestId("roles-error")).toContainText(english["team.error.ROLE_IN_USE"] ?? "");
});

test("changing a member's role and environment is confirmed and sends only the change", async ({
  page,
  team,
}) => {
  const role = team.role("Incident reader", ["event.read", "restriction.read"]);
  await page.goto("/app/team");
  await settled(page);
  const rows = page.getByTestId("members-table").getByRole("row");
  const analyst = rows.filter({ hasText: "analyst@example.com" });
  await expect(rows.filter({ hasText: "operator@example.com" }).getByTestId("member-edit")).toBeDisabled();
  await analyst.getByTestId("member-edit").click();
  const dialog = page.getByTestId("member-access-dialog");
  await expect(dialog.getByTestId("access-save")).toBeDisabled();
  await dialog.getByTestId("access-role").selectOption(`custom:${role.id}`);
  await dialog.getByTestId("access-scope").selectOption(TEAM_ENVIRONMENT);
  await expect(dialog.getByTestId("access-summary")).toContainText("Security analyst");
  await expect(dialog.getByTestId("access-summary")).toContainText("Incident reader");
  await dialog.getByTestId("access-save").click();
  await expect(page.getByTestId("toast")).toContainText("Sam Analyst");
  expect(team.find("PATCH", /^members\/u2$/)[0]?.body).toEqual({
    role_id: role.id,
    environment_id: TEAM_ENVIRONMENT,
  });
  await expect(analyst.getByTestId("member-role")).toHaveText("Incident reader");
  await expect(analyst.getByTestId("member-scope")).toHaveText("production");

  team.refusal = { pattern: /^PATCH members\/u2$/, status: 403, code: "PERMISSION_ESCALATION" };
  await analyst.getByTestId("member-edit").click();
  await dialog.getByTestId("access-scope").selectOption("");
  await dialog.getByTestId("access-save").click();
  await expect(dialog.getByTestId("access-error")).toContainText(
    english["team.error.PERMISSION_ESCALATION"] ?? "",
  );
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
});

test("a custom role gates write controls by the server permission list, not by the role name", async ({
  page,
  backend,
  team,
}) => {
  team.role("Incident reader", ["event.read", "restriction.read"]);
  backend.memberships = [custom(["org.read", "member.read", "event.read", "restriction.read"])];
  await page.goto("/app/team");
  await settled(page);
  await expect(page.getByTestId("invite-forbidden")).toBeVisible();
  await expect(page.getByTestId("invite-form")).toHaveCount(0);
  await expect(page.getByTestId("member-edit")).toHaveCount(0);
  await expect(page.getByTestId("member-remove")).toHaveCount(0);
  await page.getByTestId("tab-roles").click();
  await expect(page.getByTestId("roles-readonly")).toBeVisible();
  await expect(page.getByTestId("role-create")).toHaveCount(0);
  await expect(page.getByTestId("role-edit")).toHaveCount(0);
  await expect(page.getByTestId("roles-table")).toContainText("Incident reader");
  expect(team.find("GET", /^invitations$/)).toHaveLength(0);

  backend.memberships = [custom(["org.read", "member.read", "event.read"], "owner")];
  await page.goto("/app/events");
  await settled(page);
  await expect(page.getByTestId("events-export")).toHaveCount(0);
  backend.memberships = [custom(["org.read", "member.read", "event.read", "event.export"])];
  await page.goto("/app/events");
  await settled(page);
  await expect(page.getByTestId("events-export")).toBeVisible();

  backend.memberships = [
    custom(["org.read", "member.read", "member.invite", "member.update", "member.roles", "event.read"]),
  ];
  await page.goto("/app/team");
  await settled(page);
  const role = page.getByTestId("invite-role");
  await expect(role.locator("option[value='read_only']")).toBeDisabled();
  await expect(role.locator("option[value='owner']")).toHaveCount(0);
  await expect(role.locator("option[value='custom:role-1']")).toBeDisabled();
  await page.getByTestId("tab-roles").click();
  await page.getByTestId("role-create").click();
  await expect(page.getByTestId("role-permission-event.read")).toBeEnabled();
  await expect(page.getByTestId("role-permission-policy.write")).toBeDisabled();
  await expect(page.getByTestId("role-permission-org.delete")).toBeDisabled();
});

test("a member without access to the team sees the forbidden state", async ({ page, team }) => {
  team.forbidden = true;
  await page.goto("/app/team");
  await settled(page);
  await expect(page.getByTestId("forbidden").first()).toBeVisible();
  await page.getByTestId("tab-roles").click();
  await expect(page.getByTestId("forbidden").first()).toBeVisible();
  await expectAccessible(page);
});

test("a member whose role cannot read the team sees the forbidden state without a request", async ({
  page,
  backend,
  team,
}) => {
  backend.memberships = [custom(["org.read", "event.read"])];
  await page.goto("/app/team");
  await settled(page);
  await expect(page.getByTestId("forbidden")).toBeVisible();
  await page.getByTestId("tab-roles").click();
  await expect(page.getByTestId("forbidden")).toBeVisible();
  expect(team.calls).toEqual([]);
  await expectAccessible(page);
});

test("the team screen works with the keyboard alone", async ({ page, team }) => {
  team.role("Incident reader", ["event.read"]);
  await page.goto("/app/team");
  await settled(page);
  await tabTo(page, page.getByTestId("tab-members"));
  await page.keyboard.press("ArrowRight");
  await expect(page.getByTestId("tab-roles")).toBeFocused();
  await expect(page).toHaveURL(/tab=roles$/);
  await tabTo(page, page.getByTestId("role-create"));
  await page.keyboard.press("Enter");
  const editor = page.getByTestId("role-editor");
  await expect(editor.getByTestId("role-name")).toBeFocused();
  await page.keyboard.type("Keyboard role");
  await tabTo(page, editor.getByTestId("role-permission-event.read"));
  await page.keyboard.press("Space");
  await tabTo(page, editor.getByTestId("role-save"));
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("toast")).toContainText("Keyboard role");
  expect(team.find("POST", /^roles$/)[0]?.body).toEqual({
    name: "Keyboard role",
    description: "",
    permissions: ["event.read"],
  });
  await page.keyboard.press("Escape");
});

for (const theme of THEMES) {
  test(`the team screens in the ${theme} theme fit every width and pass the accessibility audit`, async ({
    page,
    context,
    baseURL,
    team,
  }) => {
    test.setTimeout(120_000);
    team.role(
      "Incident reader with a long descriptive name",
      ["event.read", "restriction.read", "policy.read"],
      "Night shift",
    );
    team.invitations.push({
      id: "inv-x",
      email: "reader@example.com",
      role: "custom",
      custom_role_id: "role-1",
      custom_role_name: "Incident reader with a long descriptive name",
      environment_id: TEAM_ENVIRONMENT,
      environment_name: "production",
      invited_by: "u1",
      created_at: "2026-12-18T09:00:00Z",
      expires_at: "2026-12-25T09:00:00Z",
    });
    await useTheme(context, baseURL, theme);
    for (const width of WIDTHS) {
      await page.setViewportSize({ width, height: 900 });
      for (const path of ["/app/team", "/app/team?tab=roles"]) {
        await page.goto(path);
        await settled(page);
        await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
        expect(await overflow(page), `${path} at ${width}`).toBeLessThanOrEqual(1);
        expect(await clipped(page), `${path} at ${width}`).toEqual([]);
        await expectAccessible(page);
      }
      await page.getByTestId("role-create").click();
      await expect(page.getByTestId("role-editor")).toBeVisible();
      expect(await overflow(page), `editor at ${width}`).toBeLessThanOrEqual(1);
      await expectAccessible(page);
      await page.keyboard.press("Escape");
      await page.goto("/app/team");
      await settled(page);
      await page
        .getByTestId("members-table")
        .getByRole("row")
        .filter({ hasText: "analyst@example.com" })
        .getByTestId("member-edit")
        .click();
      await expect(page.getByTestId("member-access-dialog")).toBeVisible();
      expect(await overflow(page), `access dialog at ${width}`).toBeLessThanOrEqual(1);
      await expectAccessible(page);
      await page.keyboard.press("Escape");
    }
  });
}

test("the team screens read their labels from the Turkish locale file", async ({
  page,
  context,
  baseURL,
}) => {
  await context.addCookies([{ name: "waf_lang", value: "tr", url: baseURL ?? "" }]);
  await page.goto("/app/team?tab=roles");
  await settled(page);
  await expect(page.locator("html")).toHaveAttribute("lang", "tr");
  await expect(page.getByTestId("tab-roles")).toHaveText(turkish["team.tab.roles"] ?? "");
  await expect(page.getByTestId("permission-restriction.network_wide")).toContainText(
    turkish["roles.permission.restriction.network_wide"] ?? "",
  );
  await expect(page.getByTestId("roles-empty")).toContainText(turkish["roles.customEmpty"] ?? "");
  await page.getByTestId("tab-members").click();
  await expect(page.getByTestId("invite-scope")).toContainText(turkish["team.scopeAll"] ?? "");
  await expect(page.getByRole("table", { name: turkish["team.members"] })).toContainText(
    turkish["role.security_analyst"] ?? "",
  );
});

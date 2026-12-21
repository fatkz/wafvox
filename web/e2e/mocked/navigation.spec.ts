import type { Page } from "@playwright/test";
import { FIREWALLS, RESTRICTIONS, expect, test as base } from "./fixtures";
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

async function backTo(page: Page, label: string, parent: string) {
  const link = page.getByTestId("back-link");
  await expect(link).toHaveCount(1);
  await expect(link).toBeVisible();
  await expect(link).toHaveText(label);
  await expect(link).toHaveAccessibleName(label);
  await link.click();
  await expect(page).toHaveURL(new RegExp(`${parent.replace(/[/]/g, "[/]")}$`));
}

test("panel child pages lead back to their parent", async ({ page, backend }) => {
  const connector = backend.seedConnector("cf-main");
  const restriction = backend.seedRestriction("active");
  const cases: [string, string, string][] = [
    [`${FIREWALLS}/new`, "Back to firewalls", FIREWALLS],
    [`${FIREWALLS}/${connector.id}`, "Back to firewalls", FIREWALLS],
    [`${FIREWALLS}/${connector.id}/edit`, "Back to firewalls", FIREWALLS],
    [`${RESTRICTIONS}/new`, "Back to restrictions", RESTRICTIONS],
    [`${RESTRICTIONS}/${restriction}`, "Back to restrictions", RESTRICTIONS],
  ];
  for (const [child, label, parent] of cases) {
    await page.goto(child);
    await backTo(page, label, parent);
  }
});

test("the recommendations page leads back to the AI screen", async ({ page }) => {
  await page.goto("/app/ai/recommendations");
  await settled(page);
  await backTo(page, "Back to AI review", "/app/ai");
});

test("the connection wizard steps back and keeps the chosen provider", async ({ page, backend }) => {
  backend.missingOnce = false;
  backend.fresh = true;
  await page.goto(`${FIREWALLS}/new`);
  await page.getByTestId("provider-aws_waf").check();
  await page.getByTestId("wizard-next").click();
  await expect(page.getByTestId("wizard")).toHaveAttribute("data-step", "credential");
  await page.getByTestId("wizard-back").click();
  await expect(page.getByTestId("wizard")).not.toHaveAttribute("data-step", "credential");
  await expect(page.getByTestId("provider-aws_waf")).toBeChecked();
});

test("the restriction preview goes back to the form with values kept", async ({ page, backend }) => {
  backend.seedConnector("cf-main");
  await page.goto(`${RESTRICTIONS}/new`);
  await page.getByTestId("restriction-address").fill("203.0.113.7");
  await page.getByTestId("restriction-route").fill("login");
  await page.getByTestId("restriction-reason").fill("Credential stuffing from one address");
  await page.getByTestId("target-option").first().check();
  await page.getByTestId("preview-submit").click();
  await page.getByTestId("preview-back").click();
  await expect(page.getByTestId("restriction-address")).toHaveValue("203.0.113.7");
  await expect(page.getByTestId("restriction-route")).toHaveValue("login");
  await expect(page.getByTestId("restriction-reason")).toHaveValue("Credential stuffing from one address");
});

test("every setup step after the first offers the previous step", async ({ page }) => {
  await page.goto("/app/onboarding");
  await settled(page);
  await expect(page.getByTestId("step-previous-site")).toHaveCount(0);
  for (const [step, previous] of [
    ["agent", "site"],
    ["connection", "agent"],
    ["endpoint", "connection"],
    ["sample", "endpoint"],
  ]) {
    const opener = page.getByTestId(`step-open-${step}`);
    if ((await opener.count()) > 0) {
      await opener.click();
    }
    await page.getByTestId(`step-previous-${step}`).click();
    await expect(page.getByTestId(`step-open-${previous}`)).toHaveCount(0);
    await expect(page.getByTestId(`step-previous-${step}`)).toHaveCount(0);
  }
});

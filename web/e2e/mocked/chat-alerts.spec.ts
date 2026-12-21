import { expect, expectAccessible, test as base } from "./fixtures";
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

test("a Slack channel is added without a secret, shown masked, tested and logged under its own channel", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/alerts?tab=webhooks");
  await settled(page);
  const form = page.getByTestId("webhook-create");
  await page.getByTestId("webhook-kind").selectOption("slack");
  await expect(form).toContainText("https://hooks.slack.com/services/");
  await page.getByTestId("webhook-url").fill("https://hooks.slack.com/services/T000/B000/TOPSECRETPART");
  await expectAccessible(page);
  await page.getByTestId("webhook-create-submit").click();
  const table = page.getByTestId("webhooks-table");
  await expect(table).toContainText("https://hooks.slack.com/***");
  expect(workspace.find("POST", /^alert-webhooks$/)[0]?.body).toEqual({
    url: "https://hooks.slack.com/services/T000/B000/TOPSECRETPART",
    kind: "slack",
  });
  await expect(page.getByTestId("secret-dialog")).toBeHidden();
  await expect(page.getByTestId("secret-value")).toHaveCount(0);
  await expect(page.getByTestId("webhook-kind-cell")).toHaveText(["Slack"]);
  expect(await page.content()).not.toContain("TOPSECRETPART");
  await expect(page.getByTestId("webhook-rotate")).toHaveCount(0);
  await expect(page.getByTestId("webhook-url")).toHaveValue("");

  await page.getByTestId("webhook-test").click();
  await expect(page.getByTestId("webhook-test-result")).toContainText("delivered");
  await expect(table).toContainText("2xx");
  await page.getByTestId("tab-deliveries").click();
  await page.getByTestId("deliveries-channel").selectOption("slack");
  await expect(page).toHaveURL(/channel=slack/);
  const log = page.getByTestId("deliveries-table");
  await expect(log).toContainText("Slack");
  await expect(log).toContainText("Delivered");
  await page.getByTestId("deliveries-channel").selectOption("teams");
  await expect(page.getByTestId("deliveries-empty")).toBeVisible();
});

test("a Teams address of another provider is refused with a readable reason, and a signed webhook keeps its secret", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/alerts?tab=webhooks");
  await settled(page);
  await page.getByTestId("webhook-kind").selectOption("teams");
  await expect(page.getByTestId("webhook-create")).toContainText("Power Automate");
  workspace.refusal = { pattern: /^POST alert-webhooks$/, status: 400, code: "WEBHOOK_PROVIDER_MISMATCH" };
  await page.getByTestId("webhook-url").fill("https://teams.example.net/hook");
  await page.getByTestId("webhook-create-submit").click();
  await expect(page.getByTestId("webhooks-error")).toHaveAttribute("data-code", "WEBHOOK_PROVIDER_MISMATCH");
  await expect(page.getByTestId("webhooks-error")).toContainText("does not belong to the chosen provider");
  await page.getByTestId("webhook-url").fill("http://prod-12.westeurope.logic.azure.com/workflows/x");
  await page.getByTestId("webhook-create-submit").click();
  await expect(page.getByTestId("webhook-create").getByRole("alert")).toHaveText("Use an https address.");

  workspace.refusal = null;
  await page.getByTestId("webhook-url").fill("https://prod-12.westeurope.logic.azure.com/workflows/abc");
  await page.getByTestId("webhook-create-submit").click();
  await expect(page.getByTestId("webhook-kind-cell")).toHaveText(["Microsoft Teams"]);
  await page.getByTestId("webhook-kind").selectOption("webhook");
  await page.getByTestId("webhook-url").fill("https://receiver.example.com/hook");
  await page.getByTestId("webhook-create-submit").click();
  await expect(page.getByTestId("secret-dialog")).toBeVisible();
  await page.getByTestId("secret-stored").click();
  await expect(page.getByTestId("webhook-kind-cell")).toHaveText(["Microsoft Teams", "Webhook"]);
  await expect(page.getByTestId("webhook-rotate")).toHaveCount(1);
  expect(workspace.find("POST", /^alert-webhooks$/).map((call) => call.body)).toEqual([
    { url: "https://teams.example.net/hook", kind: "teams" },
    { url: "https://prod-12.westeurope.logic.azure.com/workflows/abc", kind: "teams" },
    { url: "https://receiver.example.com/hook" },
  ]);
});

test("an alert rule can send to Slack and Teams only", async ({ page, workspace }) => {
  await page.goto("/app/alerts?tab=rules");
  await settled(page);
  await page.getByTestId("rule-edit").first().click();
  const dialog = page.getByTestId("rule-dialog");
  await expect(dialog).toBeVisible();
  for (const channel of ["in_app", "webhook", "email"]) {
    await dialog.getByTestId(`rule-channel-${channel}`).uncheck();
  }
  await dialog.getByTestId("rule-channel-slack").check();
  await dialog.getByTestId("rule-channel-teams").check();
  await expectAccessible(page);
  await dialog.getByTestId("rule-save").click();
  await expect(dialog).toBeHidden();
  expect(workspace.find("PATCH", /^alert-rules\/rul_sample_1$/).at(-1)?.body).toMatchObject({
    channels: ["slack", "teams"],
  });
});

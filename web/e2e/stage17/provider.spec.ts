import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { settled } from "../mocked/sample";
import { check, env, need, prefer, signIn, stepUp, turkish, watch } from "../stage14/support";

const KIND = "openai_compatible";
const ADDRESS = env("E2E_PROVIDER_ADDRESS", "https://aisim/compatible/v1");
const MODEL = env("E2E_PROVIDER_MODEL", "sim-compatible-1");

async function saved(page: Page, password: string, text: string): Promise<void> {
  await stepUp(page, password, page.getByTestId("toast").filter({ hasText: text }).last());
}

async function runTest(page: Page): Promise<void> {
  await page.getByTestId("ai-test").click();
  await expect(page.getByTestId("ai-test")).not.toHaveAttribute("aria-busy", "true");
}

async function setKey(page: Page, password: string, key: string): Promise<void> {
  await page.getByTestId(`ai-key-edit-${KIND}`).click();
  await expect(page.getByTestId("ai-key-input")).toHaveValue("");
  await page.getByTestId("ai-key-input").fill(key);
  await page.getByTestId("ai-key-save").click();
  await saved(page, password, "Provider connection saved.");
  await expect(page.getByTestId("ai-connection-dialog")).toBeHidden();
}

test(
  "the owner sets a custom model endpoint in the panel, replaces and removes its key and tests it",
  { tag: "@provider" },
  async ({ page, context, baseURL }) => {
    const seen = watch(page);
    seen.expected.push(/\/api\/v1\/orgs\/[^/]+\/ai\/(connections\/|test$)/);
    const password = need("E2E_PASSWORD");
    const key = need("E2E_PROVIDER_KEY");
    const wrong = `sk-${"w".repeat(30)}`;
    await prefer(context, baseURL, { theme: "light", lang: "en" });
    await page.setViewportSize({ width: 1440, height: 900 });
    await signIn(page, need("E2E_EMAIL"), password, "/app/ai");
    await settled(page);

    await test.step("the section is on the AI page and starts empty", async () => {
      await expect(page.getByTestId("ai-connection-card")).toContainText("Provider connection");
      await expect(page.getByTestId(`ai-connection-source-${KIND}`)).toHaveText("Not set up");
      await expect(page.getByTestId("ai-connection-address-celeris")).toHaveText(
        "https://inference.celeris.ai",
      );
    });

    await test.step("an internal address is refused with its reason", async () => {
      await page.getByTestId("ai-endpoint-edit").click();
      await page.getByTestId("ai-endpoint-address").fill("https://169.254.169.254/v1");
      await page.getByTestId("ai-endpoint-decision-model").fill(MODEL);
      await page.getByTestId("ai-endpoint-save").click();
      await stepUp(page, password, page.getByTestId("ai-endpoint-error"));
      await expect(page.getByTestId("ai-endpoint-error")).toHaveAttribute(
        "data-code",
        "ENDPOINT_TARGET_FORBIDDEN",
      );
      await expect(page.getByTestId("ai-connection-refusal")).toContainText(
        "Private, internal or unresolvable address refused.",
      );
    });

    await test.step("the endpoint is stored with a key that is never shown again", async () => {
      await page.getByTestId("ai-endpoint-address").fill(ADDRESS);
      await page.getByTestId("ai-endpoint-key").fill(wrong);
      await page.getByTestId("ai-endpoint-save").click();
      await saved(page, password, "Provider connection saved.");
      await expect(page.getByTestId(`ai-connection-address-${KIND}`)).toHaveText(ADDRESS);
      await expect(page.getByTestId(`ai-connection-source-${KIND}`)).toHaveText("Set in panel");
      await expect(page.getByTestId(`ai-connection-key-${KIND}`)).toContainText("Key stored");
      await expect(page.getByTestId(`ai-connection-key-${KIND}`)).toContainText("Last changed");
      expect((await page.content()).includes(wrong)).toBe(false);
      await expect(page.getByRole("main").locator("input[type='password']")).toHaveCount(0);
    });

    await test.step("the endpoint is selected as the provider with every consent", async () => {
      await page.getByTestId("ai-provider").selectOption(KIND);
      if ((await page.getByTestId("ai-external-calls").getAttribute("aria-checked")) !== "true") {
        await page.getByTestId("ai-external-calls").click();
      }
      await page.getByTestId("ai-acknowledge").check();
      await page.getByTestId("ai-privacy").check();
      await page.getByTestId("ai-monthly-cap").fill("1.00");
      if ((await page.getByTestId("ai-traffic-review").getAttribute("aria-checked")) !== "true") {
        await page.getByTestId("ai-traffic-review").click();
      }
      await page.getByTestId("ai-save").click();
      await expect(page.getByTestId("toast").filter({ hasText: "Settings saved." }).last()).toBeVisible();
      await expect(page.getByTestId(`ai-connection-active-${KIND}`)).toBeVisible();
    });

    await test.step("the provider test names a rejected key", async () => {
      await runTest(page);
      await expect(page.getByTestId("ai-test-outcome")).toHaveText("unauthorized");
      await expect(page.getByTestId("ai-test-meaning")).toHaveText("Provider rejected the key.");
    });

    await test.step("the key is replaced and the provider test reaches the simulator", async () => {
      await setKey(page, password, key);
      await runTest(page);
      await expect(page.getByTestId("ai-test-outcome")).toHaveText("ok");
      await expect(page.getByTestId("ai-test-meaning")).toHaveText("Provider answered with a valid score.");
      await expect(page.getByTestId("ai-test-result")).toContainText(MODEL);
      await expect(page.getByTestId("ai-connection")).toHaveText("Ready");
      expect((await page.content()).includes(key)).toBe(false);
      await check(page, "provider-connection");
    });

    await test.step("the section reads in Turkish", async () => {
      const words = turkish();
      await prefer(context, baseURL, { theme: "light", lang: "tr" });
      await page.reload();
      await settled(page);
      await expect(page.getByTestId("ai-connection-card")).toContainText(words["ai.connection.title"] ?? "");
      await expect(page.getByTestId(`ai-connection-key-${KIND}`)).toContainText(
        words["ai.connection.keyStored"] ?? "",
      );
      await prefer(context, baseURL, { theme: "light", lang: "en" });
      await page.reload();
      await settled(page);
    });

    await test.step("the key is removed and the endpoint refuses the call", async () => {
      await page.getByTestId(`ai-key-remove-${KIND}`).click();
      await saved(page, password, "Stored key removed.");
      await expect(page.getByTestId(`ai-connection-key-${KIND}`)).toHaveText("No key stored");
      await runTest(page);
      await expect(page.getByTestId("ai-test-outcome")).toHaveText("unauthorized");
    });

    await test.step("the connection is removed and nothing is called without it", async () => {
      await page.getByTestId("ai-endpoint-remove").click();
      await saved(page, password, "Provider connection removed.");
      await expect(page.getByTestId(`ai-connection-source-${KIND}`)).toHaveText("Not set up");
      await page.getByTestId("ai-test").click();
      await expect(page.getByTestId("ai-test-error")).toHaveAttribute(
        "data-code",
        "PROVIDER_CONNECTION_MISSING",
      );
    });

    await test.step("the organisation returns to the local provider", async () => {
      await page.getByTestId("ai-provider").selectOption("local");
      await page.getByTestId("ai-external-calls").click();
      await page.getByTestId("ai-traffic-review").click();
      await page.getByTestId("ai-save").click();
      await expect(page.getByTestId("toast").filter({ hasText: "Settings saved." }).last()).toBeVisible();
      await expect(page.getByTestId("ai-connection")).toHaveText("Disabled");
    });

    expect(seen.problems).toEqual([]);
  },
);

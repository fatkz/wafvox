import { expect, test } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";

export interface ConnectorSpec {
  provider: string;
  slug: string;
  name: string;
  settings: Record<string, string>;
}

export interface FlowOptions {
  email: string;
  password: string;
  siteId: string;
  address: string;
  routeId: string;
  method: string;
  path: string;
  environment: string;
  connectors: ConnectorSpec[];
  failingSlug: string;
  forbidden: string[];
  waitMs: number;
  beforeApprove: () => Promise<void>;
}

const MASKED = /\[[^\][\s]{2,24}\]$/;
const CREDENTIAL_SHAPES = [
  /Bearer\s+(?!\[)[A-Za-z0-9._~+/=-]{12,}/,
  /Basic\s+(?!\[)[A-Za-z0-9+/=]{12,}/,
  /A[KS]IA[0-9A-Z]{16}/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
];

function escape(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function vaultReferences(connectors: ConnectorSpec[]): Set<string> {
  return new Set(
    connectors.flatMap((item) =>
      Object.entries(item.settings)
        .filter(([key]) => key.endsWith("_ref"))
        .map(([, value]) => value),
    ),
  );
}

export async function expectNoSecrets(
  page: Page,
  options: Pick<FlowOptions, "password" | "forbidden">,
  references: Set<string>,
  where: string,
): Promise<void> {
  const scan = await page.evaluate(() => {
    const fields = [...document.querySelectorAll("input, textarea")]
      .filter((node) => (node as HTMLInputElement).type !== "password")
      .map((node) => (node as HTMLInputElement).value);
    const sensitive =
      /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-amz-security-token|fastly-key|x-signature|signature)$/i;
    const headers = [...document.querySelectorAll("dt")]
      .filter((node) => sensitive.test((node.textContent ?? "").trim()))
      .map((node) => ({
        name: (node.textContent ?? "").trim(),
        value: (node.nextElementSibling?.firstChild?.textContent ?? "").trim(),
      }));
    return { text: [document.body.innerText, ...fields].join("\n"), headers };
  });
  const found = scan.text.match(/agent:\/\/secret\/[a-z0-9_-]*/g) ?? [];
  for (const reference of found) {
    if (reference !== "agent://secret/" && reference !== "agent://secret/name") {
      expect(references.has(reference), `${where}: unexpected vault reference ${reference}`).toBe(true);
    }
  }
  expect(scan.text.includes(options.password), `${where}: the account password must not be on the page`).toBe(
    false,
  );
  for (const value of options.forbidden) {
    expect(scan.text.includes(value), `${where}: a forbidden value must not be on the page`).toBe(false);
  }
  for (const pattern of CREDENTIAL_SHAPES) {
    expect(pattern.test(scan.text), `${where}: text shaped like a credential (${pattern.source})`).toBe(
      false,
    );
  }
  for (const header of scan.headers) {
    expect(MASKED.test(header.value), `${where}: header ${header.name} must be masked`).toBe(true);
  }
}

async function stepUp(page: Page, options: FlowOptions, done: Locator): Promise<void> {
  const dialog = page.getByRole("dialog", { name: "Confirm identity again" });
  await expect(done.or(dialog).first()).toBeVisible({ timeout: 60_000 });
  if (await dialog.isVisible()) {
    await dialog.getByLabel("Password", { exact: true }).fill(options.password);
    await dialog.getByRole("button", { name: "Verify and continue" }).click();
    await expect(dialog).toBeHidden();
  }
  await expect(done).toBeVisible({ timeout: 60_000 });
}

export async function runIntegrationFlow(page: Page, options: FlowOptions): Promise<void> {
  const wanted = options.connectors;
  const failing = options.failingSlug;
  if (failing !== "") {
    expect(
      wanted.map((item) => item.slug),
      "E2E_PARTIAL must name one of the connectors",
    ).toContain(failing);
  }
  const references = vaultReferences(wanted);
  const navigation = page.getByRole("navigation", { name: "Main navigation" });
  const next = page.getByRole("button", { name: "Continue", exact: true });
  const site = page.getByRole("combobox", { name: "Site", exact: true });
  const field = (name: string) => page.getByRole("textbox", { name, exact: true });

  await test.step("sign in", async () => {
    await page.goto("/login");
    await field("Email").fill(options.email);
    await page.getByLabel("Password", { exact: true }).fill(options.password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(navigation).toBeVisible();
  });

  for (const connector of wanted) {
    await test.step(`add connection ${connector.slug}`, async () => {
      await navigation.getByRole("link", { name: "Firewalls", exact: true }).click();
      await site.selectOption(options.siteId);
      await page.getByRole("link", { name: "Add connection", exact: true }).click();

      await page.getByRole("radio", { name: new RegExp(`(^|\\s)${escape(connector.provider)}$`) }).check();
      await next.click();

      await expect(page.getByRole("heading", { name: /: Credential reference$/ })).toBeVisible();
      await expect(page.getByText("Credentials stay outside the panel")).toBeVisible();
      for (const [key, value] of Object.entries(connector.settings)) {
        if (key.endsWith("_ref")) {
          await field(key).fill(value);
        }
      }
      await expectNoSecrets(page, options, references, `${connector.slug} credential reference`);
      await next.click();

      await expect(page.getByRole("heading", { name: /: Resource settings$/ })).toBeVisible();
      await field("Connection name").fill(connector.name);
      await field("Short name").fill(connector.slug);
      for (const [key, value] of Object.entries(connector.settings)) {
        if (!key.endsWith("_ref")) {
          await field(key).fill(value);
        }
      }
      await page.getByRole("radio", { name: /^Live \(live\)/ }).check();
      await next.click();

      await expect(page.getByRole("heading", { name: /: Scope$/ })).toBeVisible();
      if (options.environment !== "") {
        await field("Environment").fill(options.environment);
      }
      await page.getByRole("combobox", { name: "Method", exact: true }).selectOption(options.method);
      await field("Route path").fill(options.path);
      await next.click();

      await expect(page.getByRole("heading", { name: /: Test$/ })).toBeVisible();
      await page.getByRole("button", { name: "Save and test", exact: true }).click();
      const result = page.getByRole("group", { name: /^Test result for version \d+$/ });
      await expect(result).toBeVisible({ timeout: 60_000 });
      await expect(result).toContainText("Tested");
      await expect(
        result.getByRole("list", { name: "Granted permissions", exact: true }).getByRole("listitem").first(),
      ).toBeVisible();
      await expect(result.getByRole("list", { name: "Missing permissions", exact: true })).toHaveCount(0);
      await expect(result.getByRole("region", { name: "Scope result", exact: true })).toContainText(
        /Scope proven|Scope not proven/,
      );
      await expectNoSecrets(page, options, references, `${connector.slug} test`);
      await next.click();

      await expect(page.getByRole("heading", { name: /: Preview and confirm$/ })).toBeVisible();
      await expect(page.getByRole("table", { name: "Change preview", exact: true })).toBeVisible();
      await expectNoSecrets(page, options, references, `${connector.slug} review`);
      await page.getByRole("checkbox", { name: /^I reviewed the changes/ }).check();
      await page.getByRole("button", { name: "Go to activation", exact: true }).click();

      await expect(page.getByRole("heading", { name: /: Activation$/ })).toBeVisible();
      const acknowledge = page.getByRole("checkbox", {
        name: /^I understand this connection affects the whole network/,
      });
      if (await acknowledge.isVisible()) {
        await acknowledge.check();
      }
      await page.getByRole("button", { name: /^Activate version \d+$/ }).click();
      await stepUp(page, options, page.getByRole("status").filter({ hasText: "Connection is active" }));
      await page.getByRole("link", { name: "Back to connections", exact: true }).click();
      const card = page
        .getByRole("listitem")
        .filter({ has: page.getByRole("link", { name: connector.name, exact: true }) });
      await expect(card).toContainText("Active");
      await expect(card).toContainText("Live (live)");
      await expectNoSecrets(page, options, references, `${connector.slug} list`);
    });
  }

  await test.step("preview the restriction", async () => {
    await navigation.getByRole("link", { name: "Restrictions", exact: true }).click();
    await site.selectOption(options.siteId);
    await page.getByRole("link", { name: "New restriction", exact: true }).click();
    await field("IP address").fill(options.address);
    await field("Route id").fill(options.routeId);
    if (options.environment !== "") {
      await field("Environment").fill(options.environment);
    }
    await page.getByRole("combobox", { name: "Method", exact: true }).selectOption(options.method);
    await field("Route path").fill(options.path);
    await field("Reason").fill("End-to-end acceptance check");
    for (const connector of wanted) {
      await page.getByRole("checkbox", { name: new RegExp(`^${escape(connector.name)}(\\s|$)`) }).check();
    }
    await page.getByRole("button", { name: "Preview", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Preview", exact: true })).toBeVisible({
      timeout: 60_000,
    });
    for (const connector of wanted) {
      const target = page.getByRole("group", { name: connector.slug, exact: true });
      await expect(target).toContainText(/(^|[^a-z ])Applicable/);
      await expect(
        target
          .getByRole("list", { name: "Request steps (masked)", exact: true })
          .getByRole("listitem")
          .first(),
      ).toBeVisible();
      await expect(
        target.getByRole("list", { name: "Rollback plan", exact: true }).getByRole("listitem").first(),
      ).toBeVisible();
    }
    await expectNoSecrets(page, options, references, "restriction preview");
  });

  await test.step("hook before approval", async () => {
    await options.beforeApprove();
  });

  await test.step("approve", async () => {
    const confirm = page.getByRole("checkbox", { name: /is restricted network wide on these targets/ });
    if (await confirm.isVisible()) {
      await confirm.check();
    }
    await page.getByRole("button", { name: "Approve and apply", exact: true }).click();
    await stepUp(
      page,
      options,
      page.getByRole("heading", { name: `Restriction: ${options.address}`, exact: true }),
    );
  });

  await test.step("see the result per target", async () => {
    for (const connector of wanted) {
      const target = page.getByRole("group", { name: connector.slug, exact: true });
      await expect(target).toContainText(connector.slug === failing ? "Failed" : "Confirmed", {
        timeout: options.waitMs,
      });
    }
    const summary = page.getByRole("list", { name: "Target summary", exact: true });
    if (failing !== "") {
      await expect(page.getByRole("status").filter({ hasText: "Partial success" })).toBeVisible({
        timeout: options.waitMs,
      });
      await expect(summary).toContainText(/Failed [1-9]/);
    }
    await expect(summary).toContainText(new RegExp("Confirmed [1-9]\\d* /"));
    await expectNoSecrets(page, options, references, "restriction detail");
  });

  await test.step("revoke", async () => {
    await page.getByRole("button", { name: "Revoke", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "Revoke restriction?" });
    await dialog.getByRole("textbox", { name: "Reason", exact: true }).fill("End-to-end check finished");
    await dialog.getByRole("button", { name: "Revoke", exact: true }).click();
    await expect(dialog).toBeHidden({ timeout: 60_000 });
    await expect(page.getByRole("status", { name: "Restriction state", exact: true })).toHaveText("Revoked", {
      timeout: options.waitMs,
    });
    await expect(page.getByRole("button", { name: "Revoke", exact: true })).toBeDisabled();
    await expectNoSecrets(page, options, references, "after revoke");
  });
}

import { expect, request as playwrightRequest, test } from "@playwright/test";
import { runIntegrationFlow } from "../flow";
import type { ConnectorSpec } from "../flow";

const env = (name: string, fallback = ""): string => process.env[name] ?? fallback;

function connectors(): ConnectorSpec[] {
  const parsed: unknown = JSON.parse(env("E2E_CONNECTORS", "[]"));
  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw new Error("E2E_CONNECTORS must be a JSON array with at least one connector");
  }
  return parsed.map((raw) => {
    const item = raw as Partial<ConnectorSpec>;
    if (
      !item.provider ||
      !item.slug ||
      !item.name ||
      typeof item.settings !== "object" ||
      item.settings === null
    ) {
      throw new Error("every E2E_CONNECTORS item needs provider, slug, name and settings");
    }
    return {
      provider: item.provider,
      slug: item.slug,
      name: item.name,
      settings: Object.fromEntries(Object.entries(item.settings).map(([key, value]) => [key, String(value)])),
    };
  });
}

function partialSlug(): string {
  const raw = env("E2E_PARTIAL");
  if (raw === "") {
    return "";
  }
  const parsed = JSON.parse(raw) as { slug?: string };
  if (!parsed.slug) {
    throw new Error("E2E_PARTIAL must have the form {slug}");
  }
  return parsed.slug;
}

function forbidden(): string[] {
  const parsed: unknown = JSON.parse(env("E2E_FORBIDDEN", "[]"));
  return Array.isArray(parsed) ? parsed.map(String).filter((value) => value !== "") : [];
}

async function beforeApprove(): Promise<void> {
  const url = env("E2E_BEFORE_APPROVE_URL");
  if (url === "") {
    return;
  }
  const client = await playwrightRequest.newContext({ ignoreHTTPSErrors: true });
  const response = await client.post(url);
  const status = response.status();
  await client.dispose();
  expect(status >= 200 && status < 300, `E2E_BEFORE_APPROVE_URL answered ${status}`).toBe(true);
}

test.skip(env("E2E_BASE_URL") === "", "E2E_BASE_URL is not set");

test("real stack: connect, test, activate, restrict, see the partial result and revoke", async ({ page }) => {
  const required = [
    "E2E_EMAIL",
    "E2E_PASSWORD",
    "E2E_SITE_ID",
    "E2E_ADDRESS",
    "E2E_ROUTE_ID",
    "E2E_CONNECTORS",
  ];
  for (const name of required) {
    expect(env(name), `${name} must be set`).not.toBe("");
  }
  await runIntegrationFlow(page, {
    email: env("E2E_EMAIL"),
    password: env("E2E_PASSWORD"),
    siteId: env("E2E_SITE_ID"),
    address: env("E2E_ADDRESS"),
    routeId: env("E2E_ROUTE_ID"),
    method: env("E2E_METHOD", "POST"),
    path: env("E2E_PATH", "/"),
    environment: env("E2E_ENVIRONMENT"),
    connectors: connectors(),
    failingSlug: partialSlug(),
    forbidden: forbidden(),
    waitMs: Number(env("E2E_WAIT_MS", "180000")),
    beforeApprove,
  });
});

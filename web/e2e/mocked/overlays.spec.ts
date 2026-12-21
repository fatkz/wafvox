import { writeFileSync } from "node:fs";
import { join } from "node:path";
import type { BrowserContext, Page } from "@playwright/test";
import { SETUP_CODE } from "./backend";
import { FIREWALLS, RESTRICTIONS, expect, test as base } from "./fixtures";
import { LOOK, tour } from "./overlays";
import type { Variant } from "./overlays";
import { ALIAS, Workspace, useTheme } from "./sample";
import { TeamMock } from "./team";

const VARIANTS: Variant[] =
  LOOK === ""
    ? [
        { width: 1440, theme: "light", deep: false },
        { width: 390, theme: "light", deep: true },
        { width: 1440, theme: "light", deep: true, lang: "tr" },
      ]
    : [
        { width: 1440, theme: "light", deep: true },
        { width: 390, theme: "dark", deep: true },
        { width: 1440, theme: "dark", deep: false },
        { width: 390, theme: "light", deep: false },
        { width: 1440, theme: "light", deep: true, lang: "tr" },
        { width: 390, theme: "light", deep: true, lang: "tr" },
      ];

const WORKSPACE = [
  "/app/onboarding",
  "/app/overview",
  "/app/endpoints",
  "/app/endpoints?view=versions",
  "/app/endpoints?view=try",
  "/app/events",
  "/app/events?event=104",
  "/app/sessions",
  `/app/sessions?session=${ALIAS}`,
  "/app/waf-actions",
  "/app/integrations",
  "/app/ai",
  "/app/ai/recommendations",
  "/app/ai/recommendations?rec=rec_sample_1",
  "/app/analytics",
  "/app/settings",
  "/app/settings?tab=audit",
  "/app/settings?tab=alerts",
  "/app/settings?tab=retention",
  "/app/settings?tab=support",
  "/app/alerts",
  "/app/alerts?tab=rules",
  "/app/alerts?tab=webhooks",
  "/app/alerts?tab=deliveries",
  "/app/usage",
  "/app/usage?view=routes",
  "/app/usage?view=gaps",
  "/app/usage?view=reconcile",
  "/app/team",
  "/app/team?tab=roles",
  FIREWALLS,
  `${FIREWALLS}/new`,
  RESTRICTIONS,
  `${RESTRICTIONS}/new`,
] as const;

const PUBLIC = [
  "/",
  "/docs",
  "/docs/api",
  "/docs/integrations/nginx",
  "/docs/integrations/apache",
  "/open-source",
  "/login",
  "/signup",
  "/reset-password",
  "/reset-password?token=rst_fresh_link",
  "/accept-invitation?token=inv_sample_link",
  "/setup",
  `/setup?token=${SETUP_CODE}`,
] as const;

const SHELL = new Set<string>(["/app/overview", FIREWALLS, "/", "/docs"]);

const test = base.extend<{ workspace: Workspace }>({
  workspace: [
    async ({ context, backend }, provide) => {
      const workspace = new Workspace();
      await workspace.install(context);
      const team = new TeamMock();
      await team.install(context);
      backend.seedConnector("cf-main");
      backend.seedRestriction("partial");
      await provide(workspace);
    },
    { auto: true },
  ],
  problems: async ({ page }, provide) => {
    void page;
    await provide([]);
  },
});

async function ready(page: Page): Promise<void> {
  await page
    .locator("h1")
    .first()
    .waitFor({ timeout: 15_000 })
    .catch(() => undefined);
  await page
    .getByTestId("loading")
    .first()
    .waitFor({ state: "detached", timeout: 5000 })
    .catch(() => undefined);
}

async function speak(context: BrowserContext, baseURL: string | undefined, variant: Variant): Promise<void> {
  if (variant.lang) {
    await context.addCookies([{ name: "waf_lang", value: variant.lang, url: baseURL ?? "" }]);
  }
}

function record(route: string, variant: Variant, found: { overlays: string[]; findings: string[] }): void {
  if (LOOK === "") {
    return;
  }
  const name = `${route.replace(/[^a-z0-9]+/gi, "-")}__${variant.width}-${variant.theme}${variant.lang ? `-${variant.lang}` : ""}.json`;
  writeFileSync(join(LOOK, name), JSON.stringify({ route, variant, ...found }, null, 2));
}

for (const variant of VARIANTS) {
  const where = `at ${variant.width} pixels in the ${variant.theme} theme${variant.lang ? " in Turkish" : ""}`;
  for (const route of WORKSPACE) {
    test(`${route} ${where}: every overlay fits and keeps its icons by their text`, async ({
      page,
      context,
      backend,
      baseURL,
    }) => {
      test.setTimeout(240_000);
      await backend.signIn();
      await useTheme(context, baseURL, variant.theme);
      await speak(context, baseURL, variant);
      const found = await tour(page, route, variant, { ready, shell: SHELL.has(route) });
      record(route, variant, found);
      expect(found.findings, route).toEqual([]);
    });
  }
  for (const route of PUBLIC) {
    test(`${route} ${where}: the public page keeps its icons by their text`, async ({
      page,
      context,
      baseURL,
    }) => {
      test.setTimeout(300_000);
      await useTheme(context, baseURL, variant.theme);
      await speak(context, baseURL, variant);
      const found = await tour(page, route, variant, { ready, shell: SHELL.has(route) });
      record(route, variant, found);
      expect(found.findings, route).toEqual([]);
    });
  }
}

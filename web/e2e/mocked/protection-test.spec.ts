import { readFileSync } from "node:fs";
import type { Page, Route } from "@playwright/test";
import { SITE } from "./backend";
import { expect, expectAccessible, test as base } from "./fixtures";
import { THEMES, Workspace, overflow, settled, useTheme } from "./sample";

const turkish = JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;
const NOW = "2026-12-21T09:00:00Z";
const RUN = "77777777-7777-4777-8777-777777777777";

type Json = Record<string, unknown>;

function item(n: number, fields: Json): Json {
  return {
    n,
    method: "GET",
    path: "/search?q=test",
    query: "q=test",
    sent: true,
    planned_route: "search-v1",
    field: "query.q",
    word: "ordinary",
    family: "ordinary",
    kind: "harmless",
    value: "kettle",
    expect: "pass",
    outcome: "harmless_passed",
    status: 200,
    action: "allow",
    would_action: "allow",
    mode: "enforce",
    origin: "policy",
    reason: "POLICY_OK",
    route: "search-v1",
    forwarded: true,
    origin_status: 200,
    ms: 1.2,
    error: "",
    model: null,
    ...fields,
  };
}

const MODEL: Record<number, Json> = {
  0: { state: "scored", score: 0.12, field: "query.q", would_block: false, blocked: false },
  1: { state: "scored", score: 0.97, field: "query.q", would_block: true, blocked: false },
  2: { state: "scored", score: 0.93, field: "body.message", would_block: true, blocked: false },
  3: { state: "unavailable", score: 0, field: "", would_block: false, blocked: false },
  4: { state: "not_asked", score: 0, field: "", would_block: false, blocked: false },
};

const ITEMS: Json[] = [
  item(0, { word: "baseline", family: "baseline", field: "", value: "" }),
  item(1, {
    word: "sql-tautology",
    family: "sql_injection",
    kind: "attack",
    expect: "refuse",
    value: "' OR '1'='1' --",
    outcome: "attack_refused",
    status: 403,
    action: "block",
    would_action: "block",
    origin: "security",
    reason: "SQL_INJECTION",
    forwarded: false,
    origin_status: 0,
  }),
  item(2, {
    method: "POST",
    path: "/contact",
    sent: false,
    planned_route: "contact-v1",
    route: "contact-v1",
    field: "body.message",
    word: "script-tag",
    family: "script_injection",
    kind: "attack",
    expect: "refuse",
    value: "<script>alert(1)</script>",
    outcome: "attack_passed",
    status: 0,
    forwarded: false,
    origin_status: 0,
    error: "not_forwarded",
  }),
  item(3, {
    word: "turkish-text",
    family: "turkish_text",
    value: "\u00e7ay barda\u011f\u0131 \u00f6l\u00e7\u00fcs\u00fc",
  }),
  item(4, {
    path: "/.env",
    planned_route: "",
    route: "",
    field: "",
    word: "stray-env",
    family: "unknown_path",
    kind: "attack",
    expect: "refuse",
    value: "/.env",
    sent: false,
    outcome: "attack_refused",
    status: 404,
    action: "block",
    would_action: "block",
    reason: "ROUTE_UNKNOWN",
    forwarded: false,
    origin_status: 0,
  }),
];

class Protection {
  calls: { method: string; path: string }[] = [];
  polls = 0;
  verified = true;
  connected = true;
  routes = 4;
  canRun = true;
  refusal: { status: number; code: string } | null = null;
  failure = "";
  latest: Json | null = null;
  models: Record<number, Json> | null = null;

  run(state: string): Json {
    const done = state === "finished";
    const models = this.models;
    const flagged = Object.values(models ?? {}).filter((part) => part.would_block === true).length;
    return {
      id: RUN,
      state,
      failure_code: state === "failed" ? this.failure : "",
      list_version: "2026-12-21.1",
      policy_label: "rev-7",
      policy_version: done ? "rev-7" : "",
      forwarding: done,
      model_decision: done && models !== null ? "asked" : "",
      created_by: "user-1",
      created_at: NOW,
      expires_at: "2026-12-21T09:01:30Z",
      finished_at: state === "running" ? null : NOW,
      counts: done
        ? {
            total: 5,
            harmless_passed: 2,
            harmless_refused: 0,
            attacks_refused: 2,
            attacks_passed: 1,
            attacks_observed: 0,
            not_run: 0,
            forwarded: 2,
            answered: 2,
            model_flagged: flagged,
          }
        : {
            total: 5,
            harmless_passed: 0,
            harmless_refused: 0,
            attacks_refused: 0,
            attacks_passed: 0,
            attacks_observed: 0,
            not_run: 5,
            forwarded: 0,
            answered: 0,
            model_flagged: 0,
          },
      items: done
        ? ITEMS.map((entry) => ({ ...entry, model: models?.[entry.n as number] ?? null }))
        : ITEMS.map((entry) => ({ ...entry, outcome: "not_run", action: "", status: 0 })),
    };
  }

  view(): Json {
    return {
      site_id: SITE,
      hostname: "shop.example.com",
      checklist: {
        site_verified: this.verified,
        agent_connected: this.connected,
        published_routes: this.routes,
        policy_label: this.routes > 0 ? "rev-7" : "",
        provider: "local",
      },
      list_version: "2026-12-21.1",
      planned: this.routes > 0 ? 5 : 0,
      skipped: this.routes > 0 ? [{ route: "upload-v1", reason: "multipart" }] : [],
      can_run: this.canRun,
      latest: this.latest,
    };
  }

  async install(page: Page): Promise<void> {
    await page.route(
      new RegExp(`/api/v1/orgs/[^/]+/sites/${SITE}/protection-test(/runs(/[^/?]+)?)?(\\?.*)?$`),
      (route) => this.handle(route),
    );
  }

  private answer(route: Route, body: unknown, status = 200) {
    return route.fulfill({
      status,
      contentType: "application/json; charset=utf-8",
      body: JSON.stringify(body),
    });
  }

  private handle(route: Route) {
    const request = route.request();
    const method = request.method();
    const path = new URL(request.url()).pathname.split("/protection-test")[1] ?? "";
    this.calls.push({ method, path });
    if (path === "" && method === "GET") {
      return this.answer(route, this.view());
    }
    if (path === "/runs" && method === "POST") {
      if (this.refusal !== null) {
        return this.answer(
          route,
          { error: "conflict", code: this.refusal.code, request_id: "req-sample-1" },
          this.refusal.status,
        );
      }
      this.polls = 0;
      return this.answer(route, this.run("running"), 202);
    }
    if (path === `/runs/${RUN}` && method === "GET") {
      this.polls += 1;
      if (this.polls < 2) {
        return this.answer(route, this.run("running"));
      }
      this.latest = this.run(this.failure === "" ? "finished" : "failed");
      return this.answer(route, this.latest);
    }
    return route.fallback();
  }
}

const test = base.extend<{ protection: Protection }>({
  protection: [
    async ({ context, backend, page }, provide) => {
      const workspace = new Workspace();
      await workspace.install(context);
      await backend.signIn();
      const protection = new Protection();
      await protection.install(page);
      await provide(protection);
    },
    { auto: true },
  ],
});

async function open(page: Page) {
  await page.goto("/app/test");
  await settled(page);
  await expect(page.getByTestId("test-checklist")).toBeVisible();
}

test("the protection test is reached from the navigation and names what is missing with a link", async ({
  page,
  protection,
}) => {
  protection.verified = false;
  protection.connected = false;
  protection.routes = 0;
  await page.goto("/app/overview");
  await settled(page);
  await page.getByRole("link", { name: "Protection test" }).first().click();
  await expect(page).toHaveURL(/\/app\/test$/);
  await settled(page);
  await expect(page.getByTestId("page-title")).toHaveText("Protection test");
  for (const [id, text, href] of [
    ["site", "Site not verified yet.", "/app/onboarding"],
    ["agent", "No site agent is connected.", "/app/integrations"],
    ["routes", "No route is published.", "/app/endpoints"],
    ["provider", "No provider entered; the rule test needs none.", "/app/ai"],
  ] as const) {
    const row = page.getByTestId(`test-check-${id}`);
    await expect(row).toContainText(text);
    await expect(row.getByTestId(`test-check-${id}-link`)).toHaveAttribute("href", href);
  }
  await expect(page.getByTestId("test-check-site").locator("[data-done]")).toHaveAttribute("data-done", "no");
  await expect(page.getByTestId("test-start")).toBeDisabled();
  await expect(page.getByTestId("test-not-ready")).toBeVisible();
  await expect(page.getByTestId("test-result")).toHaveCount(0);
  await expectAccessible(page);
});

test("a run shows progress, then counts and the hostile request that passed first with its route", async ({
  page,
  protection,
}) => {
  await open(page);
  await expect(page.getByTestId("test-plan")).toContainText("Requests for shop.example.com: 5;");
  await expect(page.getByTestId("test-skipped")).toContainText("upload-v1 · expects a file upload");
  await expect(page.getByTestId("test-check-routes")).toContainText("Published routes: 4, policy rev-7.");
  await page.getByTestId("test-start").click();
  await expect(page.getByTestId("test-progress")).toBeVisible();
  await expect(page.getByTestId("test-start")).toBeDisabled();
  await expect(page.getByTestId("test-result")).toBeVisible({ timeout: 15_000 });
  await expect(page.getByTestId("test-progress")).toHaveCount(0);
  expect(protection.calls.filter((call) => call.method === "POST")).toHaveLength(1);
  for (const [id, value] of [
    ["harmless_passed", "2"],
    ["harmless_refused", "0"],
    ["attacks_refused", "2"],
    ["attacks_passed", "1"],
    ["not_run", "0"],
  ] as const) {
    await expect(page.getByTestId(`test-count-${id}`)).toContainText(value);
  }
  await expect(page.getByTestId("test-passed")).toContainText("Hostile let through: 1");
  await expect(page.getByTestId("test-forwarded")).toContainText("forwarded: 2");
  const rows = page.getByTestId("test-items").locator("tbody tr");
  await expect(rows).toHaveCount(5);
  await expect(rows.first()).toContainText("Hostile, let through");
  await expect(rows.first()).toContainText("Script injection");
  await expect(rows.first()).toContainText("No, decided only");
  await expect(rows.first().getByTestId("test-route-2")).toHaveAttribute(
    "href",
    "/app/endpoints?route=contact-v1",
  );
  await expect(rows.nth(1)).toContainText("Hostile, refused");
  await expect(rows.nth(1)).toContainText("SQL_INJECTION");
  await expect(rows.last()).toContainText("Harmless, let through");
  await expect(rows.last()).toContainText("application answered 200");
  await expect(page.getByTestId("test-start")).toBeEnabled();
  await expectAccessible(page);
});

test("the model column shows what the model said about each request, refused ones included", async ({
  page,
  protection,
}) => {
  protection.models = MODEL;
  protection.latest = protection.run("finished");
  await open(page);
  await expect(page.getByTestId("test-model-hint")).toContainText(
    "With a provider connected, the model also scores each request",
  );
  await expect(page.getByTestId("test-count-model_flagged")).toContainText("2");
  const table = page.getByTestId("test-items");
  await expect(table.locator("thead")).toContainText("Model");
  const rows = table.locator("tbody tr");
  for (const [index, text] of [
    [0, "0.93, would block"],
    [1, "0.97, would block"],
    [2, "not asked"],
    [3, "0.12"],
    [4, "unavailable"],
  ] as const) {
    await expect(rows.nth(index).getByTestId(/^test-model-/)).toHaveText(text);
  }
  await expect(rows.nth(1)).toContainText("Hostile, refused");
  await expectAccessible(page);
});

test("without a model part the table has no model column and no flagged count", async ({
  page,
  protection,
}) => {
  protection.latest = protection.run("finished");
  await open(page);
  await expect(page.getByTestId("test-items").locator("tbody tr")).toHaveCount(5);
  await expect(page.getByTestId("test-items").locator("thead")).not.toContainText("Model");
  await expect(page.getByTestId("test-count-model_flagged")).toHaveCount(0);
  await expect(page.getByTestId("test-model-hint")).toBeVisible();
});

test("a refused start and a run the agent did not answer are explained", async ({ page, protection }) => {
  protection.refusal = { status: 429, code: "PROTECTION_TEST_RATE_LIMITED" };
  await open(page);
  await page.getByTestId("test-start").click();
  await expect(page.getByTestId("test-error")).toContainText("under a minute ago");
  await expect(page.getByTestId("test-progress")).toHaveCount(0);
  protection.refusal = null;
  protection.failure = "AGENT_TIMEOUT";
  await page.getByTestId("test-start").click();
  await expect(page.getByTestId("test-failed")).toContainText("Agent did not answer in time.", {
    timeout: 15_000,
  });
  await expect(page.getByTestId("test-items")).toBeVisible();
  await expect(page.getByTestId("test-count-not_run")).toContainText("5");
});

test("a role that cannot publish reads the latest result and cannot start a run", async ({
  page,
  protection,
}) => {
  protection.canRun = false;
  protection.latest = protection.run("finished");
  await open(page);
  await expect(page.getByTestId("test-start")).toBeDisabled();
  await expect(page.getByTestId("test-run")).toContainText(
    "Only an owner, admin or publisher can start the test.",
  );
  await expect(page.getByTestId("test-items").locator("tbody tr")).toHaveCount(5);
});

for (const theme of THEMES) {
  test(`the protection test reads in Turkish in the ${theme} theme at a narrow width`, async ({
    page,
    context,
    baseURL,
    protection,
  }) => {
    await useTheme(context, baseURL, theme);
    await context.addCookies([{ name: "waf_lang", value: "tr", url: baseURL ?? "" }]);
    await page.setViewportSize({ width: 390, height: 844 });
    protection.latest = protection.run("finished");
    await open(page);
    await expect(page.getByTestId("page-title")).toHaveText(turkish["test.title"] ?? "");
    await expect(page.getByTestId("test-check-site")).toContainText(turkish["test.check.siteDone"] ?? "");
    await expect(page.getByTestId("test-start")).toHaveText(turkish["test.run.start"] ?? "");
    await expect(page.getByTestId("test-items").locator("tbody tr").first()).toContainText(
      turkish["testOutcome.attack_passed"] ?? "",
    );
    expect(await overflow(page)).toBeLessThanOrEqual(0);
    await expectAccessible(page);
  });
}

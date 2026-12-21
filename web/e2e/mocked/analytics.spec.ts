import { readFileSync } from "node:fs";
import type { BrowserContext, Page, Route } from "@playwright/test";
import { ORG, SITE } from "./backend";
import { expect, expectAccessible, tabTo, test as base } from "./fixtures";
import { fieldRows } from "./rows";
import { THEMES, WIDTHS, Workspace, overflow, settled, useTheme } from "./sample";

const turkish = JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;

type Json = Record<string, unknown>;

const FROM = "2026-12-18T08:00:00Z";
const TO = "2026-12-18T09:00:00Z";

function figures(more: Json = {}): Json {
  return {
    requests: 0,
    refusals: 0,
    refusal_rate: 0,
    allowed: 0,
    observed: 0,
    blocked_validation: 0,
    blocked_security: 0,
    blocked_policy: 0,
    blocked_restriction: 0,
    unavailable: 0,
    ...more,
  };
}

const TOTALS = figures({
  requests: 12345,
  refusals: 345,
  refusal_rate: 345 / 12345,
  allowed: 11800,
  observed: 200,
  blocked_validation: 150,
  blocked_security: 120,
  blocked_policy: 50,
  blocked_restriction: 25,
});

function state(complete: boolean): Json {
  return {
    settled: complete,
    open_gaps: complete ? 0 : 2,
    partial: false,
    complete,
    data_from: "2026-09-19T00:00:00Z",
  };
}

function point(at: string, scale: number): Json {
  return {
    at,
    ...figures({
      requests: 1000 * scale,
      refusals: 30 * scale,
      refusal_rate: 0.03,
      allowed: 950 * scale,
      observed: 20 * scale,
      blocked_validation: 15 * scale,
      blocked_security: 10 * scale,
      blocked_policy: 3 * scale,
      blocked_restriction: 2 * scale,
    }),
    latency_ms: { p50: 12 * scale, p95: 40 * scale, p99: 80 * scale },
    latency_samples: 1000 * scale,
  };
}

class Analytics {
  calls: { path: string; query: URLSearchParams }[] = [];
  forbidden = false;
  failing = false;
  empty = false;
  complete = true;

  async install(context: BrowserContext): Promise<void> {
    await context.route(/\/api\/v1\/orgs\/[^/]+\/analytics\/.+/, (route) => this.handle(route));
  }

  count(path: string): number {
    return this.calls.filter((call) => call.path === path).length;
  }

  last(path: string): URLSearchParams | undefined {
    return this.calls.filter((call) => call.path === path).at(-1)?.query;
  }

  private answer(route: Route, body: unknown, status = 200) {
    return route.fulfill({
      status,
      contentType: "application/json; charset=utf-8",
      body: JSON.stringify(body),
    });
  }

  private handle(route: Route) {
    const url = new URL(route.request().url());
    const path = url.pathname.replace(`/api/v1/orgs/${ORG}/analytics/`, "");
    this.calls.push({ path, query: url.searchParams });
    if (this.forbidden) {
      return this.answer(
        route,
        { error: "forbidden", code: "PERMISSION_DENIED", request_id: "req-a-1" },
        403,
      );
    }
    if (this.failing) {
      return this.answer(
        route,
        { error: "unavailable", code: "STORE_UNAVAILABLE", request_id: "req-a-2" },
        503,
      );
    }
    const header = { from: FROM, to: TO, site_id: null, state: state(this.complete), generated_at: TO };
    if (path === "series") {
      const points = this.empty ? [] : [point("2026-12-18T08:00:00Z", 1), point("2026-12-18T08:30:00Z", 2)];
      const window = (scale: number) => ({
        from: FROM,
        to: TO,
        points,
        totals: this.empty ? figures() : { ...TOTALS, requests: (TOTALS.requests as number) * scale },
        latency_ms: { p50: 12, p95: 40, p99: 80 },
        latency_samples: this.empty ? 0 : 12345,
        state: state(this.complete),
      });
      const compare = url.searchParams.get("compare") === "true";
      return this.answer(route, {
        step: url.searchParams.get("step") || "minute",
        step_seconds: 1800,
        source: "usage_ledger",
        current: window(1),
        previous: compare ? { ...window(1), from: "2026-12-18T07:00:00Z", to: FROM } : null,
        deltas: compare
          ? {
              requests: { current: 12345, previous: 10000, change: 2345, ratio: 0.2345 },
              refusals: { current: 345, previous: 400, change: -55, ratio: -0.1375 },
              refusal_rate: { current: 0.028, previous: 0.04, change: -0.012, ratio: -0.3 },
              latency_p95_ms: { current: 40, previous: 40, change: 0, ratio: 0 },
            }
          : {},
        generated_at: TO,
      });
    }
    if (path === "breakdown") {
      const dimension = url.searchParams.get("dimension") ?? "";
      const link = (more: Json) => ({ from: FROM, to: TO, ...more });
      const items = this.empty
        ? []
        : dimension === "route"
          ? [
              {
                key: `${SITE}/search-v1`,
                site_id: SITE,
                route_id: "search-v1",
                outcome: null,
                ...figures({
                  requests: 9000,
                  refusals: 100,
                  refusal_rate: 100 / 9000,
                  allowed: 8900,
                  blocked_security: 100,
                }),
                share: 0.73,
                latency_ms: null,
                latency_samples: 0,
                filters: link({ site: SITE, route_id: "search-v1" }),
              },
              {
                key: `${SITE}/login-v1`,
                site_id: SITE,
                route_id: "login-v1",
                outcome: null,
                ...figures({
                  requests: 3000,
                  refusals: 245,
                  refusal_rate: 245 / 3000,
                  allowed: 2755,
                  blocked_validation: 245,
                }),
                share: 0.24,
                latency_ms: null,
                latency_samples: 0,
                filters: link({ site: SITE, route_id: "login-v1" }),
              },
            ]
          : dimension === "site"
            ? [
                {
                  key: SITE,
                  site_id: SITE,
                  route_id: null,
                  outcome: null,
                  ...TOTALS,
                  share: 1,
                  latency_ms: { p50: 12, p95: 40, p99: 80 },
                  latency_samples: 12345,
                  filters: link({ site: SITE }),
                },
              ]
            : [
                {
                  key: "allowed",
                  site_id: null,
                  route_id: null,
                  outcome: "allowed",
                  ...figures({ requests: 11800, allowed: 11800 }),
                  share: 0.95,
                  latency_ms: null,
                  latency_samples: 0,
                  filters: link({ action: "allow" }),
                },
                {
                  key: "blocked_security",
                  site_id: null,
                  route_id: null,
                  outcome: "blocked_security",
                  ...figures({ requests: 120, refusals: 120, refusal_rate: 1, blocked_security: 120 }),
                  share: 0.01,
                  latency_ms: null,
                  latency_samples: 0,
                  filters: link({ origin: "security" }),
                },
                {
                  key: "observed",
                  site_id: null,
                  route_id: null,
                  outcome: "observed",
                  ...figures({ requests: 200, observed: 200 }),
                  share: 0.02,
                  latency_ms: null,
                  latency_samples: 0,
                  filters: null,
                },
              ];
      return this.answer(route, {
        ...header,
        dimension,
        source: "usage_ledger",
        items,
        unlisted: figures({ requests: dimension === "route" && !this.empty ? 345 : 0 }),
        totals: this.empty ? figures() : TOTALS,
        latency_ms: null,
        latency_samples: 0,
        truncated: dimension === "route" && !this.empty,
      });
    }
    const table = path.replace("refusals/", "");
    const row = (more: Json) => ({
      refusals: 0,
      share: 0,
      security: 0,
      validation: 0,
      policy: 0,
      restriction: 0,
      sources: 0,
      routes: 0,
      rules: 0,
      first_at: FROM,
      last_at: "2026-12-18T08:55:00Z",
      ...more,
    });
    const rows: Record<string, Json[]> = {
      reason: [
        row({
          key: "PAGE_RANGE/validation",
          reason_code: "PAGE_RANGE",
          origin: "validation",
          refusals: 150,
          share: 0.43,
          routes: 2,
          rules: 1,
          filters: { from: FROM, to: TO, reason: "PAGE_RANGE", origin: "validation" },
        }),
        row({
          key: "SECURITY_SQLI/security",
          reason_code: "SECURITY_SQLI",
          origin: "security",
          refusals: 90,
          share: 0.26,
          routes: 1,
          rules: 2,
          filters: { from: FROM, to: TO, reason: "SECURITY_SQLI", origin: "security" },
        }),
      ],
      family: [
        row({
          key: "contract",
          family: "contract",
          refusals: 150,
          share: 0.43,
          rules: 1,
          routes: 2,
          top_rule: "page-range-v1",
          filters: { from: FROM, to: TO, origin: "validation", reason: "PAGE_RANGE" },
        }),
        row({
          key: "sql_injection",
          family: "sql_injection",
          refusals: 90,
          share: 0.26,
          rules: 2,
          routes: 1,
          top_rule: "crs-942100",
          filters: { from: FROM, to: TO, origin: "security", reason: "SECURITY_SQLI" },
        }),
        row({
          key: "xss",
          family: "xss",
          refusals: 30,
          share: 0.09,
          rules: 1,
          routes: 1,
          top_rule: "crs-941100",
          filters: { from: FROM, to: TO, origin: "security", reason: "SECURITY_XSS" },
        }),
      ],
      route: [
        row({
          key: `${SITE}/search-v1`,
          site_id: SITE,
          route_id: "search-v1",
          refusals: 100,
          security: 100,
          share: 0.29,
          rules: 3,
          filters: { from: FROM, to: TO, site: SITE, route_id: "search-v1" },
        }),
        row({
          key: `${SITE}/login-v1`,
          site_id: SITE,
          route_id: "login-v1",
          refusals: 245,
          validation: 245,
          share: 0.71,
          rules: 1,
          filters: { from: FROM, to: TO, site: SITE, route_id: "login-v1" },
        }),
      ],
      source: [
        row({
          key: "203.0.113.7",
          client_address: "203.0.113.7",
          refusals: 200,
          security: 150,
          validation: 50,
          share: 0.58,
          filters: { from: FROM, to: TO, client_address: "203.0.113.7" },
        }),
        row({
          key: "2001:db8::1",
          client_address: "2001:db8::1",
          refusals: 45,
          security: 45,
          share: 0.13,
          filters: { from: FROM, to: TO, client_address: "2001:db8::1" },
        }),
      ],
    };
    const items = this.empty ? [] : (rows[table] ?? []);
    return this.answer(route, {
      ...header,
      table,
      source: "events",
      items,
      totals: {
        refusals: this.empty ? 0 : 345,
        security: 220,
        validation: 125,
        policy: 0,
        restriction: 0,
        sources: table === "source" ? 2 : null,
        routes: 2,
      },
      rows: items.length,
      unlisted: 0,
      truncated: false,
      families: table === "family" ? [{ from: 941, to: 941, family: "xss" }] : null,
    });
  }
}

const test = base.extend<{ workspace: Workspace; analytics: Analytics }>({
  workspace: [
    async ({ context, backend }, provide) => {
      const workspace = new Workspace();
      await workspace.install(context);
      await backend.signIn();
      await provide(workspace);
    },
    { auto: true },
  ],
  analytics: [
    async ({ context, workspace }, provide) => {
      void workspace;
      const analytics = new Analytics();
      await analytics.install(context);
      await provide(analytics);
    },
    { auto: true },
  ],
});

const ENDPOINTS = [
  "series",
  "breakdown",
  "refusals/reason",
  "refusals/family",
  "refusals/route",
  "refusals/source",
] as const;

async function open(page: Page, query = ""): Promise<void> {
  await page.goto(`/app/analytics${query}`);
  await settled(page);
  await expect(page.getByTestId("analytics-tiles")).toBeVisible();
}

test("the analytics screen shows ledger charts, refusal tables and links every row to its events", async ({
  page,
  analytics,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page);
  await expect(page.getByTestId("page-title")).toHaveText("Analytics");
  await expect(page.getByTestId("tile-requests")).toContainText("12,345");
  await expect(page.getByTestId("tile-requests")).toContainText("+23.5%");
  await expect(page.getByTestId("tile-refusals")).toContainText("-13.8%");
  await expect(page.getByTestId("tile-rate")).toContainText("2.8%");
  await expect(page.getByTestId("tile-latency")).toContainText("40.0");
  await expect(page.getByTestId("chart-outcomes").getByRole("img")).toHaveAccessibleName(
    /Requests by outcome/,
  );
  await expect(page.getByTestId("chart-rate")).toBeVisible();
  await expect(page.getByTestId("chart-latency")).toBeVisible();

  const routes = page.getByTestId("table-routes");
  await expect(routes.getByRole("row")).toHaveCount(3);
  await expect(routes.getByRole("link", { name: "search-v1" })).toHaveAttribute(
    "href",
    `/app/events?from=2026-12-18T08%3A00%3A00Z&to=2026-12-18T09%3A00%3A00Z&site=${SITE}&route_id=search-v1`,
  );
  await expect(page.getByTestId("table-routes-unlisted")).toContainText("345");
  await expect(page.getByTestId("table-sites").getByRole("link", { name: "shop.example.com" })).toBeVisible();
  await expect(page.getByTestId("table-families")).toContainText("SQL injection");
  await expect(page.getByTestId("table-families")).toContainText("crs-942100");
  await expect(page.getByTestId("table-sources").getByRole("link", { name: "203.0.113.7" })).toHaveAttribute(
    "href",
    "/app/events?from=2026-12-18T08%3A00%3A00Z&to=2026-12-18T09%3A00%3A00Z&client_address=203.0.113.7",
  );
  await expect(page.getByTestId("table-outcomes").getByRole("link", { name: "Allowed" })).toHaveAttribute(
    "href",
    /action=allow/,
  );
  await expect(page.getByTestId("table-outcomes")).toContainText("Observed");
  await expect(page.getByTestId("table-outcomes").getByRole("link", { name: "Observed" })).toHaveCount(0);

  const download = page.getByTestId("csv-sources");
  await expect(download).toHaveAttribute("href", /\/analytics\/refusals\/source\?.*format=csv/);
  await expect(download).toHaveAttribute("download", "");
  await expect(page.getByTestId("csv-routes")).toHaveAttribute(
    "href",
    /\/analytics\/breakdown\?.*dimension=route.*format=csv/,
  );

  for (const endpoint of ENDPOINTS) {
    expect(analytics.count(endpoint), endpoint).toBe(endpoint === "breakdown" ? 3 : 1);
  }
  expect(analytics.last("series")?.get("compare")).toBe("true");
  await expectAccessible(page);
});

test("tables sort by any column with the keyboard and say how they are sorted", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page);
  const routes = page.getByTestId("table-routes");
  await expect(routes.getByRole("row").nth(1)).toContainText("search-v1");
  const refusals = routes.getByRole("button", { name: /Refusals/ });
  await tabTo(page, refusals);
  await page.keyboard.press("Enter");
  await expect(routes.getByRole("columnheader", { name: /Refusals/ })).toHaveAttribute(
    "aria-sort",
    "descending",
  );
  await expect(routes.getByRole("row").nth(1)).toContainText("login-v1");
  await page.keyboard.press("Enter");
  await expect(routes.getByRole("columnheader", { name: /Refusals/ })).toHaveAttribute(
    "aria-sort",
    "ascending",
  );
  await expect(routes.getByRole("row").nth(1)).toContainText("search-v1");
  await routes.getByRole("button", { name: "Route" }).click();
  await expect(routes.getByRole("columnheader", { name: /Route/ }).first()).toHaveAttribute(
    "aria-sort",
    "ascending",
  );
  await expect(routes.getByRole("row").nth(1)).toContainText("login-v1");
});

test("filters reach the backend once per chart and table, and quick changes do not storm the API", async ({
  page,
  analytics,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.clock.install();
  await open(page);
  const before = analytics.calls.length;
  expect(before).toBe(8);
  await page.clock.pauseAt((await page.evaluate(() => Date.now())) + 100);
  await page.getByTestId("analytics-compare").click();
  await page.getByTestId("analytics-step").selectOption("hour");
  await page.getByTestId("analytics-site").selectOption(SITE);
  expect(
    analytics.calls.length,
    analytics.calls
      .slice(before)
      .map((call) => `${call.path}?${call.query.toString()}`)
      .join(" || "),
  ).toBe(before);
  await page.clock.resume();
  await expect.poll(() => analytics.calls.length).toBe(before + 8);
  await page.waitForTimeout(800);
  expect(analytics.calls.length).toBe(before + 8);
  const series = analytics.last("series");
  expect(series?.get("compare")).toBeNull();
  expect(series?.get("step")).toBe("hour");
  expect(series?.get("site")).toBe(SITE);
  for (const endpoint of ["refusals/reason", "refusals/source"]) {
    expect(analytics.last(endpoint)?.get("site")).toBe(SITE);
    expect(analytics.last(endpoint)?.get("step")).toBeNull();
  }
  await expect(page.getByTestId("tile-requests")).not.toContainText("%");
  await expect(page).toHaveURL(/compare=off/);
  await expect(page).toHaveURL(/step=hour/);
  await page.getByTestId("range-open").click();
  await page.getByTestId("range-24h").check();
  await page.getByTestId("range-apply").click();
  await expect.poll(() => analytics.calls.length).toBe(before + 16);
  const from = new Date(analytics.last("series")?.get("from") ?? "").getTime();
  const to = new Date(analytics.last("series")?.get("to") ?? "").getTime();
  expect(to - from).toBe(86_400_000);
  await page.getByTestId("refresh-analytics").click();
  await expect.poll(() => analytics.calls.length).toBe(before + 24);
});

test("a minute step is not offered for a week and the provisional ledger is announced", async ({
  page,
  analytics,
}) => {
  analytics.complete = false;
  await page.setViewportSize({ width: 1024, height: 900 });
  await open(page, "?range=7d");
  await expect(page.getByTestId("analytics-provisional")).toContainText("2");
  await expect(page.getByTestId("analytics-step").locator("option[value=minute]")).toHaveCount(0);
  await expect(page.getByTestId("analytics-provisional").getByRole("link")).toHaveAttribute(
    "href",
    "/app/usage?view=gaps",
  );
});

test("empty, failing and forbidden answers each have their own state", async ({ page, analytics }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  analytics.empty = true;
  await open(page);
  await expect(page.getByTestId("analytics-empty")).toBeVisible();
  await expect(page.getByTestId("table-routes-empty")).toBeVisible();
  await expect(page.getByTestId("table-sources-empty")).toBeVisible();
  await expectAccessible(page);

  analytics.empty = false;
  analytics.failing = true;
  await page.reload();
  await settled(page);
  await expect(page.getByTestId("load-error").first()).toBeVisible();
  analytics.failing = false;
  await page.getByTestId("load-error").first().getByRole("button").click();
  await expect(page.getByTestId("chart-outcomes")).toBeVisible();

  analytics.forbidden = true;
  await page.reload();
  await settled(page);
  await expect(page.getByTestId("forbidden").first()).toBeVisible();
});

test("a sources row opens the events screen filtered by that client address", async ({ page, workspace }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page);
  await page.getByTestId("table-sources").getByRole("link", { name: "203.0.113.7" }).click();
  await expect(page).toHaveURL(/\/app\/events\?.*client_address=203\.0\.113\.7/);
  await settled(page);
  await expect(page.getByTestId("filter-address")).toContainText("203.0.113.7");
  await expect
    .poll(() => workspace.find("GET", /^events$/).at(-1)?.query ?? "")
    .toContain("client_address=203.0.113.7");
  await expectAccessible(page);
  await page.getByTestId("filter-clear").click();
  await expect(page.getByTestId("filter-address")).toHaveCount(0);
  await expect(page).not.toHaveURL(/client_address/);
});

test("a member without the export permission gets no download links", async ({ page, backend }) => {
  const first = backend.memberships[0];
  if (first) {
    first.role = "read_only";
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page);
  await expect(page.getByTestId("table-routes").getByRole("link", { name: "search-v1" })).toBeVisible();
  await expect(page.getByTestId("csv-routes")).toHaveCount(0);
  await expect(page.getByTestId("csv-sources")).toHaveCount(0);
});

test("the navigation leads to analytics and the screen speaks Turkish", async ({
  page,
  context,
  baseURL,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/app/overview");
  await settled(page);
  await page.getByTestId("nav-analytics").click();
  await expect(page).toHaveURL(/\/app\/analytics$/);
  await expect(page.getByTestId("nav-analytics")).toHaveAttribute("aria-current", "page");
  await context.addCookies([{ name: "waf_lang", value: "tr", url: baseURL ?? "" }]);
  await page.reload();
  await settled(page);
  await expect(page.getByTestId("page-title")).toHaveText(turkish["analytics.title"] ?? "");
  await expect(page.getByTestId("tile-requests")).toContainText("12.345");
  await expect(page.getByTestId("chart-outcomes")).toContainText(
    turkish["analytics.outcome.blocked_security"] ?? "",
  );
});

test("the analytics filters and the comparison switch are level in their line at every width", async ({
  page,
}) => {
  for (const width of WIDTHS) {
    await page.setViewportSize({ width, height: 900 });
    await open(page);
    const report = await fieldRows(page);
    expect(report.rows, `${width} field rows`).toBeGreaterThan(0);
    expect(report.findings, `${width} field rows`).toEqual([]);
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page);
  const step = await page.getByTestId("analytics-step").boundingBox();
  const compare = await page.getByTestId("analytics-compare").boundingBox();
  expect(step === null || compare === null).toBe(false);
  expect(
    Math.abs((step?.y ?? 0) + (step?.height ?? 0) / 2 - ((compare?.y ?? 0) + (compare?.height ?? 0) / 2)),
  ).toBeLessThanOrEqual(1);
});

for (const theme of THEMES) {
  test(`analytics fits every width in the ${theme} theme`, async ({ page, context, baseURL }) => {
    await useTheme(context, baseURL, theme);
    for (const width of WIDTHS) {
      await page.setViewportSize({ width, height: 900 });
      await open(page);
      expect(await overflow(page), `${theme} ${width} horizontal overflow`).toBeLessThanOrEqual(1);
      await expectAccessible(page);
    }
  });
}

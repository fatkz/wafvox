import type { Page, Route } from "@playwright/test";
import { SITE } from "./backend";
import { expect, expectAccessible, test as base } from "./fixtures";
import { Workspace, settled } from "./sample";

const NOW = "2026-12-18T09:00:00Z";
const TARGET = "44444444-4444-4444-8444-444444444444";
const OTHER = "55555555-5555-4555-8555-555555555555";
const VERSION = "88888888-8888-4888-8888-888888888888";

type Json = Record<string, unknown>;

const ORDERS_ROUTE = {
  id: "get-orders",
  method: "GET",
  path: "/orders/{order_id}",
  mode: "observe",
  path_params: [{ name: "order_id", type: "integer", required: true, multi: false, minimum: 0 }],
  query: [
    { name: "q", type: "string", required: false, multi: false, max_length: 64 },
    { name: "sort", type: "string", required: false, multi: false, enum: ["asc", "desc"] },
  ],
  additional_query: "reject",
};

const USERS_ROUTE = {
  id: "get-api-users",
  method: "GET",
  path: "/api/users/{user}",
  mode: "observe",
  path_params: [{ name: "user", type: "string", required: true, multi: false, max_length: 256 }],
  query: [],
  additional_query: "reject",
};

class Flow {
  calls: { method: string; path: string; body: Json | null }[] = [];
  revision = 4;
  added: string[] = [];
  emptyDiff = false;

  unseen(): Json {
    return {
      window_days: 7,
      templates: 3,
      dropped: 3,
      overflow: 0,
      skipped: 0,
      since: NOW,
      items: [
        {
          method: "GET",
          path: "/orders/{int}",
          hits: 42,
          templates: 1,
          wide: false,
          notes: [],
          route: ORDERS_ROUTE,
          covered: this.added.length > 0,
        },
        {
          method: "POST",
          path: "/upload",
          hits: 7,
          templates: 1,
          wide: false,
          notes: ["BODY_MULTIPART_UNSUPPORTED"],
          route: {
            id: "post-upload",
            method: "POST",
            path: "/upload",
            mode: "observe",
            query: [],
            additional_query: "reject",
          },
          covered: false,
        },
        {
          method: "GET",
          path: "/about",
          hits: 3,
          templates: 1,
          wide: false,
          notes: [],
          route: {
            id: "get-about",
            method: "GET",
            path: "/about",
            mode: "observe",
            query: [],
            additional_query: "reject",
          },
          covered: true,
        },
        {
          method: "GET",
          path: "/api/users/{str}",
          hits: 9,
          templates: 3,
          wide: true,
          notes: [],
          route: USERS_ROUTE,
          covered: this.added.includes(USERS_ROUTE.id),
        },
      ],
    };
  }

  preview(body: Json): Json {
    const target = body.target_site_id === OTHER ? "api.example.com" : "shop.example.com";
    const diff = this.emptyDiff
      ? { added: [], changed: [], removed: [], unchanged: 2, settings: [] }
      : {
          added: [{ id: "orders-v1", method: "POST", path: "/orders" }],
          changed: [{ id: "search-v1", method: "GET", path: "/search", changes: ["mode", "query"] }],
          removed: [{ id: "legacy-v1", method: "GET", path: "/legacy" }],
          unchanged: 1,
          settings: [{ name: "paranoia", from: 1, to: 2 }],
        };
    return {
      source: {
        site_id: SITE,
        environment_id: "e1",
        environment_kind: "test",
        hostname: "shop.example.com",
        ...(body.source ? { version: "rev-7" } : {}),
      },
      target: {
        site_id: body.target_site_id,
        environment_id: "e2",
        environment_kind: "production",
        hostname: target,
        revision: 9,
      },
      diff,
      applied: body.apply === true,
    };
  }

  async install(page: Page): Promise<void> {
    await page.route(
      new RegExp(
        `/api/v1/orgs/[^/]+/sites/${SITE}(/connection|/coverage|/policy/(unseen|draft|draft/routes/[^/?]+|promote|promote/targets))?(\\?.*)?$`,
      ),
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
    const path = new URL(request.url()).pathname.split(`/sites/${SITE}`)[1] ?? "";
    const body = request.postData() ? (JSON.parse(request.postData() ?? "{}") as Json) : null;
    this.calls.push({ method, path, body });
    if (path === "" && method === "GET") {
      return this.answer(route, {
        id: SITE,
        environment_id: "e1",
        name: "Shop",
        hostname: "shop.example.com",
        profile: "nginx",
        origin_url: "https://origin.example.com",
        origin_server_name: "",
        verified: true,
        verified_at: NOW,
        enforcement_ready: false,
        created_at: NOW,
        verification: {
          method: "dns_txt",
          dns_name: "_waf.shop.example.com",
          dns_value: "waf-verify-sample",
          http_url: "https://shop.example.com/.well-known/waf/verify",
        },
      });
    }
    if (path === "/connection") {
      return this.answer(route, {
        entry: "shop.example.com:443",
        profile: "nginx",
        settings: {
          listener_port: 443,
          probe_path: "/orders",
          probe_content_type: "application/json",
          probe_body: "",
          counter_url: "",
          declared: [],
          updated_at: NOW,
        },
        latest_test: null,
        readiness: { ready: false, connection: false, connectors: true, connector_count: 0, required: true },
      });
    }
    if (path === "/coverage") {
      return this.answer(route, {
        site_id: SITE,
        window_hours: 24,
        from: NOW,
        to: NOW,
        policy_version: "rev-7",
        sources: [],
        entries: {},
        routes: { defined: 2, with_traffic: 1, without_traffic: 1, streamed_uninspected: 0, items: [] },
        unseen: ["edge_cache", "static_files", "cdn", "proxy_refusals"].map((reason) => ({
          reason,
          declared: false,
          measured: false,
          source: "none",
          evidence: [],
        })),
        measured_at: null,
      });
    }
    if (path === "/policy/unseen") {
      return this.answer(route, this.unseen());
    }
    if (path === "/policy/draft") {
      return this.answer(route, {
        revision: this.revision,
        routes: [],
        paranoia: 1,
        anomaly_threshold: 5,
        updated_at: NOW,
        updated_by: "u1",
      });
    }
    if (path.startsWith("/policy/draft/routes/") && method === "PUT") {
      if (body?.revision !== this.revision) {
        return this.answer(
          route,
          { error: "conflict", code: "DRAFT_CHANGED", request_id: "req-flow-1" },
          409,
        );
      }
      this.revision += 1;
      this.added.push(String((body.route as Json).id));
      return this.answer(route, {
        revision: this.revision,
        routes: [body.route],
        paranoia: 1,
        anomaly_threshold: 5,
        updated_at: NOW,
        updated_by: "u1",
      });
    }
    if (path === "/policy/promote/targets") {
      return this.answer(route, {
        items: [
          {
            site_id: TARGET,
            hostname: "shop.example.com",
            environment_id: "e2",
            environment_name: "Production",
            environment_kind: "production",
            project_name: "Shop",
            same_hostname: true,
          },
          {
            site_id: OTHER,
            hostname: "api.example.com",
            environment_id: "e3",
            environment_name: "Staging",
            environment_kind: "staging",
            project_name: "Shop",
            same_hostname: false,
          },
        ],
      });
    }
    if (path === "/policy/promote" && method === "POST") {
      if (body?.apply === true && body.revision !== 9) {
        return this.answer(
          route,
          { error: "conflict", code: "DRAFT_CHANGED", request_id: "req-flow-2" },
          409,
        );
      }
      return this.answer(route, this.preview(body ?? {}));
    }
    return route.fallback();
  }
}

const test = base.extend<{ flow: Flow }>({
  flow: [
    async ({ context, backend, page }, provide) => {
      const workspace = new Workspace();
      await workspace.install(context);
      await backend.signIn();
      const flow = new Flow();
      await flow.install(page);
      await provide(flow);
    },
    { auto: true },
  ],
});

test("promotion shows the diff first and copies into the target draft only after confirmation", async ({
  page,
  flow,
}) => {
  await page.goto("/app/endpoints?view=versions");
  await settled(page);
  await page.getByTestId("promote-open").click();
  const dialog = page.getByTestId("promote-dialog");
  await expect(dialog.getByTestId("promote-target")).toHaveValue(TARGET);
  await expect(dialog.getByTestId("promote-apply")).toBeDisabled();
  await expect(dialog.getByTestId("promote-other-host")).toHaveCount(0);
  await dialog.getByTestId("promote-preview").click();
  const diff = dialog.getByTestId("promote-diff");
  await expect(diff.getByTestId("promote-added")).toContainText("orders-v1");
  await expect(diff.getByTestId("promote-changed")).toContainText("Changed: mode, query");
  await expect(diff.getByTestId("promote-removed")).toContainText("legacy-v1");
  await expect(diff.getByTestId("promote-settings")).toContainText("Paranoia level: 1 to 2");
  const promotions = () => flow.calls.filter((call) => call.path === "/policy/promote");
  expect(promotions().map((call) => call.body)).toEqual([{ target_site_id: TARGET, apply: false }]);
  await expectAccessible(page);
  await dialog.getByTestId("promote-apply").click();
  await expect(page.getByTestId("toast").last()).toContainText("Copied to shop.example.com draft.");
  await expect(dialog.getByTestId("promote-form")).toHaveCount(0);
  expect(promotions()[1]?.body).toEqual({ target_site_id: TARGET, apply: true, revision: 9 });
  expect(flow.calls.some((call) => /\/versions|\/rollout/.test(call.path) && call.method === "POST")).toBe(
    false,
  );

  flow.emptyDiff = true;
  await page.getByTestId("promote-open").click();
  await dialog.getByTestId("promote-source").selectOption(VERSION);
  await dialog.getByTestId("promote-target").selectOption(OTHER);
  await expect(dialog.getByTestId("promote-other-host")).toContainText("api.example.com");
  await dialog.getByTestId("promote-preview").click();
  await expect(dialog.getByTestId("promote-empty")).toBeVisible();
  await expect(dialog.getByTestId("promote-apply")).toBeDisabled();
  expect(promotions()[2]?.body).toEqual({ source: VERSION, target_site_id: OTHER, apply: false });
});

test("a member without draft rights sees no promotion", async ({ page, backend }) => {
  const membership = backend.memberships[0];
  if (membership) {
    membership.role = "read_only";
  }
  await page.goto("/app/endpoints?view=versions");
  await settled(page);
  await expect(page.getByTestId("versions-table")).toBeVisible();
  await expect(page.getByTestId("promote-open")).toHaveCount(0);
});

test("traffic without a route becomes a reviewed observe-mode route in the draft", async ({ page, flow }) => {
  await page.goto("/app/onboarding");
  await settled(page);
  const unseen = page.getByTestId("unseen-routes");
  await expect(unseen).toBeVisible();
  expect(flow.calls.some((call) => call.path === "/policy/unseen")).toBe(false);
  await unseen.getByTestId("unseen-load").click();
  const items = unseen.getByTestId("unseen-item");
  await expect(items).toHaveCount(4);
  await expect(items.nth(2).getByTestId("unseen-covered")).toBeVisible();
  await expect(items.nth(2).getByTestId("unseen-suggest")).toHaveCount(0);
  await expect(unseen.getByTestId("unseen-lost")).toContainText("3 dropped");
  await items.nth(1).getByTestId("unseen-suggest").click();
  await expect(items.nth(1).getByTestId("unseen-note-BODY_MULTIPART_UNSUPPORTED")).toBeVisible();
  await items.nth(1).getByTestId("unseen-suggestion-close").click();
  await items.first().getByTestId("unseen-suggest").click();
  const suggestion = items.first().getByTestId("unseen-suggestion");
  await expect(suggestion.getByTestId("unseen-suggestion-path")).toContainText("GET /orders/{order_id}");
  const params = suggestion.getByTestId("unseen-suggestion-params");
  await expect(params.locator('[data-param="path.order_id"]')).toHaveAttribute("data-type", "integer");
  await expect(params.locator('[data-param="path.order_id"]')).toContainText("from 0");
  await expect(params.locator('[data-param="query.sort"]')).toContainText("one of asc, desc");
  await expect(params.locator('[data-param="query.q"]')).toContainText("max 64 characters");
  await expect(suggestion.getByTestId("unseen-suggestion-mode")).toHaveValue("observe");
  await expectAccessible(page);
  const id = suggestion.getByTestId("unseen-suggestion-id");
  await id.fill("Orders By Id");
  await expect(suggestion.getByTestId("unseen-suggestion-add")).toBeDisabled();
  await id.fill("orders-by-id");
  await suggestion.getByTestId("unseen-suggestion-add").click();
  await expect(page.getByTestId("toast").last()).toContainText("Added orders-by-id to draft;");
  const write = flow.calls.find((call) => call.method === "PUT");
  expect(write?.path).toBe("/policy/draft/routes/orders-by-id");
  expect(write?.body).toEqual({
    revision: 4,
    route: { ...ORDERS_ROUTE, id: "orders-by-id", mode: "observe" },
  });
  await expect(items.first().getByTestId("unseen-covered")).toBeVisible();
  expect(flow.calls.filter((call) => call.path === "/policy/unseen")).toHaveLength(2);
});

test("a wildcard suggestion names the merged paths and needs an explicit confirmation", async ({
  page,
  flow,
}) => {
  await page.goto("/app/onboarding");
  await settled(page);
  const unseen = page.getByTestId("unseen-routes");
  await unseen.getByTestId("unseen-load").click();
  const item = unseen.locator('[data-testid="unseen-item"][data-path="/api/users/{str}"]');
  await item.getByTestId("unseen-suggest").click();
  const suggestion = item.getByTestId("unseen-suggestion");
  await expect(suggestion.getByTestId("unseen-suggestion-merged")).toContainText(
    "Merged from 3 observed paths",
  );
  await expect(suggestion.getByTestId("unseen-suggestion-wide")).toBeVisible();
  const add = suggestion.getByTestId("unseen-suggestion-add");
  await expect(add).toBeDisabled();
  await suggestion.getByTestId("unseen-suggestion-confirm").check();
  await add.click();
  await expect(page.getByTestId("toast").last()).toContainText("Added get-api-users to draft;");
  expect(flow.calls.find((call) => call.method === "PUT")?.body).toEqual({
    revision: 4,
    route: { ...USERS_ROUTE, mode: "observe" },
  });
  await expect(item.getByTestId("unseen-covered")).toBeVisible();
});

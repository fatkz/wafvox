import type { Page, Route } from "@playwright/test";
import { expect, expectAccessible, test as base } from "./fixtures";
import { fieldRows } from "./rows";
import { Workspace, overflow, settled } from "./sample";

type Json = Record<string, unknown>;

interface Param extends Json {
  name: string;
  type: string;
  required: boolean;
  multi: boolean;
}

interface Placed {
  in: string;
  source: string;
  param: Param;
}

const NOW = "2026-12-18T09:00:00Z";
const EXAMPLE =
  "Product search. q is required, 1 to 100 characters, no HTML tags. page is an optional integer from 1 to 100.";
const PLACES = ["path", "query", "header", "body"];
const BODYLESS = ["GET", "HEAD", "OPTIONS"];

function groupId(base: string, method: string, several: boolean): string {
  if (!several) {
    return base;
  }
  const tail = /^(.+)-v([0-9]+)$/.exec(base);
  return tail ? `${tail[1]}-${method.toLowerCase()}-v${tail[2]}` : `${base}-${method.toLowerCase()}`;
}

class Policy {
  revision = 12;
  routes: Json[] = [
    {
      id: "search-v1",
      method: "GET",
      path: "/search",
      mode: "enforce",
      query: [{ name: "q", type: "string", required: true, multi: false, max_length: 100 }],
      additional_query: "reject",
    },
  ];
  asked: Json[] = [];
  model: ((answer: Json) => Json) | null = null;
  puts: Json[] = [];
  groups: Json[] = [];

  draft(): Json {
    return {
      revision: this.revision,
      routes: this.routes,
      paranoia: 1,
      anomaly_threshold: 5,
      updated_at: NOW,
      updated_by: "u1",
    };
  }

  async install(page: Page): Promise<void> {
    await page.route(
      /\/api\/v1\/orgs\/[^/]+\/sites\/[^/]+\/policy\/(draft|draft\/routes|draft\/routes\/[^/?]+|assist\/text|simulate\/samples)(\?.*)?$/,
      (handled) => this.handle(handled),
    );
  }

  private answer(handled: Route, body: unknown, status = 200) {
    return handled.fulfill({
      status,
      contentType: "application/json; charset=utf-8",
      body: JSON.stringify(body),
    });
  }

  private stale(handled: Route) {
    return this.answer(
      handled,
      { error: "conflict", code: "DRAFT_CHANGED", revision: this.revision, request_id: "req-route" },
      409,
    );
  }

  private upsert(routes: Json[]): void {
    for (const route of routes) {
      const at = this.routes.findIndex((item) => item.id === route.id);
      if (at >= 0) {
        this.routes[at] = route;
      } else {
        this.routes.push(route);
      }
    }
    this.revision += 1;
  }

  private suggest(body: Json): Json {
    const text = String(body.text ?? "");
    const stated: Placed[] = text.includes("q is required")
      ? [
          {
            in: "query",
            source: "text",
            param: {
              name: "q",
              type: "string",
              required: true,
              multi: false,
              min_length: 1,
              max_length: 100,
              deny: ["html_tag"],
            },
          },
          {
            in: "query",
            source: "text",
            param: { name: "page", type: "integer", required: false, multi: false, minimum: 1, maximum: 100 },
          },
        ]
      : [];
    const remove = (body.remove as { in: string; name: string }[] | undefined) ?? [];
    const hand = (body.params as { in: string; param: Param }[] | undefined) ?? [];
    const merged = stated.filter(
      (item) => !remove.some((ref) => ref.in === item.in && ref.name === item.param.name),
    );
    for (const item of hand) {
      const entry = { in: item.in, source: "hand", param: item.param };
      const at = merged.findIndex((known) => known.in === item.in && known.param.name === item.param.name);
      if (at >= 0) {
        merged[at] = entry;
      } else {
        merged.push(entry);
      }
    }
    const params = PLACES.flatMap((place) => merged.filter((item) => item.in === place));
    const placed = (place: string) => params.filter((item) => item.in === place).map((item) => item.param);
    const path = String(body.path ?? "");
    const methods = body.methods as string[];
    const holes = [...path.matchAll(/\{([a-z][a-z0-9_]*)\}/g)].map((match) => match[1]);
    const routes = methods.map((method) => {
      const id = groupId(String(body.id), method, methods.length > 1);
      const route: Json = {
        id,
        method,
        path,
        mode: "enforce",
        query: placed("query"),
        additional_query: "reject",
      };
      if (placed("path").length > 0) route.path_params = placed("path");
      if (placed("header").length > 0) route.headers = placed("header");
      if (placed("body").length > 0) {
        route.body = {
          kind: "json",
          max_bytes: 65536,
          required: true,
          additional: "reject",
          fields: placed("body"),
        };
      }
      const clash = this.routes.find(
        (item) => item.id !== id && item.method === method && item.path === path,
      );
      const detail =
        route.body && BODYLESS.includes(method)
          ? `${id}: the method cannot carry a body definition`
          : holes.length !== placed("path").length
            ? `${id}: path parameters do not match the template`
            : clash
              ? `the draft already has a route for ${method} ${path}: ${String(clash.id)}`
              : "";
      return {
        method,
        id,
        route: detail === "" ? route : null,
        ...(detail === "" ? {} : { detail }),
        replaces: this.routes.some((item) => item.id === id),
      };
    });
    const answer: Json = {
      draft: {
        language: "en",
        query: stated.map((item) => item.param),
        path_params: [],
        body: [],
        response: [],
        understood: stated.map((item, index) => ({
          text: item.param.name,
          start: index,
          end: index + 1,
          kind: "field",
          detail: `${item.param.name} was read as a ${item.param.type} parameter`,
        })),
        unsupported: [],
      },
      route: routes[0]?.route ?? null,
      routes,
      params,
    };
    return this.model ? { ...answer, assist: this.model(answer) } : answer;
  }

  private async handle(handled: Route): Promise<void> {
    const request = handled.request();
    const path = new URL(request.url()).pathname;
    const body = request.postData() ? (JSON.parse(request.postData() ?? "{}") as Json) : {};
    if (path.endsWith("/assist/text")) {
      this.asked.push(body);
      return this.answer(handled, this.suggest(body));
    }
    if (path.endsWith("/policy/draft")) {
      return this.answer(handled, this.draft());
    }
    if (path.endsWith("/simulate/samples")) {
      return this.answer(handled, { items: [] });
    }
    if (body.revision !== this.revision) {
      return this.stale(handled);
    }
    if (path.endsWith("/draft/routes")) {
      this.groups.push(body);
      this.upsert(body.routes as Json[]);
      return this.answer(handled, this.draft());
    }
    this.puts.push(body);
    this.upsert([body.route as Json]);
    return this.answer(handled, this.draft());
  }
}

const test = base.extend<{ workspace: Workspace; policy: Policy }>({
  workspace: [
    async ({ context, backend }, provide) => {
      const workspace = new Workspace();
      await workspace.install(context);
      await backend.signIn();
      await provide(workspace);
    },
    { auto: true },
  ],
  policy: [
    async ({ page }, provide) => {
      const policy = new Policy();
      await policy.install(page);
      await provide(policy);
    },
    { auto: true },
  ],
});

async function openAdd(page: Page) {
  await page.goto("/app/endpoints");
  await settled(page);
  await page.getByTestId("route-add").click();
  const dialog = page.getByTestId("route-add-dialog");
  await expect(dialog).toBeVisible();
  return dialog;
}

function tableRow(page: Page, id: string) {
  return page.getByTestId("routes-table").locator("tr", { hasText: id });
}

test("the rate limit switch turns on, is saved with the route and survives a reload", async ({
  page,
  policy,
}) => {
  await page.goto("/app/endpoints?route=search-v1");
  await settled(page);
  const drawer = page.getByTestId("route-drawer");
  const toggle = drawer.getByTestId("rate-limit-toggle");
  await expect(toggle).toBeEnabled();
  await expect(toggle).not.toBeChecked();
  await expect(drawer.getByTestId("rate-limit-requests")).toHaveCount(0);
  await expect(drawer.getByTestId("rate-limit-save")).toBeDisabled();

  await toggle.check();
  await expect(toggle).toBeChecked();
  await expect(drawer.getByTestId("rate-limit-requests")).toHaveValue("100");
  await expect(drawer.getByTestId("rate-limit-window")).toHaveValue("60");
  await expect(drawer.getByTestId("rate-limit-key")).toHaveValue("address");
  await expect(drawer.getByTestId("rate-limit-unsaved")).toBeVisible();
  await expectAccessible(page);

  await drawer.getByTestId("rate-limit-requests").fill("0");
  await expect(drawer.getByTestId("rate-limit-field")).toContainText("whole number from 1 to 100000");
  await expect(drawer.getByTestId("rate-limit-save")).toBeDisabled();
  await drawer.getByTestId("rate-limit-requests").fill("30");
  await drawer.getByTestId("rate-limit-window").fill("10");
  await drawer.getByTestId("rate-limit-key").selectOption("session");
  await drawer.getByTestId("rate-limit-save").click();
  await expect(page.getByTestId("toast").last()).toContainText("Rate limit saved");
  expect(policy.puts).toHaveLength(1);
  expect(policy.puts[0]).toMatchObject({
    revision: 12,
    route: { id: "search-v1", rate_limit: { requests: 30, window_seconds: 10, key: "session" } },
  });
  await expect(drawer.getByTestId("rate-limit-unsaved")).toHaveCount(0);
  await expect(drawer.getByTestId("rate-limit-save")).toBeDisabled();

  await page.reload();
  await settled(page);
  await expect(toggle).toBeChecked();
  await expect(drawer.getByTestId("rate-limit-requests")).toHaveValue("30");
  await expect(drawer.getByTestId("rate-limit-window")).toHaveValue("10");
  await expect(drawer.getByTestId("rate-limit-key")).toHaveValue("session");

  await toggle.uncheck();
  await expect(drawer.getByTestId("rate-limit-requests")).toHaveCount(0);
  await drawer.getByTestId("rate-limit-save").click();
  await expect(page.getByTestId("toast").last()).toContainText("Rate limit removed");
  expect(policy.puts).toHaveLength(2);
  expect(policy.puts[1]).toMatchObject({ revision: 13, route: { id: "search-v1" } });
  expect((policy.puts[1]?.route as Json).rate_limit).toBeUndefined();
  await page.reload();
  await settled(page);
  await expect(toggle).not.toBeChecked();
});

test("a role without policy write sees the rate limit but cannot change it", async ({ page, backend }) => {
  const membership = backend.memberships[0];
  if (membership) {
    membership.role = "read_only";
  }
  await page.goto("/app/endpoints?route=search-v1");
  await settled(page);
  const drawer = page.getByTestId("route-drawer");
  await expect(drawer.getByTestId("rate-limit-toggle")).toBeDisabled();
  await expect(drawer.getByTestId("rate-limit-save")).toHaveCount(0);
});

test("one endpoint with GET and DELETE is previewed as a group and saved as two routes in one change", async ({
  page,
  policy,
}) => {
  const dialog = await openAdd(page);
  await dialog.getByTestId("assist-path").fill("/items");
  await dialog.getByTestId("assist-id").fill("items-v1");
  await expect(dialog.getByTestId("assist-method-GET")).toBeChecked();
  for (const method of ["POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]) {
    await expect(dialog.getByTestId(`assist-method-${method}`)).not.toBeChecked();
  }
  await dialog.getByTestId("assist-method-DELETE").check();
  const routes = dialog.getByTestId("assist-route");
  await expect(routes).toHaveCount(2);
  await expect(routes.nth(0)).toContainText("GET /items");
  await expect(routes.nth(0)).toContainText("items-get-v1");
  await expect(routes.nth(1)).toContainText("DELETE /items");
  await expect(routes.nth(1)).toContainText("items-delete-v1");
  await expect(routes.nth(0)).toHaveAttribute("data-state", "unchecked");
  await expect(dialog.getByTestId("assist-save")).toBeDisabled();

  await dialog.getByTestId("assist-text").fill(EXAMPLE);
  await dialog.getByTestId("assist-suggest").click();
  await expect(dialog.getByTestId("assist-checked")).toContainText("2 of 2");
  expect(policy.asked).toHaveLength(1);
  expect(policy.asked[0]).toEqual({
    text: EXAMPLE,
    id: "items-v1",
    path: "/items",
    methods: ["GET", "DELETE"],
    params: [],
    remove: [],
  });
  await expect(routes.nth(0)).toHaveAttribute("data-state", "ready");
  await expect(routes.nth(1)).toHaveAttribute("data-state", "ready");
  await expect(dialog.getByTestId("assist-param")).toHaveCount(2);
  await expect(dialog.getByTestId("assist-preview-param")).toHaveCount(2);
  await expect(dialog.getByTestId("assist-preview-params")).toContainText("query.q");
  await expect(dialog.getByTestId("assist-preview-params")).toContainText("max_length=100");
  await expect(dialog.getByTestId("assist-preview-params")).toContainText("From the description");
  await expectAccessible(page);

  await dialog.getByTestId("assist-save").click();
  await expect(page.getByTestId("toast").last()).toContainText("2 routes saved in observe mode");
  await expect(dialog).toBeHidden();
  expect(policy.puts).toHaveLength(0);
  expect(policy.groups).toHaveLength(1);
  expect(policy.groups[0]).toMatchObject({
    revision: 12,
    routes: [
      { id: "items-get-v1", method: "GET", path: "/items", mode: "observe" },
      { id: "items-delete-v1", method: "DELETE", path: "/items", mode: "observe" },
    ],
  });
  await expect(page.getByTestId("draft-revision")).toContainText("13");
  await expect(tableRow(page, "items-get-v1")).toContainText("GET");
  await expect(tableRow(page, "items-delete-v1")).toContainText("DELETE");
  await page.reload();
  await settled(page);
  await expect(page.getByTestId("routes-table").locator("tbody tr")).toHaveCount(3);
  await expect(tableRow(page, "items-delete-v1")).toContainText("/items");
});

test("a parameter added by hand wins over the description and is saved with the route", async ({
  page,
  policy,
}) => {
  const dialog = await openAdd(page);
  await dialog.getByTestId("assist-path").fill("/items/{id}");
  await dialog.getByTestId("assist-id").fill("items-v1");
  await dialog.getByTestId("assist-text").fill(EXAMPLE);
  await expect(dialog.getByTestId("assist-path-missing")).toContainText("id");
  await dialog.getByTestId("assist-path-add").click();
  await expect(dialog.getByTestId("assist-path-missing")).toHaveCount(0);
  const params = dialog.getByTestId("assist-param");
  await expect(params).toHaveCount(1);
  await expect(params.nth(0).getByTestId("assist-param-name")).toHaveValue("id");
  await expect(params.nth(0).getByTestId("assist-param-in")).toHaveValue("path");
  await expect(params.nth(0).getByTestId("assist-param-required")).toBeChecked();
  await expect(params.nth(0)).toHaveAttribute("data-source", "hand");

  await dialog.getByTestId("assist-param-add").click();
  await expect(params).toHaveCount(2);
  await params.nth(1).getByTestId("assist-param-name").fill("sort");
  await params.nth(1).getByTestId("assist-param-values").fill("name, price");
  await dialog.getByTestId("assist-suggest").click();
  await expect(dialog.getByTestId("assist-checked")).toContainText("1 of 1");
  await expect(params).toHaveCount(4);
  const q = dialog.locator('[data-testid="assist-param"][data-param="query.q"]');
  const pageRow = dialog.locator('[data-testid="assist-param"][data-param="query.page"]');
  await expect(q).toHaveAttribute("data-source", "text");
  await expect(q.getByTestId("assist-param-max")).toHaveValue("100");

  await q.getByTestId("assist-param-max").fill("20");
  await expect(q).toHaveAttribute("data-source", "hand");
  await expect(q.getByTestId("assist-param-max")).toBeFocused();
  await expect(dialog.getByTestId("assist-stale")).toBeVisible();
  await expect(dialog.getByTestId("assist-save")).toBeDisabled();
  await pageRow.getByTestId("assist-param-remove").click();
  await expect(pageRow).toHaveCount(0);
  await expect(dialog.getByTestId("assist-left-out")).toContainText("query.page");
  await expect(dialog.getByTestId("assist-preview-params")).not.toContainText("query.page");
  await expect(dialog.getByTestId("assist-preview-params")).toContainText("max_length=20");

  await dialog.getByTestId("assist-suggest").click();
  await expect(dialog.getByTestId("assist-checked")).toContainText("1 of 1");
  expect(policy.asked.at(-1)).toMatchObject({
    methods: ["GET"],
    path: "/items/{id}",
    params: [
      { in: "path", param: { name: "id", type: "string", required: true } },
      { in: "query", param: { name: "sort", type: "string", required: false, enum: ["name", "price"] } },
      {
        in: "query",
        param: { name: "q", type: "string", required: true, max_length: 20, deny: ["html_tag"] },
      },
    ],
    remove: [
      { in: "query", name: "q" },
      { in: "query", name: "page" },
    ],
  });
  await expect(q).toHaveAttribute("data-source", "hand");
  await expectAccessible(page);

  await dialog.getByTestId("assist-save").click();
  await expect(page.getByTestId("toast").last()).toContainText("Saved in observe mode");
  await expect(dialog).toBeHidden();
  const saved = (policy.groups[0]?.routes as Json[])[0] as Json;
  expect(saved).toMatchObject({
    id: "items-v1",
    method: "GET",
    path: "/items/{id}",
    mode: "observe",
    path_params: [{ name: "id", type: "string", required: true }],
  });
  expect((saved.query as Param[]).map((param) => param.name)).toEqual(["sort", "q"]);
  expect((saved.query as Param[])[1]).toMatchObject({ max_length: 20 });

  await page.goto("/app/endpoints?route=items-v1");
  await settled(page);
  const fields = page.getByTestId("route-drawer").getByTestId("route-fields");
  await expect(fields).toContainText("path.id");
  await expect(fields).toContainText("query.sort");
  await expect(fields).toContainText("max_length=20");
  await expect(fields).not.toContainText("query.page");
});

test("a left-out parameter can be restored and a removed hand parameter is gone", async ({
  page,
  policy,
}) => {
  const dialog = await openAdd(page);
  await dialog.getByTestId("assist-text").fill(EXAMPLE);
  await dialog.getByTestId("assist-suggest").click();
  const pageRow = dialog.locator('[data-testid="assist-param"][data-param="query.page"]');
  await pageRow.getByTestId("assist-param-remove").click();
  await expect(dialog.getByTestId("assist-param")).toHaveCount(1);
  await dialog.getByTestId("assist-restore").click();
  await expect(dialog.getByTestId("assist-left-out")).toHaveCount(0);
  await expect(pageRow).toHaveAttribute("data-source", "text");
  await dialog.getByTestId("assist-param-add").click();
  const added = dialog.getByTestId("assist-param").nth(2);
  await added.getByTestId("assist-param-name").fill("sort");
  await added.getByTestId("assist-param-remove").click();
  await expect(dialog.getByTestId("assist-param")).toHaveCount(2);
  await dialog.getByTestId("assist-suggest").click();
  expect(policy.asked.at(-1)).toMatchObject({ params: [], remove: [] });
});

test("each method is validated on its own and the page names the route that cannot be saved", async ({
  page,
  policy,
}) => {
  const dialog = await openAdd(page);
  await dialog.getByTestId("assist-path").fill("/items");
  await dialog.getByTestId("assist-id").fill("items-v1");
  await dialog.getByTestId("assist-method-POST").check();
  await dialog.getByTestId("assist-param-add").click();
  const note = dialog.getByTestId("assist-param").nth(0);
  await note.getByTestId("assist-param-name").fill("note");
  await note.getByTestId("assist-param-in").selectOption("body");
  await note.getByTestId("assist-param-max").fill("200");
  await dialog.getByTestId("assist-suggest").click();
  await expect(dialog.getByTestId("assist-checked")).toContainText("1 of 2");
  const get = dialog.locator('[data-testid="assist-route"][data-method="GET"]');
  const post = dialog.locator('[data-testid="assist-route"][data-method="POST"]');
  await expect(get).toHaveAttribute("data-state", "refused");
  await expect(get.getByTestId("assist-route-error")).toContainText("cannot carry a body");
  await expect(post).toHaveAttribute("data-state", "ready");
  await expect(dialog.getByTestId("assist-save")).toBeDisabled();
  await expectAccessible(page);

  await dialog.getByTestId("assist-method-GET").uncheck();
  await expect(get).toHaveCount(0);
  await expect(dialog.getByTestId("assist-stale")).toBeVisible();
  await dialog.getByTestId("assist-suggest").click();
  await expect(dialog.getByTestId("assist-checked")).toContainText("1 of 1");
  await dialog.getByTestId("assist-save").click();
  await expect(page.getByTestId("toast").last()).toContainText("Saved in observe mode");
  expect(policy.groups[0]).toMatchObject({
    routes: [
      {
        id: "items-v1",
        method: "POST",
        path: "/items",
        body: { kind: "json", fields: [{ name: "note", type: "string", max_length: 200 }] },
      },
    ],
  });
});

test("a route of the draft that already answers the method is reported and a saved ID is marked as replaced", async ({
  page,
}) => {
  const dialog = await openAdd(page);
  await dialog.getByTestId("assist-id").fill("find-v1");
  await dialog.getByTestId("assist-suggest").click();
  const get = dialog.locator('[data-testid="assist-route"][data-method="GET"]');
  await expect(get).toHaveAttribute("data-state", "refused");
  await expect(get.getByTestId("assist-route-error")).toContainText("search-v1");
  await dialog.getByTestId("assist-id").fill("search-v1");
  await dialog.getByTestId("assist-suggest").click();
  await expect(get).toHaveAttribute("data-state", "ready");
  await expect(get).toContainText("Replaces saved route");
});

test("the page explains itself, checks the form before asking and leads back", async ({ page, policy }) => {
  const dialog = await openAdd(page);
  const how = dialog.getByTestId("assist-how");
  await expect(how).toContainText("How it works");
  await expect(dialog.getByTestId("assist-example-text")).toBeHidden();
  await how.locator("summary").click();
  await expect(dialog.getByTestId("assist-example-text")).toBeVisible();
  await expect(dialog.getByTestId("assist-example-text")).toHaveText(EXAMPLE);
  await expect(how.locator("li")).toHaveCount(3);
  await expect(dialog.getByTestId("assist-preview")).toContainText("GET /search");
  await expect(dialog.getByTestId("assist-params-empty")).toBeVisible();

  await dialog.getByTestId("assist-path").fill("");
  await dialog.getByTestId("assist-id").fill("Search V1");
  await dialog.getByTestId("assist-method-GET").uncheck();
  await expect(dialog.getByTestId("assist-methods-error")).toBeVisible();
  await dialog.getByTestId("assist-param-add").click();
  await dialog.getByTestId("assist-param-min").fill("9");
  await dialog.getByTestId("assist-param-max").fill("3");
  await dialog.getByTestId("assist-suggest").click();
  await expect(dialog.getByTestId("assist-form-invalid")).toBeVisible();
  await expect(dialog.getByTestId("assist-form")).toContainText("Enter the path.");
  await expect(dialog.getByTestId("assist-form")).toContainText("Lowercase letters, digits, - and _ only");
  await expect(dialog.getByTestId("assist-form")).toContainText("Enter a name.");
  await expect(dialog.getByTestId("assist-form")).toContainText("Upper limit is below lower limit");
  expect(policy.asked).toHaveLength(0);
  await expectAccessible(page);

  await dialog.getByTestId("assist-example").click();
  await expect(dialog.getByTestId("assist-text")).toHaveValue(EXAMPLE);
  await expect(dialog.getByTestId("assist-path")).toHaveValue("/search");
  await expect(dialog.getByTestId("assist-id")).toHaveValue("search-v1");
  await expect(dialog.getByTestId("assist-method-GET")).toBeChecked();
  await expect(dialog.getByTestId("assist-param")).toHaveCount(0);
  await expect(dialog.getByTestId("assist-form-invalid")).toHaveCount(0);

  await dialog.getByTestId("assist-back").click();
  await expect(dialog).toBeHidden();
  await expect(page.getByTestId("route-add")).toBeVisible();
  expect(policy.groups).toHaveLength(0);
});

test("a save on a stale draft is refused, the draft is reloaded and the second save goes through", async ({
  page,
  policy,
}) => {
  const dialog = await openAdd(page);
  await dialog.getByTestId("assist-path").fill("/items");
  await dialog.getByTestId("assist-id").fill("items-v1");
  await dialog.getByTestId("assist-suggest").click();
  await expect(dialog.getByTestId("assist-checked")).toContainText("1 of 1");
  policy.revision = 20;
  await dialog.getByTestId("assist-save").click();
  await expect(dialog.getByTestId("assist-error")).toHaveAttribute("data-code", "DRAFT_CHANGED");
  await expect(dialog).toBeVisible();
  await expect(page.getByTestId("draft-revision")).toContainText("20");
  await dialog.getByTestId("assist-save").click();
  await expect(dialog).toBeHidden();
  expect(policy.groups).toHaveLength(1);
  expect(policy.groups[0]).toMatchObject({ revision: 20 });
});

for (const width of [390, 1440]) {
  test(`the add page fits a ${width} px screen and keeps its fields on shared lines`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const dialog = await openAdd(page);
    await dialog.getByTestId("assist-text").fill(EXAMPLE);
    await dialog.getByTestId("assist-param-add").click();
    await dialog.getByTestId("assist-param-name").fill("sort");
    await dialog.getByTestId("assist-suggest").click();
    await expect(dialog.getByTestId("assist-param")).toHaveCount(3);
    expect(await overflow(page)).toBeLessThanOrEqual(1);
    const inside = await dialog.evaluate((node) => node.scrollWidth - node.clientWidth);
    expect(inside).toBeLessThanOrEqual(1);
    if (width === 1440) {
      const first = dialog.getByTestId("assist-param").nth(0);
      const tops = await Promise.all(
        ["assist-param-name", "assist-param-in", "assist-param-type", "assist-param-required"].map(
          async (id) => {
            const box = await first.getByTestId(id).boundingBox();
            return box === null ? -1 : Math.round(box.y + box.height / 2);
          },
        ),
      );
      expect(Math.max(...tops) - Math.min(...tops)).toBeLessThanOrEqual(1);
      const path = await dialog.getByTestId("assist-path").boundingBox();
      const id = await dialog.getByTestId("assist-id").boundingBox();
      expect(Math.round(path?.y ?? 0)).toBe(Math.round(id?.y ?? -1));
    }
    const level = await fieldRows(page);
    expect(level.findings).toEqual([]);
    expect(level.rows).toBeGreaterThanOrEqual(5);
    await expectAccessible(page);
  });
}

function modelAnswer(change: Json): Json {
  return {
    used: false,
    provider: "openai",
    cost: "0.000000",
    route: null,
    notes: [],
    examples: [],
    ...change,
  };
}

function modelRoute(query: Json[]): Json {
  return {
    id: "search-v1",
    method: "GET",
    path: "/search",
    mode: "enforce",
    query,
    additional_query: "reject",
  };
}

const MODEL_Q = {
  name: "q",
  type: "string",
  required: true,
  multi: false,
  min_length: 1,
  max_length: 50,
  deny: ["html_tag"],
};
const MODEL_SORT = {
  name: "sort",
  type: "string",
  required: false,
  multi: false,
  enum: ["name", "<i>price</i>"],
};

test("a model suggestion lists only what differs from the rule-based draft, as text", async ({
  page,
  policy,
}) => {
  policy.model = () => modelAnswer({ used: true, model: "m-1", route: modelRoute([MODEL_Q, MODEL_SORT]) });
  const dialog = await openAdd(page);
  await dialog.getByTestId("assist-text").fill(EXAMPLE);
  await dialog.getByTestId("assist-suggest").click();
  await expect(dialog.getByTestId("assist-checked")).toContainText("1 of 1");
  const block = dialog.getByTestId("assist-model");
  await expect(block).toHaveAttribute("data-state", "suggestion");
  await expect(block).toContainText("Model suggestion");
  await expect(block).toContainText("From the model of your organization's provider.");
  const lines = block.getByTestId("assist-model-difference");
  await expect(lines).toHaveCount(3);
  await expect(lines.nth(0)).toHaveAttribute("data-kind", "changed");
  await expect(lines.nth(0)).toContainText("query.q");
  await expect(lines.nth(0)).toContainText("Limits: 1–100 → 1–50");
  await expect(lines.nth(1)).toHaveAttribute("data-kind", "added");
  await expect(lines.nth(1)).toContainText("query.sort");
  await expect(lines.nth(1)).toContainText("<i>price</i>");
  await expect(block.locator("i")).toHaveCount(0);
  await expect(lines.nth(2)).toHaveAttribute("data-kind", "missing");
  await expect(lines.nth(2)).toContainText("query.page");
  await expect(block).not.toContainText("additional_query");
  await expect(block).not.toContainText('{"');
  await expect(dialog.getByTestId("assist-param")).toHaveCount(2);
  await expect(dialog.getByTestId("assist-save")).toBeEnabled();
  expect(await overflow(page)).toBeLessThanOrEqual(1);
  await expectAccessible(page);

  policy.model = (answer) => modelAnswer({ used: true, route: answer.route });
  await dialog.getByTestId("assist-suggest").click();
  await expect(block.getByTestId("assist-model-same")).toContainText("Same as the rule-based draft.");
  await expect(block.getByTestId("assist-model-use")).toHaveCount(0);
});

test("Use suggestion fills the editable rows, marks their source and saves nothing", async ({
  page,
  policy,
}) => {
  policy.model = () =>
    modelAnswer({ used: true, route: modelRoute([MODEL_Q, { ...MODEL_SORT, enum: ["name"] }]) });
  const dialog = await openAdd(page);
  await dialog.getByTestId("assist-text").fill(EXAMPLE);
  await dialog.getByTestId("assist-suggest").click();
  await dialog.getByTestId("assist-model-use").click();
  const rows = dialog.getByTestId("assist-param");
  await expect(rows).toHaveCount(2);
  const q = dialog.locator('[data-testid="assist-param"][data-param="query.q"]');
  const sort = dialog.locator('[data-testid="assist-param"][data-param="query.sort"]');
  await expect(q).toHaveAttribute("data-source", "model");
  await expect(q).toContainText("From the model");
  await expect(q.getByTestId("assist-param-max")).toHaveValue("50");
  await expect(sort).toHaveAttribute("data-source", "model");
  await expect(sort.getByTestId("assist-param-values")).toHaveValue("name");
  await expect(dialog.getByTestId("assist-left-out")).toContainText("query.page");
  await expect(dialog.getByTestId("assist-preview-params")).toContainText("From the model");
  await expect(dialog.getByTestId("assist-stale")).toBeVisible();
  await expect(dialog.getByTestId("assist-model")).toHaveCount(0);
  await expect(dialog.getByTestId("assist-save")).toBeDisabled();
  expect(policy.groups).toHaveLength(0);
  expect(policy.puts).toHaveLength(0);
  expect(policy.asked).toHaveLength(1);
  await expectAccessible(page);

  await q.getByTestId("assist-param-max").fill("20");
  await expect(q).toHaveAttribute("data-source", "hand");
  await expect(sort).toHaveAttribute("data-source", "model");
  policy.model = null;
  await dialog.getByTestId("assist-suggest").click();
  await expect(dialog.getByTestId("assist-checked")).toContainText("1 of 1");
  const asked = policy.asked.at(-1) as Json;
  expect(asked).toMatchObject({
    params: [
      { in: "query", param: { name: "q", type: "string", max_length: 20, deny: ["html_tag"] } },
      { in: "query", param: { name: "sort", type: "string", enum: ["name"] } },
    ],
    remove: [
      { in: "query", name: "q" },
      { in: "query", name: "page" },
    ],
  });
  expect(JSON.stringify(asked)).not.toContain("model");
  await dialog.getByTestId("assist-save").click();
  await expect(page.getByTestId("toast").last()).toContainText("Saved in observe mode");
  expect(policy.groups).toHaveLength(1);
});

test("an answer without a model part shows no model block", async ({ page }) => {
  const dialog = await openAdd(page);
  await dialog.getByTestId("assist-text").fill(EXAMPLE);
  await dialog.getByTestId("assist-suggest").click();
  await expect(dialog.getByTestId("assist-checked")).toContainText("1 of 1");
  await expect(dialog.getByTestId("assist-model")).toHaveCount(0);
});

test("a refused or failed model call shows its reason in one short line", async ({ page, policy }) => {
  policy.model = () => modelAnswer({ reason: "BUDGET_EXCEEDED" });
  const dialog = await openAdd(page);
  await dialog.getByTestId("assist-text").fill(EXAMPLE);
  await dialog.getByTestId("assist-suggest").click();
  const block = dialog.getByTestId("assist-model");
  const reason = block.getByTestId("assist-model-reason");
  await expect(block).toHaveAttribute("data-state", "reason");
  await expect(reason).toContainText("Monthly cap reached.");
  await expect(reason).toHaveAttribute("data-code", "BUDGET_EXCEEDED");
  await expect(block.getByTestId("assist-model-use")).toHaveCount(0);
  await expect(dialog.getByTestId("assist-save")).toBeEnabled();
  await expectAccessible(page);

  policy.model = () => modelAnswer({ reason: "DRAFT_ASSIST_DISABLED", provider: "local" });
  await dialog.getByTestId("assist-suggest").click();
  await expect(reason).toContainText("Help with policy drafts is off.");

  policy.model = () => modelAnswer({ reason: "PROVIDER_UNAUTHORIZED" });
  await dialog.getByTestId("assist-suggest").click();
  await expect(reason).toContainText("Provider call failed. Check again.");
  await expect(reason).toContainText("PROVIDER_UNAUTHORIZED");

  policy.model = () => modelAnswer({ used: true, route_detail: "search-v1: <b>enum</b> is too long" });
  await dialog.getByTestId("assist-suggest").click();
  await expect(block).toHaveAttribute("data-state", "refused");
  await expect(reason).toContainText("Suggested route is invalid: search-v1: <b>enum</b> is too long");
  await expect(block.locator("b")).toHaveCount(0);
  await expect(block.getByTestId("assist-model-use")).toHaveCount(0);
});

test("fields and buttons of the endpoint screens share a line", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/app/endpoints?route=search-v1");
  await settled(page);
  await page.getByTestId("route-drawer").getByTestId("rate-limit-toggle").check();
  const routes = await fieldRows(page);
  expect(routes.findings).toEqual([]);
  expect(routes.rows).toBeGreaterThanOrEqual(2);
  const query = await page.getByTestId("route-query").boundingBox();
  const search = await page.getByTestId("route-search-submit").boundingBox();
  const add = await page.getByTestId("route-add").boundingBox();
  expect(Math.abs((query?.y ?? 0) - (search?.y ?? -9))).toBeLessThanOrEqual(1);
  expect(Math.abs((query?.y ?? 0) - (add?.y ?? -9))).toBeLessThanOrEqual(1);
  expect(Math.abs((query?.height ?? 0) - (search?.height ?? -9))).toBeLessThanOrEqual(1);

  await page.goto("/app/endpoints?view=try");
  await settled(page);
  await page.getByTestId("try-header-add").click();
  const tried = await fieldRows(page);
  expect(tried.findings).toEqual([]);
  expect(tried.rows).toBeGreaterThanOrEqual(2);
  const method = await page.getByTestId("try-method").boundingBox();
  const path = await page.getByTestId("try-path").boundingBox();
  expect(Math.abs((method?.y ?? 0) - (path?.y ?? -9))).toBeLessThanOrEqual(1);
});

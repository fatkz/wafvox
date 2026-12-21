import { setTimeout as sleep } from "node:timers/promises";
import type { Page, Request, Route } from "@playwright/test";
import { expect, expectAccessible, test as base } from "./fixtures";
import { Workspace, settled } from "./sample";

type Json = Record<string, unknown>;

const NOW = "2026-12-18T09:00:00Z";
const MARKER = "<b>typed-only-here</b>";

function route(id: string, method: string, path: string, mode: string): Json {
  return {
    id,
    method,
    path,
    mode,
    query: [{ name: "q", type: "string", required: true, multi: false, max_length: 100, deny: ["html_tag"] }],
    additional_query: "reject",
  };
}

function verdict(change: Json = {}): Json {
  return {
    action: "allow",
    would_action: "allow",
    route_id: "search-v1",
    origin: "none",
    severity: "",
    reason_code: "",
    rule_id: "",
    field: "",
    client_status: 200,
    ...change,
  };
}

class Policy {
  revision = 12;
  routes: Json[] = [
    route("search-v1", "GET", "/search", "enforce"),
    route("login-v1", "POST", "/api/login", "observe"),
    route("catalog-v1", "GET", "/catalog", "enforce"),
  ];
  bulk: Json[] = [];
  simulated: Json[] = [];
  samplesRead = 0;
  delay = 0;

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
      /\/api\/v1\/orgs\/[^/]+\/sites\/[^/]+\/policy\/(draft|draft\/modes|simulate|simulate\/samples)(\?.*)?$/,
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

  private async handle(handled: Route): Promise<void> {
    const request = handled.request();
    const path = new URL(request.url()).pathname;
    const body = request.postData() ? (JSON.parse(request.postData() ?? "{}") as Json) : {};
    if (path.endsWith("/policy/draft")) {
      return this.answer(handled, this.draft());
    }
    if (path.endsWith("/draft/modes")) {
      this.bulk.push(body);
      if (body.revision !== this.revision) {
        return this.answer(
          handled,
          { error: "conflict", code: "DRAFT_CHANGED", revision: this.revision, request_id: "req-bulk" },
          409,
        );
      }
      const wanted = body.routes as string[];
      if (wanted.some((id) => !this.routes.some((item) => item.id === id))) {
        return this.answer(
          handled,
          { error: "not_found", code: "ROUTE_UNKNOWN", request_id: "req-bulk" },
          404,
        );
      }
      let changed = 0;
      this.routes = this.routes.map((item) => {
        if (!wanted.includes(String(item.id)) || item.mode === body.mode) {
          return item;
        }
        changed += 1;
        return { ...item, mode: body.mode };
      });
      if (changed > 0) {
        this.revision += 1;
      }
      return this.answer(handled, { changed, draft: this.draft() });
    }
    if (path.endsWith("/simulate/samples")) {
      this.samplesRead += 1;
      return this.answer(handled, {
        items: [
          {
            id: "smp_01J00000000000000000000001",
            route_id: "login-v1",
            at: NOW,
            redactions: 1,
            truncated: false,
            field: { name: "user", location: "body" },
            request: {
              method: "POST",
              path: "/api/login",
              query: [],
              body: { user: "ada ***" },
              content_type: "application/json",
            },
          },
        ],
      });
    }
    this.simulated.push(body);
    if (this.delay > 0) {
      await sleep(this.delay);
    }
    const probe = (body.requests as Json[])[0] ?? {};
    const query = (probe.query as { name: string; value: string }[] | undefined) ?? [];
    const tagged = query.some((pair) => pair.value.includes("<"));
    return this.answer(handled, {
      results: [
        {
          name: "",
          draft: tagged
            ? verdict({
                action: "block",
                would_action: "block",
                reason_code: "QUERY_HTML_TAG",
                field: "query.q",
                rule_id: "policy.deny",
                client_status: 403,
              })
            : verdict(),
          active: tagged
            ? verdict({ would_action: "block", reason_code: "QUERY_HTML_TAG", field: "query.q" })
            : verdict(),
          changed: tagged,
        },
      ],
    });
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

function row(page: Page, id: string) {
  return page.getByTestId("routes-table").locator("tr", { hasText: id });
}

test("selected routes change mode together in one draft change and the count of changed routes is shown", async ({
  page,
  policy,
}) => {
  await page.goto("/app/endpoints");
  await settled(page);
  await expect(page.getByTestId("route-selected")).toContainText("0");
  await expect(page.getByTestId("route-bulk-observe")).toBeDisabled();
  await page.getByTestId("route-query").fill("search");
  await page.getByTestId("route-search-submit").click();
  await expect(page.getByTestId("routes-table").locator("tbody tr")).toHaveCount(1);
  await page.getByTestId("route-select-all").check();
  await expect(page.getByTestId("route-selected")).toContainText("1");
  await page.getByTestId("route-query").fill("");
  await page.getByTestId("route-search-submit").click();
  await expect(page.getByTestId("routes-table").locator("tbody tr")).toHaveCount(3);
  await expect(row(page, "search-v1").getByTestId("route-select")).toBeChecked();
  await expect(row(page, "catalog-v1").getByTestId("route-select")).not.toBeChecked();
  await expect(page.getByTestId("route-select-all")).not.toBeChecked();
  await row(page, "login-v1").getByTestId("route-select").check();
  await expect(page.getByTestId("route-selected")).toContainText("2");
  await expectAccessible(page);

  await page.getByTestId("route-bulk-observe").click();
  await expect(page.getByTestId("route-bulk-result")).toContainText("1 of 2");
  expect(policy.bulk).toEqual([{ revision: 12, mode: "observe", routes: ["search-v1", "login-v1"] }]);
  await expect(page.getByTestId("draft-revision")).toContainText("13");
  await expect(page.getByTestId("route-selected")).toContainText("0");
  await expect(row(page, "search-v1")).toContainText("Observe");
  await expect(row(page, "catalog-v1")).toContainText("Enforce");

  await page.getByTestId("route-select-all").check();
  await expect(page.getByTestId("route-selected")).toContainText("3");
  await page.getByTestId("route-bulk-enforce").click();
  await expect(page.getByTestId("route-bulk-result")).toContainText("2 of 3");
  expect(policy.bulk.at(-1)).toEqual({
    revision: 13,
    mode: "enforce",
    routes: ["search-v1", "login-v1", "catalog-v1"],
  });
  for (const id of ["search-v1", "login-v1", "catalog-v1"]) {
    await expect(row(page, id)).toContainText("Enforce");
  }
});

test("a bulk change on a stale draft is refused as a whole and the draft is reloaded", async ({
  page,
  policy,
}) => {
  await page.goto("/app/endpoints");
  await settled(page);
  await row(page, "catalog-v1").getByTestId("route-select").check();
  policy.revision = 20;
  await page.getByTestId("route-bulk-observe").click();
  await expect(page.getByTestId("route-bulk-error")).toHaveAttribute("data-code", "DRAFT_CHANGED");
  await expect(page.getByTestId("route-bulk-result")).toHaveCount(0);
  await expect(page.getByTestId("draft-revision")).toContainText("20");
  await expect(row(page, "catalog-v1")).toContainText("Enforce");
  await expect(row(page, "catalog-v1").getByTestId("route-select")).toBeChecked();
  await page.getByTestId("route-bulk-observe").click();
  await expect(page.getByTestId("route-bulk-result")).toContainText("1 of 1");
  expect(policy.bulk.map((item) => item.revision)).toEqual([12, 20]);
});

test("a role without policy write sees no selection and no bulk actions", async ({
  page,
  backend,
  policy,
}) => {
  const membership = backend.memberships[0];
  if (membership) {
    membership.role = "read_only";
  }
  await page.goto("/app/endpoints");
  await settled(page);
  await expect(page.getByTestId("routes-table")).toBeVisible();
  await expect(page.getByTestId("route-select")).toHaveCount(0);
  await expect(page.getByTestId("route-bulk")).toHaveCount(0);
  expect(policy.bulk).toEqual([]);
});

test("the try console compares draft and published decisions without storing or forwarding typed values", async ({
  page,
  policy,
}) => {
  const outgoing: Request[] = [];
  page.on("request", (request) => outgoing.push(request));
  await page.goto("/app/endpoints?view=try");
  await settled(page);
  await expect(page.getByTestId("try-request")).toBeVisible();
  await page.getByTestId("try-start").selectOption("route:search-v1");
  await expect(page.getByTestId("try-path")).toHaveValue("/search");
  await expect(page.getByTestId("try-query-name")).toHaveValue("q");
  await page.getByTestId("try-query-value").fill(MARKER);
  await page.getByTestId("try-header-add").click();
  await page.getByTestId("try-header-name").fill("X-Trace");
  await page.getByTestId("try-header-value").fill("abc");
  await page.getByTestId("try-run").click();

  await expect(page.getByTestId("try-draft-action")).toContainText("Blocked");
  await expect(page.getByTestId("try-draft-status")).toContainText("403");
  await expect(page.getByTestId("try-draft-reason")).toContainText("QUERY_HTML_TAG");
  await expect(page.getByTestId("try-draft-field")).toContainText("query.q");
  await expect(page.getByTestId("try-draft-rule")).toContainText("policy.deny");
  await expect(page.getByTestId("try-active-action")).toContainText("Observed");
  await expect(page.getByTestId("try-active-status")).toContainText("200");
  await expect(page.getByTestId("try-changed")).toContainText("Yes");
  expect(policy.simulated).toEqual([
    {
      requests: [
        {
          method: "GET",
          path: "/search",
          query: [{ name: "q", value: MARKER }],
          headers: { "X-Trace": "abc" },
        },
      ],
    },
  ]);
  await expectAccessible(page);

  const carrying = outgoing.filter(
    (request) =>
      request.url().includes("typed-only-here") || (request.postData() ?? "").includes("typed-only-here"),
  );
  expect(carrying.map((request) => `${request.method()} ${new URL(request.url()).pathname}`)).toEqual([
    expect.stringMatching(/^POST \/api\/v1\/orgs\/[^/]+\/sites\/[^/]+\/policy\/simulate$/),
  ]);
  expect(page.url()).not.toContain("typed-only-here");
  const stored = await page.evaluate(() =>
    JSON.stringify({ ...window.localStorage, ...window.sessionStorage }),
  );
  expect(stored).not.toContain("typed-only-here");
});

test("the try console sends JSON and form bodies, checks input before sending and starts from a masked sample", async ({
  page,
  policy,
}) => {
  await page.goto("/app/endpoints?view=try");
  await settled(page);
  await page.getByTestId("try-path").fill("/search?q=1");
  await page.getByTestId("try-run").click();
  await expect(page.getByTestId("try-path")).toHaveAttribute("aria-invalid", "true");
  expect(policy.simulated).toEqual([]);

  await page.getByTestId("try-method").selectOption("POST");
  await page.getByTestId("try-path").fill("/api/login");
  await page.getByTestId("try-body-kind").selectOption("json");
  await page.getByTestId("try-body").fill("[1, 2]");
  await page.getByTestId("try-run").click();
  await expect(page.getByTestId("try-body")).toHaveAttribute("aria-invalid", "true");
  expect(policy.simulated).toEqual([]);
  await page.getByTestId("try-body").fill('{"user": "ada", "remember": true}');
  await page.getByTestId("try-run").click();
  await expect(page.getByTestId("try-result")).toBeVisible();
  expect(policy.simulated.at(-1)).toEqual({
    requests: [
      {
        method: "POST",
        path: "/api/login",
        query: [],
        body: { user: "ada", remember: true },
        content_type: "application/json",
      },
    ],
  });

  await page.getByTestId("try-header-add").click();
  await page.getByTestId("try-header-name").fill("Content-Type");
  await page.getByTestId("try-run").click();
  await expect(page.getByTestId("try-header-error")).toBeVisible();
  expect(policy.simulated).toHaveLength(1);
  await page.getByTestId("try-header-remove").click();

  await page.getByTestId("try-body-kind").selectOption("form");
  await page.getByTestId("try-body").fill("tag=a\ntag=b\nuser=ada lovelace");
  policy.delay = 600;
  const answered = page.waitForResponse(/\/policy\/simulate$/);
  await page.getByTestId("try-run").click();
  await expect.poll(() => policy.simulated.length).toBe(2);
  expect(policy.simulated.at(-1)).toEqual({
    requests: [
      {
        method: "POST",
        path: "/api/login",
        query: [],
        body: { tag: ["a", "b"], user: "ada lovelace" },
        content_type: "application/x-www-form-urlencoded",
      },
    ],
  });

  expect(policy.samplesRead).toBe(1);
  await page.getByTestId("try-start").selectOption("sample:smp_01J00000000000000000000001");
  await expect(page.getByTestId("try-masked")).toBeVisible();
  await expect(page.getByTestId("try-method")).toHaveValue("POST");
  await expect(page.getByTestId("try-path")).toHaveValue("/api/login");
  await expect(page.getByTestId("try-body-kind")).toHaveValue("json");
  await expect(page.getByTestId("try-body")).toHaveValue(/ada \*\*\*/);
  await answered;
  await expect(page.getByTestId("try-result")).toHaveCount(0);
  await expect(page.getByTestId("try-run")).toBeEnabled();
});

test("a role without audit read can try requests but is not offered recent samples", async ({
  page,
  backend,
  policy,
}) => {
  const membership = backend.memberships[0];
  if (membership) {
    membership.role = "developer";
  }
  await page.goto("/app/endpoints?view=try");
  await settled(page);
  await expect(page.getByTestId("try-start").locator("option[value^='sample:']")).toHaveCount(0);
  await expect(page.getByTestId("try-start").locator("option[value^='route:']")).toHaveCount(3);
  expect(policy.samplesRead).toBe(0);
  await page.getByTestId("try-start").selectOption("route:catalog-v1");
  await page.getByTestId("try-run").click();
  await expect(page.getByTestId("try-draft-action")).toContainText("Allowed");
});

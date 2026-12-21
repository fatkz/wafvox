import { readFile } from "node:fs/promises";
import type { Page, Request, Route } from "@playwright/test";
import { expect, expectAccessible, test as base } from "./fixtures";
import { Workspace, settled } from "./sample";

type Json = Record<string, unknown>;

const NOW = "2026-12-18T09:00:00Z";

const SWAGGER = [
  'swagger: "2.0"',
  "info: {title: Legacy shop, version: '9'}",
  "basePath: /api",
  "paths:",
  "  /search:",
  "    get:",
  "      parameters:",
  "        - {name: q, in: query, required: true, type: string}",
  '        - {$ref: "https://refs.example.invalid/params.yaml#/trace"}',
  "  /orders:",
  "    post:",
  "      parameters:",
  "        - {name: body, in: body, schema: {type: object, properties: {sku: {type: string}}}}",
].join("\n");

const EXPORTED: Json = {
  openapi: "3.1.0",
  info: { title: "shop.example.com", version: "draft-12" },
  "x-wafvox-source": { kind: "draft", revision: 12 },
  paths: {
    "/search": {
      get: {
        operationId: "search-v1",
        "x-wafvox-id": "search-v1",
        "x-wafvox-mode": "enforce",
        responses: {},
      },
    },
  },
};

function route(id: string, method: string, path: string, mode: string): Json {
  return { id, method, path, mode, query: [], additional_query: "reject" };
}

class Policy {
  revision = 12;
  routes: Json[] = [route("search-v1", "GET", "/search", "enforce")];
  imports: Json[] = [];
  exports: string[] = [];
  stale = false;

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
      /\/api\/v1\/orgs\/[^/]+\/sites\/[^/]+\/policy\/(draft|import\/openapi|export\/openapi)(\?.*)?$/,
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

  private preview(body: Json): Json {
    const swagger = String(body.document).startsWith("swagger");
    const mode = body.mode === "enforce" ? "enforce" : "observe";
    return {
      title: swagger ? "Legacy shop" : "Shop",
      version: "9",
      format: swagger ? "swagger" : "openapi",
      format_version: swagger ? "2.0" : "3.1.0",
      routes: [
        route("create-order-v1", "POST", "/api/orders", mode),
        route("search-v2", "GET", "/api/search", mode),
      ],
      unsupported: [{ pointer: "/paths/~1search/get/parameters/1", code: "remote_ref", detail: "x" }],
      conflicts: [{ pointer: "/paths/~1legacy/get", code: "route_conflict", detail: "x" }],
      truncated: swagger,
      applied: false,
      added: [],
      revision: this.revision,
    };
  }

  private async handle(handled: Route): Promise<void> {
    const request = handled.request();
    const url = new URL(request.url());
    if (url.pathname.endsWith("/policy/draft")) {
      return this.answer(handled, this.draft());
    }
    if (url.pathname.endsWith("/export/openapi")) {
      this.exports.push(url.search);
      return this.answer(handled, EXPORTED);
    }
    const body = JSON.parse(request.postData() ?? "{}") as Json;
    this.imports.push(body);
    const result = this.preview(body);
    if (!body.apply) {
      return this.answer(handled, result);
    }
    if (this.stale || body.revision !== this.revision) {
      return this.answer(
        handled,
        { error: "conflict", code: "DRAFT_CHANGED", revision: this.revision, request_id: "req-import" },
        409,
      );
    }
    const added = result.routes as Json[];
    this.routes = [...this.routes, ...added];
    this.revision += 1;
    return this.answer(handled, {
      ...result,
      applied: true,
      added: added.map((item) => item.id),
      revision: this.revision,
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

test("a Swagger document is previewed with warnings and conflicts, then added to the draft only", async ({
  page,
  policy,
}) => {
  const outgoing: Request[] = [];
  page.on("request", (request) => outgoing.push(request));
  await page.goto("/app/endpoints");
  await settled(page);
  await page.getByTestId("openapi-import-open").click();
  const dialog = page.getByTestId("openapi-dialog");
  await expect(dialog).toBeVisible();
  await dialog.getByTestId("openapi-document").fill(SWAGGER);
  await dialog.getByTestId("openapi-mode").selectOption("enforce");
  await dialog.getByTestId("openapi-preview-submit").click();
  const preview = dialog.getByTestId("openapi-preview");
  await expect(preview.getByTestId("openapi-source")).toContainText("Swagger 2.0, converted");
  await expect(preview.getByTestId("openapi-routes").locator("li")).toHaveCount(2);
  await expect(preview.getByTestId("openapi-routes")).toContainText("/api/orders");
  await expect(preview.getByTestId("openapi-warnings").locator("[data-code=remote_ref]")).toContainText(
    "External reference, not downloaded",
  );
  await expect(preview.getByTestId("openapi-conflicts")).toContainText("Route already exists");
  await expect(preview.getByTestId("openapi-truncated")).toContainText("only the first 1,000");
  await expectAccessible(page);
  expect(policy.imports).toEqual([{ document: SWAGGER, mode: "enforce", apply: false }]);
  expect(policy.revision).toBe(12);

  await dialog.getByTestId("openapi-apply").click();
  await expect(dialog).toBeHidden();
  expect(policy.imports.at(-1)).toEqual({ document: SWAGGER, mode: "enforce", apply: true, revision: 12 });
  await expect(page.getByTestId("draft-revision")).toContainText("13");
  await expect(page.getByTestId("routes-table")).toContainText("create-order-v1");
  await expect(page.getByTestId("routes-table")).toContainText("search-v2");
  expect(outgoing.filter((request) => request.url().includes("example.invalid"))).toEqual([]);
  expect(
    outgoing.filter((request) => /\/versions|\/rollout/.test(request.url()) && request.method() !== "GET"),
  ).toEqual([]);
});

test("a file is read locally, an oversized one is refused before any request", async ({ page, policy }) => {
  await page.goto("/app/endpoints");
  await settled(page);
  await page.getByTestId("openapi-import-open").click();
  const dialog = page.getByTestId("openapi-dialog");
  await dialog.getByTestId("openapi-file").setInputFiles({
    name: "huge.yaml",
    mimeType: "application/yaml",
    buffer: Buffer.alloc((1 << 20) + 1, "a"),
  });
  await expect(dialog.getByTestId("openapi-notice")).toContainText("exceeds 1 MiB");
  await expect(dialog.getByTestId("openapi-document")).toHaveValue("");
  await dialog.getByTestId("openapi-preview-submit").click();
  await expect(dialog.getByTestId("openapi-notice")).toContainText("Choose a file or paste a document.");
  expect(policy.imports).toEqual([]);

  const document = JSON.stringify({ openapi: "3.1.0", info: { title: "Shop", version: "1" }, paths: {} });
  await dialog.getByTestId("openapi-file").setInputFiles({
    name: "shop.json",
    mimeType: "application/json",
    buffer: Buffer.from(document),
  });
  await expect(dialog.getByTestId("openapi-document")).toHaveValue(document);
  await dialog.getByTestId("openapi-preview-submit").click();
  await expect(dialog.getByTestId("openapi-source")).toContainText("OpenAPI 3.1.0");
  await expect(dialog.getByTestId("openapi-truncated")).toHaveCount(0);
  expect(policy.imports).toEqual([{ document, mode: "observe", apply: false }]);
});

test("applying onto a changed draft is refused and nothing is added", async ({ page, policy }) => {
  await page.goto("/app/endpoints");
  await settled(page);
  await page.getByTestId("openapi-import-open").click();
  const dialog = page.getByTestId("openapi-dialog");
  await dialog.getByTestId("openapi-document").fill(SWAGGER);
  await dialog.getByTestId("openapi-preview-submit").click();
  await expect(dialog.getByTestId("openapi-preview")).toBeVisible();
  policy.stale = true;
  await dialog.getByTestId("openapi-apply").click();
  await expect(dialog.getByTestId("openapi-error")).toHaveAttribute("data-code", "DRAFT_CHANGED");
  await expect(dialog).toBeVisible();
  expect(policy.routes).toHaveLength(1);
  expect(policy.revision).toBe(12);
});

test("a role without policy write can preview but cannot apply", async ({ page, backend, policy }) => {
  const membership = backend.memberships[0];
  if (membership) {
    membership.role = "read_only";
  }
  await page.goto("/app/endpoints");
  await settled(page);
  await page.getByTestId("openapi-import-open").click();
  const dialog = page.getByTestId("openapi-dialog");
  await dialog.getByTestId("openapi-document").fill(SWAGGER);
  await dialog.getByTestId("openapi-preview-submit").click();
  await expect(dialog.getByTestId("openapi-readonly")).toBeVisible();
  await expect(dialog.getByTestId("openapi-apply")).toHaveCount(0);
  expect(policy.imports.every((item) => item.apply === false)).toBe(true);
});

test("the draft is exported as an OpenAPI 3.1 download", async ({ page, policy }) => {
  await page.goto("/app/endpoints");
  await settled(page);
  const downloading = page.waitForEvent("download");
  await page.getByTestId("openapi-export").click();
  const download = await downloading;
  expect(download.suggestedFilename()).toBe("draft-12.openapi.json");
  const saved = await download.path();
  expect(JSON.parse(await readFile(saved, "utf8"))).toEqual(EXPORTED);
  expect(policy.exports).toEqual([""]);
});

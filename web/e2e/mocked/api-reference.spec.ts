import { readFileSync } from "node:fs";
import type { Page, Route } from "@playwright/test";
import { ORG } from "./backend";
import { expect, expectAccessible, test } from "./fixtures";

const turkish = JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;
const MARKUP = `<img src=x onerror="document.title='owned'">`;

const ERROR = { $ref: "#/components/schemas/Error" };

const DOCUMENT = {
  openapi: "3.1.0",
  info: { title: "Management API", version: "1" },
  tags: [
    { name: "Projects and sites", description: "Projects, environments and sites." },
    { name: "Alerts", description: "Alert rules." },
    { name: "Firewall connectors", description: "Connectors." },
  ],
  paths: {
    "/api/v1/orgs/{org}/projects": {
      get: {
        tags: ["Projects and sites"],
        summary: "List projects",
        operationId: "fleetListProjects",
        "x-permission": "project.read",
        "x-auth": "organization",
        security: [{ session: [] }, { managementKey: [] }],
        parameters: [
          { $ref: "#/components/parameters/Organization" },
          { name: "limit", in: "query", required: false, schema: { type: "integer" } },
        ],
        responses: {
          "200": {
            description: "OK",
            content: {
              "application/json": {
                schema: { type: "array", items: { $ref: "#/components/schemas/Project" } },
              },
            },
          },
          "404": {
            description: "Not found",
            content: {
              "application/json": {
                schema: { ...ERROR, properties: { code: { enum: ["ORGANIZATION_UNKNOWN"] } } },
              },
            },
          },
        },
      },
      post: {
        tags: ["Projects and sites"],
        summary: "Create a project",
        operationId: "fleetCreateProject",
        "x-permission": "project.write",
        "x-auth": "organization-wide",
        security: [{ session: [], csrf: [] }, { managementKey: [] }],
        parameters: [{ $ref: "#/components/parameters/Organization" }],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: { name: { type: ["string", "null"] } },
                additionalProperties: false,
              },
            },
          },
        },
        responses: {
          "201": {
            description: "Created",
            content: { "application/json": { schema: { $ref: "#/components/schemas/Project" } } },
          },
          "403": {
            description: "Forbidden",
            content: {
              "application/json": {
                schema: {
                  ...ERROR,
                  properties: { code: { enum: ["CSRF_REJECTED", "ENVIRONMENT_SCOPE_DENIED"] } },
                },
              },
            },
          },
        },
      },
    },
    "/api/v1/orgs/{org}/alert-rules/{id}": {
      delete: {
        tags: ["Alerts"],
        summary: `Delete an alert rule ${MARKUP}`,
        operationId: "alertsDeleteRule",
        "x-permission": "org.update",
        "x-auth": "organization-wide",
        "x-session-only": true,
        security: [{ session: [], csrf: [] }],
        parameters: [
          { $ref: "#/components/parameters/Organization" },
          { name: "id", in: "path", required: true, schema: { type: "string" } },
        ],
        responses: { "204": { description: "No content" } },
      },
    },
    "/management/v1/connectors": {
      get: {
        tags: ["Firewall connectors"],
        summary: "List firewall connectors",
        operationId: "manageListConnectors",
        "x-permission": "connector.read",
        "x-auth": "organization-header",
        security: [{ session: [] }, { managementKey: [] }],
        parameters: [{ $ref: "#/components/parameters/OrganizationHeader" }],
        responses: {
          "200": { description: "OK", content: { "application/json": { schema: { type: "object" } } } },
        },
      },
    },
  },
  components: {
    parameters: {
      Organization: { name: "org", in: "path", required: true, schema: { type: "string", format: "uuid" } },
      OrganizationHeader: {
        name: "X-Waf-Organization",
        in: "header",
        required: true,
        schema: { type: "string" },
      },
    },
    schemas: {
      Error: { type: "object", required: ["error", "request_id"], properties: { code: { type: "string" } } },
      Project: {
        type: "object",
        required: ["id", "name"],
        properties: { id: { type: "string" }, name: { type: "string" }, created_at: { type: "string" } },
      },
    },
  },
};

async function serveDocument(page: Page, fail = 0): Promise<string[]> {
  const served: string[] = [];
  let failures = fail;
  await page.route(/\/api\/v1\/openapi\.(json|yaml)$/, async (route: Route) => {
    served.push(route.request().method());
    if (failures > 0) {
      failures -= 1;
      await route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({ error: "unavailable", code: "CONTROL_UNAVAILABLE", request_id: "r" }),
      });
      return;
    }
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      headers: { "Cache-Control": "public, max-age=300" },
      body: JSON.stringify(DOCUMENT),
    });
  });
  return served;
}

function operation(page: Page, id: string) {
  return page.getByTestId(`api-op-${id}`);
}

test("the reference groups every endpoint with its permission, parameters, schemas and error codes", async ({
  page,
}) => {
  await serveDocument(page);
  await page.goto("/docs/api");
  await expect(page.getByTestId("page-title")).toHaveText("Management API reference");
  await expect(page.getByRole("link", { name: "Management API", exact: true })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await expect(page.getByTestId("api-download-json")).toHaveAttribute("href", "/api/v1/openapi.json");
  await expect(page.getByTestId("api-download-yaml")).toHaveAttribute("href", "/api/v1/openapi.yaml");
  await expect(page.getByTestId("api-count")).toHaveText("Endpoints shown: 4");
  const projects = page.getByTestId("api-group-Projects and sites");
  await expect(projects.locator("[data-method]")).toHaveText(["GET", "POST"]);

  const create = operation(page, "fleetCreateProject");
  await create.locator("summary").click();
  await expect(create.getByTestId("api-permission")).toHaveText("project.write");
  await expect(create.getByTestId("api-access")).toContainText("not limited to one environment");
  await expect(create.getByTestId("api-body")).toContainText("name");
  await expect(create.getByTestId("api-response-201")).toContainText("Project");
  await expect(create.getByTestId("api-response-201")).toContainText("created_at");
  await expect(create.getByTestId("api-response-403").getByTestId("api-codes")).toHaveText(
    "CSRF_REJECTED · ENVIRONMENT_SCOPE_DENIED",
  );
  await expect(create.getByTestId("api-curl")).toContainText("-X POST");
  await expect(create.getByTestId("api-curl")).toContainText("Authorization: Bearer $WAF_KEY");
  await expect(create.getByTestId("api-curl")).toContainText("--data-binary @body.json");
  await expect(create.getByTestId("api-try-send")).toHaveCount(0);

  const remove = operation(page, "alertsDeleteRule");
  await remove.locator("summary").click();
  await expect(remove.getByTestId("api-access")).toContainText("management keys are refused");
  await expect(remove.getByTestId("api-curl")).toContainText("X-CSRF-Token: $WAF_CSRF");
  await expect(remove.getByTestId("api-curl")).not.toContainText("Authorization");
  await expectAccessible(page);
});

test("the filter narrows the list and says when nothing matches", async ({ page }) => {
  await serveDocument(page);
  await page.goto("/docs/api");
  await page.getByTestId("api-search").fill("connector.read");
  await expect(page.getByTestId("api-count")).toHaveText("Endpoints shown: 1");
  await expect(operation(page, "manageListConnectors")).toBeVisible();
  await expect(operation(page, "fleetListProjects")).toHaveCount(0);
  await page.getByTestId("api-search").fill("no-such-endpoint");
  await expect(page.getByTestId("api-empty")).toBeVisible();
});

test("text from the document is shown as text and never as markup", async ({ page }) => {
  await serveDocument(page);
  await page.goto("/docs/api");
  const remove = operation(page, "alertsDeleteRule");
  await expect(remove.locator("summary")).toContainText(MARKUP);
  await expect(page.locator("article img")).toHaveCount(0);
  await expect(page).not.toHaveTitle("owned");
});

test("signed out, try it asks for a sign-in and sends nothing", async ({ page, backend }) => {
  await serveDocument(page);
  await page.goto("/docs/api");
  const list = operation(page, "fleetListProjects");
  await list.locator("summary").click();
  await expect(list.getByTestId("api-try-signin")).toBeVisible();
  await expect(list.getByTestId("api-try-send")).toHaveCount(0);
  expect(backend.find("GET", /\/projects$/)).toEqual([]);
});

test("signed in, try it sends a same-origin GET with the entered values and shows the answer", async ({
  page,
  backend,
}) => {
  await backend.signIn();
  await serveDocument(page);
  await page.goto("/docs/api");
  const list = operation(page, "fleetListProjects");
  await list.locator("summary").click();
  await list.getByTestId("api-try-send").click();
  await expect(list.getByTestId("api-try-field-path-org")).toHaveAttribute("aria-invalid", "true");
  expect(backend.find("GET", /\/projects$/)).toEqual([]);

  await list.getByTestId("api-try-field-path-org").fill(ORG);
  await list.getByTestId("api-try-field-query-limit").fill("5");
  await expect(list.getByTestId("api-curl")).toContainText(`/api/v1/orgs/${ORG}/projects?limit=5`);
  await list.getByTestId("api-try-send").click();
  await expect(list.getByTestId("api-try-status")).toHaveText("Answer 200");
  await expect(list.getByLabel("Response body")).toContainText('"name": "Store"');
  const sent = backend.find("GET", new RegExp(`/api/v1/orgs/${ORG}/projects$`));
  expect(sent).toHaveLength(1);
  expect(sent[0]?.headers["x-csrf-token"]).toBeUndefined();
  expect(backend.calls.filter((call) => call.method !== "GET")).toEqual([]);

  const connectors = operation(page, "manageListConnectors");
  await connectors.locator("summary").click();
  await connectors.getByTestId("api-try-field-header-X-Waf-Organization").fill(`${ORG}\r\nX-Injected: 1`);
  await connectors.getByTestId("api-try-send").click();
  await expect(connectors.getByTestId("api-try-status")).toHaveText(/Answer \d{3}/);
  await connectors.getByTestId("api-try-field-header-X-Waf-Organization").fill(ORG);
  await connectors.getByTestId("api-try-send").click();
  await expect.poll(() => backend.find("GET", /^\/management\/v1\/connectors$/).length).toBe(2);
  const listed = backend.find("GET", /^\/management\/v1\/connectors$/);
  expect(listed.map((call) => call.headers["x-injected"])).toEqual([undefined, undefined]);
  expect(listed[1]?.headers["x-waf-organization"]).toBe(ORG);
});

test("a failed document load offers a retry that recovers", async ({ page }) => {
  const served = await serveDocument(page, 1);
  await page.goto("/docs/api");
  await expect(page.getByTestId("load-error")).toBeVisible();
  await page.getByTestId("load-retry").click();
  await expect(page.getByTestId("api-count")).toHaveText("Endpoints shown: 4");
  expect(served).toEqual(["GET", "GET"]);
});

test("the reference reads in Turkish", async ({ page, context, baseURL }) => {
  await context.addCookies([{ name: "waf_lang", value: "tr", url: baseURL ?? "" }]);
  await serveDocument(page);
  await page.goto("/docs/api");
  await expect(page.getByTestId("page-title")).toHaveText(turkish["docs.api.title"] ?? "");
  await expect(page.getByTestId("api-count")).toHaveText(
    (turkish["docs.api.count"] ?? "").replace("{n}", "4"),
  );
  const create = operation(page, "fleetCreateProject");
  await create.locator("summary").click();
  await expect(create.getByTestId("api-access")).toHaveText(turkish["docs.api.auth.organization-wide"] ?? "");
  await expectAccessible(page);
});

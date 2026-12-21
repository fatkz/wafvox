import { createHash } from "node:crypto";
import type { Page, Route } from "@playwright/test";
import { expect, expectAccessible, test as base } from "./fixtures";
import { ENVIRONMENT, NOW, Workspace, settled } from "./sample";
import { SITE } from "./backend";

type Json = Record<string, unknown>;

interface AssistantRoute {
  id: string;
  body: { fields: { name: string; deny?: string[]; [key: string]: unknown }[]; [key: string]: unknown };
  response: { fields: string[]; canary_digests?: string[]; secrets?: boolean };
  [key: string]: unknown;
}

interface Put {
  revision: number;
  route: AssistantRoute;
}

const TOKEN = /wvxc-[a-z2-7]{32}/;

function assistant(): AssistantRoute {
  return {
    id: "assistant-v1",
    method: "POST",
    path: "/assistant",
    mode: "observe",
    query: [{ name: "page", type: "integer", required: false, multi: false, minimum: 1, maximum: 10 }],
    additional_query: "reject",
    body: {
      kind: "json",
      max_bytes: 8192,
      required: true,
      additional: "reject",
      fields: [
        { name: "prompt", type: "string", required: true, multi: false, max_length: 2048, deny: ["control"] },
      ],
    },
    response: { fields: ["answer"] },
  };
}

class Policy {
  revision = 12;
  route: AssistantRoute = assistant();
  puts: Put[] = [];

  draft(): Json {
    return {
      revision: this.revision,
      routes: [this.route],
      paranoia: 1,
      anomaly_threshold: 5,
      updated_at: NOW,
      updated_by: "u1",
    };
  }

  async install(page: Page): Promise<void> {
    await page.route(
      /\/api\/v1\/orgs\/[^/]+\/sites\/[^/]+\/policy\/draft(\/routes\/[^/?]+)?(\?.*)?$/,
      (handled) => this.handle(handled),
    );
    await page.route(/\/api\/v1\/orgs\/[^/]+\/events(\?.*)?$/, (handled) =>
      handled.fulfill({
        status: 200,
        contentType: "application/json; charset=utf-8",
        body: JSON.stringify({ items: [refusal()], next_before: null }),
      }),
    );
  }

  private async handle(handled: Route): Promise<void> {
    const request = handled.request();
    if (request.method() === "PUT") {
      const body: Put = JSON.parse(request.postData() ?? "{}");
      this.puts.push(body);
      if (body.revision !== this.revision) {
        return handled.fulfill({
          status: 409,
          contentType: "application/json; charset=utf-8",
          body: JSON.stringify({ error: "conflict", code: "DRAFT_CHANGED", request_id: "req-put" }),
        });
      }
      this.route = body.route;
      this.revision += 1;
    }
    return handled.fulfill({
      status: 200,
      contentType: "application/json; charset=utf-8",
      body: JSON.stringify(this.draft()),
    });
  }
}

function refusal(): Json {
  return {
    id: 201,
    environment_id: ENVIRONMENT,
    site_id: SITE,
    agent_id: "55555555-5555-4555-8555-555555555555",
    request_id: "req-prompt-201",
    decision_id: "dec-prompt-201",
    route_id: "assistant-v1",
    policy_version: "rev-7",
    mode: "enforce",
    action: "block",
    would_action: "block",
    origin: "security",
    severity: "HIGH",
    reason_code: "SECURITY_PROMPT_INJECTION",
    rule_id: "prompt-prompt-v1",
    field: "body.prompt",
    http_status: 403,
    client_address: "203.0.113.7",
    session_ref: "",
    subject_ref: "",
    at: NOW,
    received_at: NOW,
  };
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

test("a text field is marked as model input and the class reaches the draft without dropping other classes", async ({
  page,
  policy,
}) => {
  await page.goto("/app/endpoints?route=assistant-v1");
  await settled(page);
  const section = page.getByTestId("model-input");
  const toggle = section.getByTestId("model-input-body.prompt");
  await expect(toggle).toHaveAttribute("aria-checked", "false");
  await expect(section.getByTestId("model-input-query.page")).toHaveCount(0);
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-checked", "true");
  await expect(section).toContainText("SECURITY_PROMPT_INJECTION");
  expect(policy.puts).toHaveLength(1);
  expect(policy.puts[0]?.revision).toBe(12);
  expect(policy.puts[0]?.route.body.fields[0]?.deny).toEqual(["control", "prompt_injection"]);
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-checked", "false");
  expect(policy.puts[1]?.revision).toBe(13);
  expect(policy.puts[1]?.route.body.fields[0]?.deny).toEqual(["control"]);
  await expectAccessible(page);
});

test("a text field is offered to the model with a purpose and taken back", async ({ page, policy }) => {
  await page.goto("/app/endpoints?route=assistant-v1");
  await settled(page);
  const review = page.getByTestId("model-input").getByTestId("model-review");
  await expect(review.getByTestId("model-review-query.page-reason")).toBeVisible();
  await expect(review.getByTestId("model-review-query.page-switch")).toHaveCount(0);
  const toggle = review.getByTestId("model-review-body.prompt-switch");
  const state = review.getByTestId("model-review-body.prompt-state");
  await expect(toggle).toHaveAttribute("aria-checked", "false");
  await expect(state).toHaveText("Route description");
  await toggle.click();
  const purpose = review.getByTestId("model-review-body.prompt-purpose");
  const save = review.getByTestId("model-review-body.prompt-save");
  await save.click();
  await expect(purpose).toHaveAttribute("aria-invalid", "true");
  expect(policy.puts).toHaveLength(0);
  await purpose.fill("  Free text product search term  ");
  await save.click();
  await expect.poll(() => policy.puts.length).toBe(1);
  expect(policy.puts[0]?.revision).toBe(12);
  expect(policy.puts[0]?.route.body.fields[0]).toMatchObject({
    name: "prompt",
    deny: ["control"],
    review: true,
    purpose: "Free text product search term",
  });
  await expect(state).toHaveText("Own purpose");
  await expect(toggle).toHaveAttribute("aria-checked", "true");
  await expect(purpose).toHaveValue("Free text product search term");
  await expectAccessible(page);
  await toggle.click();
  await expect.poll(() => policy.puts.length).toBe(2);
  expect(policy.puts[1]?.revision).toBe(13);
  const field = policy.puts[1]?.route.body.fields[0];
  expect(field?.deny).toEqual(["control"]);
  expect(field).not.toHaveProperty("review");
  expect(field).not.toHaveProperty("purpose");
  await expect(state).toHaveText("Route description");
  await expect(toggle).toHaveAttribute("aria-checked", "false");
  await expect(purpose).toHaveCount(0);
});

test("a role without policy write sees the purpose of an offered field but cannot change it", async ({
  page,
  backend,
  policy,
}) => {
  const membership = backend.memberships[0];
  if (membership) {
    membership.role = "read_only";
  }
  const [prompt] = policy.route.body.fields;
  policy.route.body.fields = [
    { ...prompt, name: "prompt", review: true, purpose: "Free text product search term" },
  ];
  await page.goto("/app/endpoints?route=assistant-v1");
  await settled(page);
  const review = page.getByTestId("model-review");
  await expect(review.getByTestId("model-review-body.prompt-state")).toHaveText("Own purpose");
  await expect(review.getByTestId("model-review-body.prompt")).toContainText("Free text product search term");
  await expect(review.getByTestId("model-review-body.prompt-switch")).toHaveCount(0);
  await expect(review.getByTestId("model-review-body.prompt-purpose")).toHaveCount(0);
  expect(policy.puts).toHaveLength(0);
});

test("a canary token is shown once and only its digest is sent to the server", async ({ page, policy }) => {
  await page.goto("/app/endpoints?route=assistant-v1");
  await settled(page);
  const section = page.getByTestId("model-input");
  await expect(section.getByTestId("model-input-canaries")).toContainText("0");
  await section.getByTestId("model-input-canary-add").click();
  const shown = section.getByTestId("model-input-canary-token");
  await expect(shown).toContainText(TOKEN);
  const token = ((await shown.textContent()) ?? "").match(TOKEN)?.[0] ?? "";
  expect(policy.puts).toHaveLength(1);
  const sent = JSON.stringify(policy.puts[0]);
  expect(sent).not.toContain(token);
  const response = policy.puts[0]?.route.response;
  expect(response?.fields).toEqual(["answer"]);
  expect(response?.canary_digests).toEqual([`sha256:${createHash("sha256").update(token).digest("hex")}`]);
  await expect(section.getByTestId("model-input-canaries")).toContainText("1");
  await section.getByTestId("model-input-secrets").click();
  await expect(section.getByTestId("model-input-secrets")).toHaveAttribute("aria-checked", "true");
  const last = policy.puts.at(-1)?.route.response;
  expect(last?.secrets).toBe(true);
  expect(last?.canary_digests).toHaveLength(1);
  await page.reload();
  await settled(page);
  await expect(page.getByTestId("model-input")).not.toContainText(token);
});

test("a prompt injection refusal is listed with its reason and field in the events", async ({ page }) => {
  await page.goto("/app/events?reason=SECURITY_PROMPT_INJECTION");
  await settled(page);
  const table = page.getByTestId("events-table");
  await expect(table).toContainText("SECURITY_PROMPT_INJECTION");
  await expect(table).toContainText("body.prompt");
  await expect(table).toContainText("assistant-v1");
});

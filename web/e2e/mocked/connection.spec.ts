import { readFileSync } from "node:fs";
import type { Page, Route } from "@playwright/test";
import { SITE } from "./backend";
import { expect, expectAccessible, test as base } from "./fixtures";
import { THEMES, Workspace, settled, useTheme } from "./sample";

const turkish = JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;
const NOW = "2026-12-18T09:00:00Z";
const TEST_ID = "66666666-6666-4666-8666-666666666666";

type Json = Record<string, unknown>;

function evidence(kind: "allow" | "refuse", arrived: boolean, delta: number): Json {
  const allowed = kind === "allow";
  const problems = !arrived ? ["NOT_ARRIVED"] : [];
  return {
    kind,
    sent: true,
    arrived,
    agent_id: arrived ? "agent-1" : "",
    agent_name: arrived ? "edge-1" : "",
    entry: arrived ? "nginx" : "",
    body_intact: arrived,
    applied: arrived ? (allowed ? "allow" : "block") : "",
    action: arrived ? (allowed ? "allow" : "block") : "",
    would_action: arrived ? (allowed ? "allow" : "block") : "",
    reason_code: arrived && !allowed ? "PROBE_REFUSED" : "",
    rule_id: arrived && !allowed ? "connection-probe-v1" : "",
    route_id: arrived && allowed ? "order-v1" : "",
    mode: "enforce",
    policy_version: "rev-7",
    agent_status: arrived ? (allowed ? 201 : 403) : 0,
    client_status: allowed ? 201 : 403,
    client_code: allowed ? "" : "PROBE_REFUSED",
    request_id: "req_01KCA0010025",
    origin: {
      kind: "counter",
      expected_delta: allowed ? 1 : 0,
      delta,
      forwarded: null,
      ok: delta === (allowed ? 1 : 0),
    },
    problems,
    passed: problems.length === 0,
  };
}

class Connection {
  passes = true;
  ready = false;
  polls = 0;
  calls: { method: string; path: string; body: Json | null }[] = [];
  settings: Json = {
    listener_port: 443,
    probe_path: "",
    probe_content_type: "application/json",
    probe_body: "",
    counter_url: "",
    declared: [],
    updated_at: null,
  };
  latest: Json | null = null;

  test(state: string): Json {
    const finished = state !== "running";
    return {
      id: TEST_ID,
      state,
      failure_code: state === "failed" ? "NOT_ARRIVED" : "",
      entry: "shop.example.com:443",
      path: String(this.settings.probe_path),
      counter: this.settings.counter_url !== "",
      created_at: NOW,
      expires_at: NOW,
      finished_at: finished ? NOW : null,
      result: finished
        ? {
            entry: "shop.example.com:443",
            dialed: "resolved",
            counter: "read",
            requests: [
              evidence("allow", this.passes, this.passes ? 1 : 0),
              evidence("refuse", this.passes, 0),
            ],
            measured: { cdn: false, edge_cache: false, proxy_refusals: !this.passes },
            evidence: { proxy_refusals: this.passes ? [] : ["allow:502"] },
          }
        : null,
    };
  }

  view(): Json {
    return {
      entry: "shop.example.com:443",
      profile: "nginx",
      settings: this.settings,
      latest_test: this.latest,
      readiness: {
        ready: this.ready,
        connection: this.ready,
        connectors: true,
        connector_count: 0,
        required: true,
      },
    };
  }

  coverage(): Json {
    const declared = this.settings.declared as string[];
    return {
      site_id: SITE,
      window_hours: 24,
      from: NOW,
      to: NOW,
      policy_version: "rev-7",
      sources: [{ entry: "nginx", agent_id: "agent-1", agent_name: "edge-1", requests: 1250 }],
      entries: { nginx: 1250 },
      routes: {
        defined: 3,
        with_traffic: 2,
        without_traffic: 1,
        streamed_uninspected: 1,
        items: [],
      },
      unseen: ["edge_cache", "static_files", "cdn", "proxy_refusals"].map((reason) => ({
        reason,
        declared: declared.includes(reason),
        measured: false,
        source: declared.includes(reason) ? "declared" : "none",
        evidence: [],
      })),
      measured_at: null,
    };
  }

  site(): Json {
    return {
      id: SITE,
      environment_id: "e1",
      name: "Shop",
      hostname: "shop.example.com",
      profile: "nginx",
      origin_url: "https://origin.example.com",
      origin_server_name: "",
      verified: true,
      verified_at: NOW,
      enforcement_ready: this.ready,
      created_at: NOW,
      verification: {
        method: "dns_txt",
        dns_name: "_waf.shop.example.com",
        dns_value: "waf-verify-sample",
        http_url: "https://shop.example.com/.well-known/waf/verify",
      },
    };
  }

  async install(page: Page): Promise<void> {
    await page.route(
      new RegExp(
        `/api/v1/orgs/[^/]+/sites/${SITE}(/connection|/connection-tests(/[^/?]+)?|/coverage)?(\\?.*)?$`,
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
    let body: Json | null = null;
    try {
      body = request.postData() ? (JSON.parse(request.postData() ?? "") as Json) : null;
    } catch {
      body = null;
    }
    this.calls.push({ method, path, body });
    if (path === "" && method === "GET") {
      return this.answer(route, this.site());
    }
    if (path === "/connection" && method === "GET") {
      return this.answer(route, this.view());
    }
    if (path === "/connection" && method === "PUT") {
      this.settings = { ...this.settings, ...(body ?? {}), updated_at: NOW };
      return this.answer(route, this.view());
    }
    if (path === "/connection-tests" && method === "POST") {
      this.polls = 0;
      return this.answer(route, this.test("running"), 202);
    }
    if (path === `/connection-tests/${TEST_ID}` && method === "GET") {
      this.polls += 1;
      if (this.polls < 2) {
        return this.answer(route, this.test("running"));
      }
      this.latest = this.test(this.passes ? "passed" : "failed");
      this.ready = this.passes;
      return this.answer(route, this.latest);
    }
    if (path === "/coverage" && method === "GET") {
      return this.answer(route, this.coverage());
    }
    return route.fallback();
  }
}

const test = base.extend<{ connection: Connection }>({
  connection: [
    async ({ context, backend, page }, provide) => {
      const workspace = new Workspace();
      await workspace.install(context);
      await backend.signIn();
      const connection = new Connection();
      await connection.install(page);
      await provide(connection);
    },
    { auto: true },
  ],
});

async function open(page: Page) {
  await page.goto("/app/onboarding");
  await settled(page);
  const step = page.getByTestId("step-connection");
  await expect(step).toHaveAttribute("aria-current", "step");
  await expect(step).toHaveAttribute("data-done", "false");
  const check = step.getByTestId("connection-check");
  await expect(check).toBeVisible();
  return { step, check };
}

async function configure(page: Page) {
  const form = page.getByTestId("connection-form");
  await form.getByTestId("connection-path").fill("/orders");
  await form.getByTestId("connection-body").fill('{"sku":"p-7","quantity":1}');
  await form.getByTestId("connection-counter").fill("https://origin.example.com:9443/__test/counter");
  await form.getByTestId("connection-declared-cdn").check();
  await form.getByTestId("connection-save").click();
}

test("the connection step is done only after a test proved routing and the origin counter", async ({
  page,
  connection,
}) => {
  const { step, check } = await open(page);
  await expect(check.getByTestId("connection-run")).toBeDisabled();
  await expect(check.getByTestId("connection-ready")).toHaveText("Not ready");
  await configure(page);
  const saved = connection.calls.find((call) => call.method === "PUT")?.body;
  expect(saved).toEqual({
    probe_path: "/orders",
    probe_content_type: "application/json",
    probe_body: '{"sku":"p-7","quantity":1}',
    counter_url: "https://origin.example.com:9443/__test/counter",
    declared: ["cdn"],
  });
  await check.getByTestId("connection-run").click();
  await expect(check.getByTestId("connection-state")).toHaveText("Passed", { timeout: 15_000 });
  await expect(check.getByTestId("connection-request-allow")).toHaveAttribute("data-passed", "true");
  await expect(check.getByTestId("connection-arrived-allow")).toHaveText("Agent edge-1 through nginx");
  await expect(check.getByTestId("connection-origin-allow")).toHaveText("Changed by 1, expected 1");
  await expect(check.getByTestId("connection-applied-refuse")).toContainText("PROBE_REFUSED");
  await expect(check.getByTestId("connection-origin-refuse")).toHaveText("Changed by 0, expected 0");
  await expect(step).toHaveAttribute("data-done", "true");
  const coverage = page.getByTestId("coverage");
  await expect(coverage.getByTestId("coverage-defined")).toHaveText("3");
  await expect(coverage.getByTestId("coverage-streamed")).toHaveText("1");
  await expect(coverage.getByTestId("coverage-unseen-cdn")).toHaveAttribute("data-source", "declared");
  await expect(coverage.getByTestId("coverage-unseen-edge_cache")).toHaveAttribute("data-source", "none");
  await expect(coverage.getByTestId("coverage-sources")).toContainText("edge-1");
});

test("a request that never reached an agent of the site keeps the step open", async ({
  page,
  connection,
}) => {
  connection.passes = false;
  const { step, check } = await open(page);
  await configure(page);
  await check.getByTestId("connection-run").click();
  await expect(check.getByTestId("connection-state")).toHaveText("Failed", { timeout: 15_000 });
  await expect(check.getByTestId("connection-arrived-allow")).toHaveText("Reached no agent of this site");
  await expect(check.getByTestId("connection-request-allow")).toContainText("NOT_ARRIVED");
  await expect(step).toHaveAttribute("data-done", "false");
  await expect(check.getByTestId("connection-ready")).toHaveText("Not ready");
});

for (const theme of THEMES) {
  test(`the connection evidence reads in Turkish in the ${theme} theme without an accessibility finding`, async ({
    page,
    context,
    baseURL,
  }) => {
    await useTheme(context, baseURL, theme);
    await context.addCookies([{ name: "waf_lang", value: "tr", url: baseURL ?? "" }]);
    const { check } = await open(page);
    await configure(page);
    await check.getByTestId("connection-run").click();
    await expect(check.getByTestId("connection-state")).toHaveText(turkish["connection.state.passed"] ?? "", {
      timeout: 15_000,
    });
    await expect(page.getByTestId("coverage")).toContainText(turkish["coverage.title"] ?? "");
    await expectAccessible(page);
  });
}

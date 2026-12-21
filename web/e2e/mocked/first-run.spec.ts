import { readFileSync } from "node:fs";
import type { BrowserContext, Page, Route } from "@playwright/test";
import { EMAIL, ORG, PASSWORD, SETUP_CODE } from "./backend";
import type { Backend } from "./backend";
import { FIREWALLS, expect, expectAccessible, test } from "./fixtures";
import { settled } from "./sample";

type Json = Record<string, unknown>;

const english = JSON.parse(readFileSync("locales/en.json", "utf8")) as Record<string, string>;

function text(key: string, values: Record<string, string | number> = {}): string {
  let out = english[key] ?? "";
  for (const [name, value] of Object.entries(values)) {
    out = out.replaceAll(`{${name}}`, String(value));
  }
  return out;
}

const NOW = "2026-12-21T09:00:00Z";
const SITE_ID = "55555555-5555-4555-8555-555555555551";
const SECRET = ["first", "run", "owner", "2026"].join("-");
const TOKEN = ["wafj", "0123456789abcdef", "ab".repeat(32)].join("_");
const APPLICATION = {
  name: "Billing",
  hostname: "billing.example.org",
  origin: "https://billing.internal:8443",
};
const SITE_NAME = "billing";
const SEARCH_ROUTE = {
  id: "search-get-v1",
  method: "GET",
  path: "/search",
  mode: "observe",
  query: [{ name: "q", type: "string", required: true, multi: false }],
  additional_query: "reject",
};

class Installation {
  demo = false;
  calls: { method: string; path: string; body: Json | null }[] = [];
  projects: Json[] = [];
  environments: Json[] = [];
  sites: Json[] = [];
  agents: Json[] = [];
  requests = 0;
  learning = false;
  routes: Json[] = [];
  published: boolean | null = null;
  revision = 0;
  approval = false;

  seed(profile: string, origin = APPLICATION.origin): void {
    this.projects = [{ id: "p9", name: "Billing", created_at: NOW }];
    this.environments = [{ id: "e9", project_id: "p9", name: "test", kind: "test", created_at: NOW }];
    this.sites = [
      this.site(
        { name: APPLICATION.name, hostname: APPLICATION.hostname, profile, origin_url: origin },
        true,
      ),
    ];
  }

  join(): void {
    this.agents = ["agent-1", "agent-2"].map((name, index) => ({
      id: `66666666-6666-4666-8666-66666666666${index + 1}`,
      site_id: SITE_ID,
      name,
      status: "active",
      version: "0.0.0-dev",
      policy_version: "",
      health: "ok",
      enrolled_at: NOW,
      last_seen_at: NOW,
      certificate: null,
      connected: true,
    }));
  }

  confirm(): void {
    const first = this.sites[0];
    if (first) {
      const verified = this.site(first, true);
      this.sites = [
        { ...verified, verification: { ...(verified.verification as Json), method: "operator" } },
      ];
    }
  }

  find(method: string, pattern: RegExp): Json[] {
    return this.calls
      .filter((call) => call.method === method && pattern.test(call.path))
      .map((call) => call.body ?? {});
  }

  async install(context: BrowserContext, backend: Backend): Promise<void> {
    await context.route(/\/api\/v1\/setup$/, (route, request) =>
      request.method() === "GET"
        ? this.answer(route, { needed: backend.setupNeeded, demo: this.demo })
        : route.fallback(),
    );
    await context.route(new RegExp(`/api/v1/orgs/${ORG}/`), (route) => this.handle(route));
  }

  private site(body: Json, verified: boolean): Json {
    const hostname = String(body.hostname);
    return {
      id: SITE_ID,
      environment_id: "e9",
      name: String(body.name),
      hostname,
      profile: String(body.profile),
      verified,
      enforcement_ready: false,
      created_at: NOW,
      origin_url: String(body.origin_url ?? APPLICATION.origin),
      origin_server_name: new URL(String(body.origin_url ?? APPLICATION.origin)).hostname,
      verified_at: verified ? NOW : null,
      verification: {
        method: verified ? "dns_txt" : "",
        dns_name: `_waf-verify.${hostname}`,
        dns_value: "waf-verify-first-run",
        http_url: `https://${hostname}/.well-known/waf/verify`,
      },
    };
  }

  private answer(route: Route, body: unknown, status = 200) {
    return route.fulfill({
      status,
      contentType: "application/json; charset=utf-8",
      body: JSON.stringify(body),
    });
  }

  private async handle(route: Route): Promise<void> {
    const request = route.request();
    const url = new URL(request.url());
    const method = request.method();
    const path = url.pathname.slice(`/api/v1/orgs/${ORG}/`.length);
    const body = request.postData() ? (JSON.parse(request.postData() ?? "{}") as Json) : null;
    this.calls.push({ method, path, body });
    const first = this.sites[0];
    if (path === "projects" && method === "GET") {
      return this.answer(route, this.projects);
    }
    if (path === "projects" && method === "POST") {
      this.projects = [{ id: "p9", name: String(body?.name), created_at: NOW }];
      return this.answer(route, this.projects[0], 201);
    }
    if (path === "projects/p9/environments" && method === "GET") {
      return this.answer(route, this.environments);
    }
    if (path === "projects/p9/environments" && method === "POST") {
      this.environments = [
        { id: "e9", project_id: "p9", name: String(body?.name), kind: String(body?.kind), created_at: NOW },
      ];
      return this.answer(route, this.environments[0], 201);
    }
    if (path === "environments/e9/sites" && method === "GET") {
      return this.answer(route, this.sites);
    }
    if (path === "environments/e9/sites" && method === "POST") {
      this.sites = [this.site(body ?? {}, false)];
      return this.answer(route, this.sites[0], 201);
    }
    if (path === `sites/${SITE_ID}` && method === "GET" && first) {
      return this.answer(route, first);
    }
    if (path === `sites/${SITE_ID}/verify` && method === "POST" && first) {
      if (body?.method === "local_demo") {
        return this.answer(route, { error: "forbidden", code: "DEMO_VERIFICATION_DISABLED" }, 403);
      }
      this.sites = [this.site(first, true)];
      return this.answer(route, this.sites[0]);
    }
    if (path === `sites/${SITE_ID}/join-tokens` && method === "POST") {
      return this.answer(
        route,
        {
          id: "jt1",
          site_id: SITE_ID,
          label: String(body?.label),
          status: "active",
          created_at: NOW,
          created_by: "u1",
          expires_at: "2026-12-22T09:00:00Z",
          max_uses: body?.max_uses ?? null,
          uses: 0,
          last_used_at: null,
          refused_attempts: 0,
          last_refused_at: null,
          revoked_at: null,
          token: TOKEN,
        },
        201,
      );
    }
    if (path === "agents" && method === "GET") {
      return this.answer(route, this.agents);
    }
    if (path === "traffic/summary" && method === "GET") {
      return this.answer(route, {
        from: url.searchParams.get("from") ?? NOW,
        to: url.searchParams.get("to") ?? NOW,
        source: "usage_ledger",
        sampling_rate: 1,
        requests_per_second: 0,
        requests: this.requests,
        allowed: this.requests,
        blocked: 0,
        would_block: 0,
        validation_rejected: 0,
        security_rejected: 0,
        policy_rejected: 0,
        restriction_rejected: 0,
        unavailable: 0,
        origin_errors: 0,
        latency_ms: { p50: 0, p95: 0, p99: 0 },
        latency_samples: 0,
        open_gaps: 0,
        complete: true,
        generated_at: NOW,
      });
    }
    const draft = () => ({
      revision: this.revision,
      routes: this.routes,
      paranoia: 1,
      anomaly_threshold: 5,
      learning: this.learning,
      updated_at: null,
      updated_by: null,
    });
    const version = (state: string) => ({
      id: "v1",
      serial: 1,
      label: "rev-1",
      state,
      source: "draft",
      note: "",
      created_by: "u1",
      created_at: NOW,
      checksum: "a".repeat(64),
      routes: 0,
      learning: state === "active" ? this.published === true : this.learning,
      rollback_of: null,
      test_summary: { total: 0, passed: 0, failed: [] },
    });
    if (path === `sites/${SITE_ID}/policy/versions` && method === "GET") {
      return this.answer(route, this.published === null ? [] : [version("active")]);
    }
    if (path === `sites/${SITE_ID}/policy/simulate` && method === "POST") {
      const verdict = {
        action: "allow",
        would_action: "allow",
        route_id: "search-get-v1",
        origin: "policy",
        severity: "",
        reason_code: "POLICY_OK",
        rule_id: "",
        field: "",
        client_status: 0,
      };
      return this.answer(route, {
        results: [{ name: "search-get-v1", draft: verdict, active: null, changed: true }],
      });
    }
    if (path.startsWith(`sites/${SITE_ID}/policy/tests/`) && method === "PUT") {
      return this.answer(route, { name: path.split("/").pop(), ...body });
    }
    if (path === `sites/${SITE_ID}/policy/draft` && method === "GET") {
      return this.answer(route, draft());
    }
    if (path === `sites/${SITE_ID}/policy/draft/learning` && method === "PATCH") {
      this.learning = body?.learning === true;
      this.revision += 1;
      return this.answer(route, draft());
    }
    if (path === `sites/${SITE_ID}/policy/versions` && method === "POST") {
      return this.answer(route, version("built"), 201);
    }
    if (path === `sites/${SITE_ID}/policy/versions/v1/test` && method === "POST") {
      return this.answer(route, version("tested"));
    }
    if (path === `sites/${SITE_ID}/policy/versions/v1/rollout` && method === "POST") {
      if (this.approval) {
        return this.answer(route, { error: "conflict", code: "APPROVAL_REQUIRED" }, 409);
      }
      this.published = this.learning;
      return this.answer(route, version("active"));
    }
    if (path === `sites/${SITE_ID}/entry-drafts` && method === "GET" && first) {
      const kind = url.searchParams.get("kind") ?? "nginx";
      return this.answer(route, {
        site_id: SITE_ID,
        hostname: first.hostname,
        profile: first.profile,
        verified: true,
        kind,
        kinds: ["nginx", "apache"],
        agents: this.agents.map((agent) => ({ id: agent.id, name: agent.name, connected: true })),
        defaults: {
          listen_address: "",
          listen_port: 443,
          agents: [],
          agent_server_name: "agent",
          certificate_file: "/etc/waf/entry/tls.crt",
          certificate_key_file: "/etc/waf/entry/tls.key",
          agent_ca_file: "/etc/waf/entry/agents-ca.crt",
          client_certificate_file: "/etc/waf/entry/client.crt",
          client_certificate_key_file: "/etc/waf/entry/client.key",
          body_limit_bytes: 1048576,
          connect_timeout_seconds: 1,
          read_timeout_seconds: 30,
          trusted_proxies: [],
        },
        current: null,
        previous: null,
        diff: "",
        changed: false,
        checks: [],
        ready: false,
        rollback: [],
      });
    }
    return this.answer(route, { error: "not_found", code: "NOT_FOUND" }, 404);
  }
}

async function installed(context: BrowserContext, backend: Backend): Promise<Installation> {
  const installation = new Installation();
  await installation.install(context, backend);
  return installation;
}

async function signIn(page: Page): Promise<void> {
  await page.goto("/login");
  await page.getByTestId("signin-email").fill(EMAIL);
  await page.getByTestId("signin-password").fill(PASSWORD);
  await page.getByTestId("signin-submit").click();
}

test("the setup of an installation without sample data names its own commands and opens the first-run steps", async ({
  page,
  context,
  backend,
}) => {
  backend.setupNeeded = true;
  const installation = await installed(context, backend);
  await page.goto("/setup");
  await expect(page.getByTestId("setup-welcome")).toContainText("make install-admin");
  await expect(page.getByTestId("setup-welcome")).not.toContainText("make demo");
  await page.goto(`/setup?token=${SETUP_CODE}`);
  await expect(page.getByTestId("setup-code-link")).toBeVisible();
  await page.getByTestId("setup-next").click();
  await page.getByTestId("setup-organization-name").fill("Northwind Security");
  await page.getByTestId("setup-next").click();
  await page.getByTestId("setup-name").fill("Ada Admin");
  await page.getByTestId("setup-email").fill("ada@example.com");
  await page.getByTestId("setup-password").fill(SECRET);
  await page.getByTestId("setup-confirm").fill(SECRET);
  await page.getByTestId("setup-next").click();
  await page.getByTestId("setup-submit").click();
  await expect(page).toHaveURL(/\/app\/onboarding$/);
  await settled(page);
  await expect(page.getByTestId("first-run")).toContainText(text("onboarding.first.title"));
  await expect(page.getByTestId("onboarding-progress")).toHaveText("0 of 5 steps done");
  await expect(page.getByTestId("step-site")).toHaveAttribute("aria-current", "step");
  await expect(page.getByTestId("site-application")).toContainText(text("onboarding.site.application"));
  await expect(page.getByTestId("site-placement")).toContainText(text("onboarding.site.placement"));
  const guide = page.getByTestId("placement-guide").locator("> li");
  await expect(guide).toHaveCount(4);
  for (const profile of ["inline", "nginx", "apache", "adapter"]) {
    const item = page.getByTestId(`placement-${profile}`);
    await expect(item).toContainText(text(`siteProfile.${profile}`));
    await expect(item).toContainText(text(`onboarding.profileWhen.${profile}`));
  }
  await expect(page.locator("main")).not.toContainText(/shop\.example\.com|demo/i);
  await expectAccessible(page);
  expect(installation.find("POST", /./)).toEqual([]);
});

test("an owner without a site lands on the first-run steps after sign-in, can leave and come back", async ({
  page,
  context,
  backend,
}) => {
  await installed(context, backend);
  await signIn(page);
  await expect(page).toHaveURL(/\/app\/onboarding$/);
  await settled(page);
  await expect(page.getByTestId("site-form")).toBeVisible();
  await page.getByTestId("first-run-leave").click();
  await expect(page).toHaveURL(/\/app\/overview$/);
  await expect(page.getByTestId("overview-setup")).toBeVisible();
  await page.getByTestId("overview-onboarding").click();
  await expect(page).toHaveURL(/\/app\/onboarding$/);
  await expect(page.getByTestId("first-run")).toBeVisible();
  await page.goto("/login?next=%2Fapp%2Fevents");
  await page.getByTestId("signin-email").fill(EMAIL);
  await page.getByTestId("signin-password").fill(PASSWORD);
  await page.getByTestId("signin-submit").click();
  await expect(page).toHaveURL(/\/app\/events$/);
});

test("the first-run steps take the application and its placement and guide through the start with copy buttons", async ({
  page,
  context,
  backend,
}) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  const installation = await installed(context, backend);
  await signIn(page);
  await expect(page).toHaveURL(/\/app\/onboarding$/);
  await settled(page);
  await expect(page.getByTestId("site-submit")).toBeDisabled();
  await page.getByTestId("site-name").fill(APPLICATION.name);
  await expect(page.getByTestId("site-name-saved")).toHaveText(
    text("onboarding.site.savedAs", { name: SITE_NAME }),
  );
  await page.getByTestId("site-hostname").fill(APPLICATION.hostname);
  await page.getByTestId("site-origin").fill(APPLICATION.origin);
  await page.getByTestId("site-profile").selectOption("nginx");
  await expect(page.getByTestId("placement-nginx")).toHaveAttribute("aria-current", "true");
  await expect(page.getByTestId("placement-inline")).not.toHaveAttribute("aria-current", "true");
  await page.getByTestId("site-profile").selectOption("inline");
  await expect(page.getByTestId("placement-inline")).toHaveAttribute("aria-current", "true");
  await page.getByTestId("site-submit").click();

  await expect(page.getByTestId("verify-dns")).toBeVisible();
  expect(installation.find("POST", /^projects$/)).toEqual([{ name: APPLICATION.name }]);
  expect(installation.find("POST", /environments$/)).toEqual([{ name: "test", kind: "test" }]);
  expect(installation.find("POST", /sites$/)).toEqual([
    {
      name: SITE_NAME,
      hostname: APPLICATION.hostname,
      profile: "inline",
      origin_url: APPLICATION.origin,
    },
  ]);
  await expect(page.getByTestId("verify-http")).toBeVisible();
  await expect(page.getByTestId("verify-demo")).toHaveCount(0);
  await expect(page.getByTestId("first-run")).toHaveCount(0);
  await page.getByTestId("verify-dns").click();

  const next = page.getByTestId("placement-next");
  await expect(next).toBeVisible();
  await expect(next).toHaveAttribute("data-profile", "inline");
  await expect(next).toContainText(text("onboarding.guide.title", { name: SITE_NAME }));
  const steps = page.getByTestId("guide-steps").locator("> li");
  await expect(steps).toHaveCount(6);
  for (const [index, id] of ["mode", "token", "agents", "clients", "observe", "check"].entries()) {
    await expect(steps.nth(index)).toHaveAttribute("data-testid", `guide-${id}`);
  }
  await expect(page.getByTestId("mode-state")).toHaveText(text("learning.none"));
  await expect(page.getByTestId("learning-choice")).toHaveAttribute("data-published", "none");
  await expect(page.getByTestId("mode-learn")).toBeEnabled();
  await expect(page.getByTestId("mode-protect")).toBeDisabled();
  await expect(page.getByTestId("mode-protect-hint")).toHaveText(text("learning.protectNeedsRoute"));
  await page.getByTestId("mode-learn").click();
  await expect(page.getByTestId("learning-published")).toBeVisible();
  await expect(page.getByTestId("learning-choice")).toHaveAttribute("data-learning", "on");
  await expect(page.getByTestId("learning-choice")).toHaveAttribute("data-published", "learning");
  await expect(page.getByTestId("mode-state")).toHaveText(text("learning.on"));
  await expect(page.getByTestId("mode-learn")).toBeDisabled();
  expect(installation.find("PATCH", /draft\/learning$/)).toEqual([{ revision: 0, learning: true }]);
  expect(installation.find("POST", /policy\/versions$/)).toEqual([{ note: text("learning.noteOn") }]);
  expect(installation.find("POST", /versions\/v1\/test$/)).toHaveLength(1);
  expect(installation.find("POST", /versions\/v1\/rollout$/)).toEqual([{ step: "full" }]);
  const start = `ORIGIN_URL=${APPLICATION.origin} make install-agent`;
  await expect(page.getByTestId("place-commands")).toContainText("sh scripts/install.sh token");
  await expect(page.getByTestId("place-commands")).toContainText(start);
  await page.getByTestId("place-trust").selectOption("system");
  await expect(page.getByTestId("place-commands")).toContainText(`ORIGIN_TRUST=system ${start}`);
  await page.getByTestId("place-trust").selectOption("ca");
  await expect(page.getByTestId("place-commands")).toContainText(
    `ORIGIN_TRUST=ca ORIGIN_CA_FILE=/path/to/your-ca.pem ${start}`,
  );
  await page.getByTestId("copy-agents").click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
    `sh scripts/install.sh token\nORIGIN_TRUST=ca ORIGIN_CA_FILE=/path/to/your-ca.pem ${start}`,
  );
  await page.getByTestId("place-trust").selectOption("installation");
  await expect(page.getByTestId("place-plain")).toHaveCount(0);
  await expect(page.getByTestId("guide-clients")).toContainText("7445");
  await expect(page.getByTestId("more-clients")).toHaveJSProperty("open", false);
  await page.getByTestId("more-clients").locator("summary").click();
  await expect(page.getByTestId("more-clients")).toContainText(text("onboarding.place.certificates"));
  await expect(page.getByTestId("guide-endpoints")).toHaveAttribute("href", "/app/endpoints");
  await expect(page.getByTestId("check-agents")).toHaveAttribute("data-state", "waiting");
  await expect(page.getByTestId("check-traffic")).toHaveAttribute("data-state", "waiting");
  await expect(page.getByTestId("check-traffic")).toContainText(text("onboarding.guide.checkTrafficNone"));
  await expect(page.getByTestId("entry-draft")).toHaveCount(0);
  await expect(page.getByTestId("more-single")).toHaveJSProperty("open", false);
  await expect(page.getByTestId("code-issue")).toBeHidden();
  await page.getByTestId("more-single").locator("summary").click();
  await expect(page.getByTestId("code-issue")).toBeVisible();
  await page.getByTestId("more-single").locator("summary").click();
  await expectAccessible(page);
  await page.getByTestId("place-token").click();
  await expect(page.getByTestId("block-token")).toContainText(TOKEN);
  expect(installation.find("POST", /join-tokens$/)).toEqual([
    { label: text("onboarding.place.tokenLabel"), expires_in_hours: 24, max_uses: 2 },
  ]);
  await page.getByTestId("copy-token").click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(TOKEN);
  await expect(page.getByTestId("place-commands")).not.toContainText(TOKEN);
  await expect(page.locator("main")).not.toContainText(/shop\.example\.com|demo/i);

  installation.join();
  installation.requests = 3;
  await page.reload();
  await settled(page);
  await expect(page.getByTestId("step-site")).toHaveAttribute("data-done", "true");
  await expect(page.getByTestId("step-agent")).toHaveAttribute("data-done", "true");
  await page.getByTestId("step-open-agent").click();
  await expect(page.getByTestId("block-token")).toHaveCount(0);
  await expect(page.getByTestId("check-agents")).toHaveAttribute("data-state", "ok");
  await expect(page.getByTestId("check-agents")).toContainText(
    text("onboarding.guide.checkAgents", { connected: 2, total: 2 }),
  );
  await expect(page.getByTestId("check-traffic")).toHaveAttribute("data-state", "ok");
  await expect(page.getByTestId("check-traffic")).toContainText(
    text("onboarding.guide.checkTraffic", { n: 3 }),
  );
  await expect(page.getByTestId("live-check")).toHaveAttribute("data-state", "ok");
});

test("the site form says what it will save and refuses what cannot work before it is sent", async ({
  page,
  context,
  backend,
}) => {
  const installation = await installed(context, backend);
  await signIn(page);
  await settled(page);
  await page.getByTestId("placement-pick-nginx").click();
  await expect(page.getByTestId("site-profile")).toHaveValue("nginx");
  await expect(page.getByTestId("placement-pick-nginx")).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByTestId("placement-pick-inline")).toHaveAttribute("aria-pressed", "false");

  await page.getByTestId("site-hostname").fill(APPLICATION.hostname);
  await page.getByTestId("site-origin").fill("http://localhost:3000");
  await page.getByTestId("site-name").fill("!!!");
  await expect(page.locator("main")).toContainText(text("onboarding.site.nameInvalid"));
  await expect(page.getByTestId("site-submit")).toBeDisabled();
  await page.getByTestId("site-name").fill("My Shop");
  await expect(page.getByTestId("site-name-saved")).toHaveText(
    text("onboarding.site.savedAs", { name: "my-shop" }),
  );
  await expect(page.locator("main")).toContainText(text("onboarding.site.originLoopback"));
  await expect(page.getByTestId("site-submit")).toBeDisabled();
  await page.getByTestId("site-origin").fill("http://host.docker.internal:3000");
  await expect(page.locator("main")).not.toContainText(text("onboarding.site.originLoopback"));
  await expect(page.getByTestId("site-submit")).toBeEnabled();

  await expect(page.getByTestId("site-kind-approval")).toHaveCount(0);
  await page.getByTestId("site-kind").selectOption("production");
  await expect(page.getByTestId("site-kind-approval")).toHaveText(text("onboarding.site.kindProduction"));
  await page.getByTestId("site-kind").selectOption("test");
  await page.getByTestId("site-submit").click();
  await expect(page.getByTestId("verify-operator")).toBeVisible();
  expect(installation.find("POST", /^projects$/)).toEqual([{ name: "My Shop" }]);
  expect(installation.find("POST", /sites$/)).toEqual([
    {
      name: "my-shop",
      hostname: APPLICATION.hostname,
      profile: "nginx",
      origin_url: "http://host.docker.internal:3000",
    },
  ]);
});

test("an installation routes traffic first and publishes the first endpoint from the sample step", async ({
  page,
  context,
  backend,
}) => {
  const installation = await installed(context, backend);
  installation.seed("nginx", "http://app:8080");
  installation.join();
  await backend.signIn();
  await page.goto("/app/onboarding");
  await settled(page);
  const order = await page
    .getByTestId("onboarding-steps")
    .locator("> li")
    .evaluateAll((items) => items.map((item) => item.getAttribute("data-testid")));
  expect(order).toEqual(["step-site", "step-agent", "step-endpoint", "step-sample", "step-connection"]);
  await expect(page.getByTestId("step-agent")).toContainText(text("onboarding.step.place"));
  await expect(page.getByTestId("step-agent")).toHaveAttribute("data-done", "false");
  await expect(page.getByTestId("step-agent")).toHaveAttribute("aria-current", "step");
  await expect(page.getByTestId("onboarding-progress")).toHaveText("1 of 5 steps done");

  installation.requests = 2;
  installation.published = true;
  installation.routes = [SEARCH_ROUTE];
  await page.reload();
  await settled(page);
  await expect(page.getByTestId("step-agent")).toHaveAttribute("data-done", "true");
  await expect(page.getByTestId("step-sample")).toHaveAttribute("aria-current", "step");
  await expect(page.getByTestId("sample-publish")).toHaveCount(0);
  await page.getByTestId("sample-run").click();
  await expect(page.getByTestId("sample-action")).toHaveText("Allowed");
  await page.getByTestId("publish-run").click();
  await expect(page.getByTestId("publish-done")).toContainText(text("onboarding.publish.done"));
  await expect(page.getByTestId("publish-test")).toHaveAttribute("href", "/app/test");
  expect(installation.find("PUT", /policy\/tests\/search-get-v1$/)).toEqual([
    {
      request: {
        name: "search-get-v1",
        method: "GET",
        path: "/search",
        query: [{ name: "q", value: "example" }],
      },
      expect_action: "allow",
    },
  ]);
  expect(installation.find("POST", /policy\/versions$/)).toEqual([{ note: text("onboarding.publish.note") }]);
  expect(installation.find("POST", /versions\/v1\/test$/)).toHaveLength(1);
  expect(installation.find("POST", /versions\/v1\/rollout$/)).toEqual([{ step: "full" }]);
  await expect(page.getByTestId("onboarding-progress")).toHaveText("4 of 5 steps done");
});

test("a host name without public DNS is confirmed on the host of the installation and checked again", async ({
  page,
  context,
  backend,
}) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  const installation = await installed(context, backend);
  await signIn(page);
  await settled(page);
  await page.getByTestId("site-name").fill(APPLICATION.name);
  await page.getByTestId("site-hostname").fill(APPLICATION.hostname);
  await page.getByTestId("site-origin").fill(APPLICATION.origin);
  await page.getByTestId("site-submit").click();

  const command = `make install-confirm HOST=${APPLICATION.hostname}`;
  await expect(page.getByTestId("verify-operator")).toContainText(text("onboarding.verify.operator"));
  await expect(page.getByTestId("verify-operator-command").locator("pre")).toHaveText(command);
  await page.getByTestId("copy-verify-operator").click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(command);

  const reads = installation.find("GET", new RegExp(`^sites/${SITE_ID}$`)).length;
  await page.getByTestId("verify-recheck").click();
  await expect
    .poll(() => installation.find("GET", new RegExp(`^sites/${SITE_ID}$`)).length)
    .toBeGreaterThan(reads);
  await expect(page.getByTestId("verify-operator")).toBeVisible();
  await expect(page.getByTestId("placement-next")).toHaveCount(0);

  installation.confirm();
  await page.getByTestId("verify-recheck").click();
  await expect(page.getByTestId("placement-next")).toBeVisible();
  await expect(page.getByTestId("verify-operator")).toHaveCount(0);
  expect(installation.find("POST", /\/verify$/)).toEqual([]);
});

test("a plain http application behind an existing NGINX gets every step with the values of the site", async ({
  page,
  context,
  backend,
}) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  const installation = await installed(context, backend);
  installation.seed("nginx", "http://10.0.4.7:8080");
  installation.join();
  await backend.signIn();
  await page.goto("/app/onboarding");
  await settled(page);
  await expect(page.getByTestId("step-agent")).toHaveAttribute("aria-current", "step");
  await expect(page.getByTestId("step-open-agent")).toHaveCount(0);
  const next = page.getByTestId("placement-next");
  await expect(next).toHaveAttribute("data-profile", "nginx");
  const steps = page.getByTestId("guide-steps").locator("> li");
  await expect(steps).toHaveCount(8);
  for (const [index, id] of [
    "mode",
    "token",
    "agents",
    "files",
    "config",
    "reload",
    "observe",
    "check",
  ].entries()) {
    await expect(steps.nth(index)).toHaveAttribute("data-testid", `guide-${id}`);
  }
  await expect(page.getByTestId("place-plain")).toBeVisible();
  await expect(page.getByTestId("place-trust")).toHaveCount(0);
  await expect(page.getByTestId("place-commands")).toContainText(
    "ORIGIN_TRUST=plain ORIGIN_URL=http://10.0.4.7:8080 make install-agent",
  );
  await expect(page.getByTestId("block-files")).toContainText("sh scripts/install.sh entry-files nginx");
  await expect(page.getByTestId("block-files")).toContainText(
    "sudo install -m 0600 ~/waf-entry/nginx/* /etc/waf/entry/",
  );
  await expect(page.getByTestId("block-files")).toContainText("rm -r ~/waf-entry/nginx");
  await page.getByTestId("copy-files").click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain("entry-files nginx");
  const draft = page.getByTestId("guide-config").getByTestId("entry-draft");
  await expect(draft).toBeVisible();
  await expect(draft.getByTestId("entry-agent-0")).toHaveValue("127.0.0.1:7448");
  await expect(draft.getByTestId("entry-agent-1")).toHaveValue("127.0.0.1:7449");
  await expect(page.getByTestId("guide-reload")).toContainText(`entry-${APPLICATION.hostname}.conf`);
  await expect(page.getByTestId("block-reload")).toContainText("sudo nginx -t");
  await expect(page.getByTestId("block-reload")).toContainText("sudo nginx -s reload");
  await expect(page.getByTestId("check-agents")).toHaveAttribute("data-state", "ok");
  await expect(page.getByTestId("check-traffic")).toHaveAttribute("data-state", "waiting");
  await expect(page.getByTestId("live-check")).toHaveAttribute("data-state", "waiting");
  await expectAccessible(page);
});

test("the endpoints page shows the learning state with the way to switch it off", async ({
  page,
  context,
  backend,
}) => {
  const installation = await installed(context, backend);
  installation.seed("inline");
  await backend.signIn();
  await page.goto("/app/endpoints");
  await settled(page);
  await expect(page.getByTestId("learning-state")).toHaveCount(0);
  installation.learning = true;
  await page.reload();
  await settled(page);
  const state = page.getByTestId("learning-state");
  await expect(state).toHaveAttribute("data-learning", "on");
  await expect(state).toContainText(text("learning.on"));
  await expect(page.getByTestId("learning-suggestions")).toHaveAttribute("href", "/app/onboarding");
  installation.approval = true;
  await page.getByTestId("learning-off").click();
  await expect(page.getByTestId("learning-unpublished")).toContainText(text("learning.savedOnly"));
  await expect(page.getByTestId("learning-error")).toHaveAttribute("data-code", "APPROVAL_REQUIRED");
  expect(installation.find("PATCH", /draft\/learning$/)).toEqual([{ revision: 0, learning: false }]);
  await expect(state).toHaveAttribute("data-learning", "off");
  installation.approval = false;
  installation.learning = true;
  await page.reload();
  await settled(page);
  await page.getByTestId("learning-off").click();
  await expect(page.getByTestId("learning-published")).toBeVisible();
  await expect(page.getByTestId("learning-state")).toHaveAttribute("data-learning", "off");
});

test("a demo installation keeps its landing page and its local verification", async ({
  page,
  context,
  backend,
}) => {
  const installation = await installed(context, backend);
  installation.demo = true;
  await signIn(page);
  await expect(page).toHaveURL(new RegExp(`${FIREWALLS}$`));
  await page.goto("/app/onboarding");
  await settled(page);
  await expect(page.getByTestId("site-form")).toBeVisible();
  await expect(page.getByTestId("first-run")).toHaveCount(0);
  await page.getByTestId("site-name").fill(APPLICATION.name);
  await page.getByTestId("site-hostname").fill(APPLICATION.hostname);
  await page.getByTestId("site-origin").fill(APPLICATION.origin);
  await page.getByTestId("site-submit").click();
  await expect(page.getByTestId("verify-demo")).toBeVisible();
  await expect(page.getByTestId("verify-operator")).toHaveCount(0);
  await expect(page.getByTestId("verify-recheck")).toHaveCount(0);
  await page.getByTestId("verify-dns").click();
  await expect(page.getByTestId("code-issue")).toBeVisible();
  await expect(page.getByTestId("placement-next")).toHaveCount(0);
});

import { readFileSync } from "node:fs";
import type { Page, Route } from "@playwright/test";
import { SITE } from "./backend";
import { expect, expectAccessible, tabTo, test as base } from "./fixtures";
import { THEMES, Workspace, settled, useTheme } from "./sample";

const turkish = JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;

const AGENT = "44444444-4444-4444-8444-444444444441";
const AGENT_2 = "44444444-4444-4444-8444-444444444442";

type Json = Record<string, unknown>;

interface Version {
  version: number;
  content: string;
  settings: Json;
}

class Drafts {
  calls: { method: string; kind: string; body: Json | null }[] = [];
  versions: Record<string, Version[]> = { nginx: [], apache: [] };
  streams: Json[] = [];
  uncovered: string[] = [];

  defaults(kind: string): Json {
    return {
      listen_address: "",
      listen_port: 443,
      agents: [
        { agent_id: AGENT, address: "" },
        { agent_id: AGENT_2, address: "" },
      ],
      agent_server_name: kind === "nginx" ? "agent" : "",
      certificate_file: "/etc/waf/entry/tls.crt",
      certificate_key_file: "/etc/waf/entry/tls.key",
      agent_ca_file: "/etc/waf/entry/agents-ca.crt",
      client_certificate_file: kind === "nginx" ? "/etc/waf/entry/client.crt" : "/etc/waf/entry/client.pem",
      client_certificate_key_file: kind === "nginx" ? "/etc/waf/entry/client.key" : "",
      body_limit_bytes: 1048576,
      connect_timeout_seconds: 1,
      read_timeout_seconds: 30,
      trusted_proxies: [],
      stream_paths: this.streams,
      stream_timeout_seconds: 3600,
    };
  }

  render(kind: string, settings: Json): string {
    const agents = (settings.agents as { address: string }[]).map((item) => item.address);
    const streams = settings.stream_paths as { path: string; match: string }[];
    return kind === "nginx"
      ? [
          "server {",
          `  listen ${String(settings.listen_port)} ssl;`,
          "  server_name shop.example.com;",
          ...agents.map((address) => `  server ${address};`),
          ...streams.map((item) => `  location ${item.match === "exact" ? "= " : ""}${item.path} {}`),
          "}",
          "",
        ].join("\n")
      : [
          `<VirtualHost *:${String(settings.listen_port)}>`,
          "  ServerName shop.example.com",
          ...agents.map((address) => `  BalancerMember "https://${address}"`),
          "</VirtualHost>",
          "",
        ].join("\n");
  }

  view(kind: string, changed: boolean): Json {
    const list = this.versions[kind] ?? [];
    const current = list.at(-1);
    const previous = list.at(-2);
    const draft = (item: Version | undefined, settings: boolean) =>
      item
        ? {
            version: item.version,
            created_at: "2026-12-18T09:00:00Z",
            digest: "a".repeat(64),
            file_name: "entry-shop.example.com.conf",
            content: item.content,
            ...(settings ? { settings: item.settings } : {}),
          }
        : null;
    const command = kind === "nginx" ? "nginx -t" : "httpd -t";
    const streams = current?.settings.stream_paths as Json[] | undefined;
    const covered = streams?.length ?? 0;
    return {
      site_id: SITE,
      hostname: "shop.example.com",
      profile: "nginx",
      verified: true,
      kind,
      kinds: ["nginx", "apache"],
      agents: [
        { id: AGENT, name: "edge-1", connected: true },
        { id: AGENT_2, name: "edge-2", connected: false },
      ],
      defaults: this.defaults(kind),
      current: draft(current, true),
      previous: draft(previous, false),
      diff:
        current && previous
          ? `--- version ${previous.version}\n+++ version ${current.version}\n@@ -1,3 +1,3 @@\n ${previous.content.split("\n")[0]}\n-${previous.content.split("\n")[1]}\n+${current.content.split("\n")[1]}\n ${current.content.split("\n")[2]}\n`
          : "",
      changed,
      checks: current
        ? [
            { id: "fields", state: "pass", count: 0, total: 0, command: "" },
            { id: "site_verified", state: "pass", count: 0, total: 0, command: "" },
            { id: "agents_enrolled", state: "pass", count: 1, total: 1, command: "" },
            { id: "agents_connected", state: "pass", count: 1, total: 1, command: "" },
            { id: "certificate_paths", state: "pass", count: 5, total: 5, command: "" },
            ...(this.uncovered.length > 0
              ? [
                  {
                    id: "stream_routes",
                    state: "manual",
                    count: covered,
                    total: covered + this.uncovered.length,
                    command: "",
                    items: this.uncovered,
                  },
                ]
              : []),
            { id: "syntax", state: "manual", count: 0, total: 0, command },
          ]
        : [],
      ready: current !== undefined,
      rollback: [
        { id: "restore", command: "", version: previous?.version ?? null },
        { id: "check", command, version: null },
        { id: "reload", command: kind === "nginx" ? "nginx -s reload" : "httpd -k graceful", version: null },
        ...(covered > 0 ? [{ id: "streams", command: "", version: null }] : []),
      ],
    };
  }

  async install(page: Page): Promise<void> {
    await page.route(/\/api\/v1\/orgs\/[^/]+\/sites\/[^/]+\/entry-drafts(\?.*)?$/, (route) =>
      this.handle(route),
    );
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
    const body = request.postData() ? (JSON.parse(request.postData() ?? "{}") as Json) : null;
    const kind = String(body?.kind ?? url.searchParams.get("kind") ?? "nginx");
    this.calls.push({ method: request.method(), kind, body });
    if (request.method() === "GET") {
      return this.answer(route, this.view(kind, false));
    }
    const settings = body?.settings as Json;
    if (String(settings.certificate_file).startsWith("/forbidden/")) {
      return this.answer(
        route,
        {
          error: "invalid_request",
          code: "ENTRY_SETTINGS_INVALID",
          field: "certificate_file",
          request_id: "req_entry_1",
        },
        400,
      );
    }
    const list = this.versions[kind] ?? [];
    list.push({ version: list.length + 1, content: this.render(kind, settings), settings });
    this.versions[kind] = list;
    return this.answer(route, this.view(kind, true), 201);
  }
}

const test = base.extend<{ drafts: Drafts }>({
  drafts: [
    async ({ context, backend, page }, provide) => {
      const workspace = new Workspace();
      await workspace.install(context);
      await backend.signIn();
      const drafts = new Drafts();
      await drafts.install(page);
      await provide(drafts);
    },
    { auto: true },
  ],
});

async function open(page: Page) {
  await page.goto("/app/onboarding");
  await settled(page);
  await page.getByTestId("step-open-agent").click();
  const section = page.getByTestId("entry-draft");
  await expect(section).toBeVisible();
  await expect(section.getByTestId("entry-form")).toBeVisible();
  return section;
}

test("selecting the entry builds a versioned draft with diff, checks and rollback steps", async ({
  page,
  context,
  drafts,
}) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  const section = await open(page);
  await expect(section.getByRole("tab", { name: "NGINX" })).toHaveAttribute("aria-selected", "true");
  await expect(section.getByTestId("entry-empty")).toBeVisible();
  await expect(section.getByTestId("entry-never")).toHaveCount(0);

  await section.getByTestId("entry-agent-0").fill("agent:8444");
  await section.getByTestId("entry-trusted-proxies").fill("172.31.250.0/24");
  await section.getByTestId("entry-generate").click();
  await expect(section.getByTestId("entry-version")).toHaveText("Version 1");
  await expect(section.getByTestId("entry-never")).toContainText("never connects or writes to your server");
  await expect(section.getByTestId("entry-content")).toContainText("server agent:8444;");
  await expect(section.getByTestId("entry-diff-none")).toBeVisible();
  await expect(section.getByTestId("entry-step-restore")).toContainText("before this draft");
  const first = drafts.calls.filter((call) => call.method === "POST")[0]?.body;
  expect(first).toEqual({
    kind: "nginx",
    settings: {
      listen_address: "",
      listen_port: 443,
      agents: [{ agent_id: AGENT, address: "agent:8444" }],
      agent_server_name: "agent",
      certificate_file: "/etc/waf/entry/tls.crt",
      certificate_key_file: "/etc/waf/entry/tls.key",
      agent_ca_file: "/etc/waf/entry/agents-ca.crt",
      client_certificate_file: "/etc/waf/entry/client.crt",
      client_certificate_key_file: "/etc/waf/entry/client.key",
      body_limit_bytes: 1048576,
      connect_timeout_seconds: 1,
      read_timeout_seconds: 30,
      trusted_proxies: ["172.31.250.0/24"],
      stream_paths: [],
      stream_timeout_seconds: 3600,
    },
  });
  await expect(section.getByTestId("entry-step-streams")).toHaveCount(0);

  await expect(section.getByTestId("entry-listen-port")).toHaveValue("443");
  await section.getByTestId("entry-listen-port").fill("8443");
  await section.getByTestId("entry-generate").click();
  await expect(section.getByTestId("entry-version")).toHaveText("Version 2");
  await expect(section.getByTestId("entry-diff-size")).toHaveText("Lines added: 1, removed: 1");
  const diff = section.getByTestId("entry-diff-text");
  await expect(diff.locator("[data-kind='remove']")).toHaveText("-  listen 443 ssl;");
  await expect(diff.locator("[data-kind='add']")).toHaveText("+  listen 8443 ssl;");
  await expect(section.getByTestId("entry-ready")).toBeVisible();
  await expect(section.getByTestId("entry-check-syntax")).toHaveAttribute("data-state", "manual");
  await expect(section.getByTestId("entry-check-syntax")).toContainText("nginx -t");
  await expect(section.getByTestId("entry-check-agents_connected")).toContainText("1 of 1");
  await expect(section.getByTestId("entry-step-restore")).toContainText("version 1");
  await expect(section.getByTestId("entry-step-check")).toContainText("nginx -t");
  await expect(section.getByTestId("entry-step-reload")).toContainText("nginx -s reload");

  const copy = section.getByTestId("entry-copy");
  await tabTo(page, copy, 80);
  await page.keyboard.press("Enter");
  await expect(page.getByText("Draft copied.")).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain("listen 8443 ssl;");
  await expectAccessible(page);
});

test("a hostile value never leaves the panel and a server refusal marks its field", async ({
  page,
  drafts,
}) => {
  const section = await open(page);
  await section.getByTestId("entry-agent-0").fill("agent:8444; server 203.0.113.9:80");
  await section.getByTestId("entry-certificate-file").fill("/etc/tls.crt; include /etc/passwd");
  await section.getByTestId("entry-generate").click();
  await expect(section.getByTestId("entry-agents-error")).toBeVisible();
  await expect(section.getByTestId("entry-certificate-file")).toHaveAttribute("aria-invalid", "true");
  expect(drafts.calls.filter((call) => call.method === "POST")).toHaveLength(0);

  await section.getByTestId("entry-agent-0").fill("agent:8444");
  await section.getByTestId("entry-certificate-file").fill("/forbidden/tls.crt");
  await section.getByTestId("entry-generate").click();
  await expect(section.getByTestId("entry-error")).toHaveAttribute("data-code", "ENTRY_SETTINGS_INVALID");
  await expect(section.getByTestId("entry-certificate-file")).toHaveAttribute("aria-invalid", "true");
  await expect(section.getByTestId("entry-empty")).toBeVisible();
});

test("stream paths are rows that can be added, edited and removed, and a wrong path is refused", async ({
  page,
  drafts,
}) => {
  drafts.streams = [{ path: "/ws/", kind: "websocket", match: "prefix" }];
  drafts.uncovered = ["/{tenant}/live"];
  const section = await open(page);
  const posts = () => drafts.calls.filter((call) => call.method === "POST");
  await expect(section.getByTestId("entry-stream-path-0")).toHaveValue("/ws/");
  await expect(section.getByTestId("entry-stream-kind-0")).toHaveValue("websocket");
  await expect(section.getByTestId("entry-stream-match-0")).toHaveValue("prefix");
  await expect(section.getByTestId("entry-stream-timeout")).toHaveValue("3600");
  await section.getByTestId("entry-agent-0").fill("agent:8444");

  await section.getByTestId("entry-stream-add").click();
  await section.getByTestId("entry-stream-path-1").fill("/events; proxy_pass http://203.0.113.9");
  await section.getByTestId("entry-stream-kind-1").selectOption("sse");
  await section.getByTestId("entry-stream-match-1").selectOption("exact");
  await section.getByTestId("entry-stream-timeout").fill("5");
  await section.getByTestId("entry-generate").click();
  await expect(section.getByTestId("entry-stream-path-1")).toHaveAttribute("aria-invalid", "true");
  await expect(section.getByTestId("entry-stream-1")).toContainText("Invalid path.");
  await expect(section.getByTestId("entry-stream-path-0")).not.toHaveAttribute("aria-invalid", "true");
  await expect(section.getByTestId("entry-stream-timeout")).toHaveAttribute("aria-invalid", "true");
  expect(posts()).toHaveLength(0);

  await section.getByTestId("entry-stream-path-1").fill("/ws/");
  await expect(section.getByTestId("entry-stream-1")).toContainText("Path already exists.");
  await section.getByTestId("entry-stream-path-1").fill("/events");
  await section.getByTestId("entry-stream-match-1").selectOption("prefix");
  await expect(section.getByTestId("entry-stream-1")).toContainText("A prefix ends with /.");
  await section.getByTestId("entry-generate").click();
  expect(posts()).toHaveLength(0);
  await section.getByTestId("entry-stream-match-1").selectOption("exact");
  await expect(section.getByTestId("entry-stream-path-1")).not.toHaveAttribute("aria-invalid", "true");
  await section.getByTestId("entry-stream-timeout").fill("1800");

  await section.getByTestId("entry-stream-add").click();
  await section.getByTestId("entry-stream-path-2").fill("/tmp/");
  await section.getByRole("button", { name: "Remove /tmp/" }).click();
  await expect(section.getByTestId("entry-stream-path-2")).toHaveCount(0);
  await section.getByTestId("entry-stream-path-0").fill("/socket.io/");

  await section.getByTestId("entry-generate").click();
  await expect(section.getByTestId("entry-version")).toHaveText("Version 1");
  const sent = posts()[0]?.body as { settings: Json };
  expect(sent.settings.stream_paths).toEqual([
    { path: "/socket.io/", kind: "websocket", match: "prefix" },
    { path: "/events", kind: "sse", match: "exact" },
  ]);
  expect(sent.settings.stream_timeout_seconds).toBe(1800);
  await expect(section.getByTestId("entry-content")).toContainText("location /socket.io/ {}");
  await expect(section.getByTestId("entry-content")).toContainText("location = /events {}");
  await expect(section.getByTestId("entry-check-stream_routes")).toContainText(
    "Stream routes covered (2 of 3)",
  );
  await expect(section.getByTestId("entry-check-stream_routes")).toContainText("Not covered:");
  await expect(section.getByTestId("entry-check-stream_routes")).toContainText("/{tenant}/live");
  await expect(section.getByTestId("entry-step-streams")).toContainText("Open streams keep");
  await expect(section.getByTestId("entry-stream-path-0")).toHaveValue("/socket.io/");
  await expect(section.getByTestId("entry-stream-path-1")).toHaveValue("/events");

  await section.getByTestId("entry-stream-remove-0").click();
  await section.getByTestId("entry-stream-remove-0").click();
  await expect(section.getByTestId("entry-stream-path-0")).toHaveCount(0);
  await section.getByTestId("entry-generate").click();
  await expect(section.getByTestId("entry-version")).toHaveText("Version 2");
  const cleared = posts()[1]?.body as { settings: Json };
  expect(cleared.settings.stream_paths).toEqual([]);
  await expect(section.getByTestId("entry-step-streams")).toHaveCount(0);
  await expectAccessible(page);
});

test("the Apache entry is reachable by keyboard and has its own fields and commands", async ({
  page,
  drafts,
}) => {
  const section = await open(page);
  const nginx = section.getByRole("tab", { name: "NGINX" });
  await tabTo(page, nginx, 80);
  await page.keyboard.press("ArrowRight");
  const apache = section.getByRole("tab", { name: "Apache HTTP Server" });
  await expect(apache).toBeFocused();
  await expect(apache).toHaveAttribute("aria-selected", "true");
  await expect(section.getByTestId("entry-agent-server-name")).toHaveCount(0);
  await expect(section.getByTestId("entry-client-certificate-key-file")).toHaveCount(0);
  await expect(section.getByTestId("entry-client-certificate-file")).toHaveValue("/etc/waf/entry/client.pem");
  await section.getByTestId("entry-agent-1").fill("[2001:db8::7]:8444");
  await section.getByTestId("entry-generate").click();
  await expect(section.getByTestId("entry-content")).toContainText(
    'BalancerMember "https://[2001:db8::7]:8444"',
  );
  await expect(section.getByTestId("entry-step-check")).toContainText("httpd -t");
  await expect(section.getByTestId("entry-step-reload")).toContainText("httpd -k graceful");
  expect(drafts.calls.filter((call) => call.method === "GET").map((call) => call.kind)).toContain("apache");
  const sent = drafts.calls.filter((call) => call.method === "POST")[0]?.body as {
    kind: string;
    settings: Json;
  };
  expect(sent.kind).toBe("apache");
  expect(sent.settings.agent_server_name).toBe("");
  expect(sent.settings.client_certificate_key_file).toBe("");
});

for (const theme of THEMES) {
  test(`the draft reads in Turkish in the ${theme} theme without an accessibility finding`, async ({
    page,
    context,
    baseURL,
  }) => {
    await useTheme(context, baseURL, theme);
    await context.addCookies([{ name: "waf_lang", value: "tr", url: baseURL ?? "" }]);
    const section = await open(page);
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    await expect(section.getByRole("heading", { level: 2 })).toHaveText(turkish["entryDraft.title"] ?? "");
    await section.getByTestId("entry-agent-0").fill("agent:8444");
    await section.getByTestId("entry-generate").click();
    await expect(section.getByTestId("entry-step-reload")).toContainText(
      turkish["entryDraft.step.reload"] ?? "",
    );
    await expect(section.getByTestId("entry-check-syntax")).toContainText(
      turkish["entryDraft.check.syntax"] ?? "",
    );
    await expectAccessible(page);
  });
}

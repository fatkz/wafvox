import type { BrowserContext, Request, Route } from "@playwright/test";

export const ORG = "11111111-1111-4111-8111-111111111111";
export const ORG_B = "22222222-2222-4222-8222-222222222222";
export const SITE = "33333333-3333-4333-8333-333333333333";
export const EMAIL = "operator@example.com";
export const PASSWORD = ["correct", "password", "123"].join("-");
export const TOTP = "123456";
export const APPROVAL = "apr_in-memory-single-use-token";
export const SETUP_CODE = "set_mock-first-administrator-code";
export const CATALOGUE_STATUS = "local contract passed";

type Json = Record<string, unknown>;

interface Call {
  method: string;
  path: string;
  headers: Record<string, string>;
  body: Json | null;
}

interface Version {
  version: number;
  mode: string;
  status: string;
  network_wide: boolean;
  scope: Json;
  settings: Record<string, string>;
  template: Json | null;
  automation: Json;
  report: Json | null;
  tested_at: string | null;
  tested_by: string | null;
  created_by: string;
  created_at: string;
}

interface StoredConnector {
  id: string;
  site_id: string;
  slug: string;
  provider: string;
  name: string;
  region: string;
  agent_group: string;
  state: string;
  health: string;
  active_version: number | null;
  versions: Version[];
}

const NOW = "2026-12-18T09:00:00Z";

const PROVIDERS = [
  {
    id: "cloudflare",
    name: "Cloudflare WAF",
    transport: "rest",
    config: ["account_id", "zone_id", "list_id", "rule_id", "token_ref"],
  },
  {
    id: "aws_waf",
    name: "AWS WAFv2",
    transport: "sdk",
    config: ["scope", "region", "ip_set_name", "ip_set_id", "web_acl_id", "rule_id", "role_ref"],
  },
  {
    id: "nginx_plus",
    name: "NGINX Plus",
    transport: "keyval",
    config: ["cluster_id", "api_version", "zone_name", "location_id", "agent_identity_ref"],
  },
  {
    id: "fortigate",
    name: "FortiGate",
    transport: "pull",
    config: ["device_ref", "feed_id", "policy_ref", "refresh_seconds"],
  },
  {
    id: "custom_rest",
    name: "Custom REST connector",
    transport: "rest",
    config: [] as string[],
    custom: true,
  },
].map((item) => ({
  ...item,
  mode: "dry_run",
  verified_live: false,
  status: CATALOGUE_STATUS,
}));

function report(missing: string[], scopeOk = true, routeScope = true): Json {
  return {
    reachable: true,
    authorized: true,
    granted: ["lists:read", "rules:read", ...(missing.length === 0 ? ["lists:edit"] : [])],
    missing,
    plan: "enterprise",
    quota: { used: 12, limit: 10000 },
    scope_ok: scopeOk,
    scope_issues: scopeOk ? [] : [{ code: "RULE_NOT_BOUND", detail: "The rule is not bound to this route." }],
    capabilities: {
      notify_only: false,
      publish_list: false,
      read_membership: true,
      block: true,
      remove: true,
      local_expiry: true,
      provider_expiry: false,
      route_scope: routeScope,
      ipv4: true,
      ipv6: false,
      limits: [
        { code: "NO_PROVIDER_EXPIRY", detail: "The provider keeps no expiry; the agent tracks it." },
        {
          code: "IPV6_SEPARATE_LIST",
          detail: "IPv6 needs a separate list that is not defined on this connection.",
        },
      ],
      permissions: ["lists:read", "lists:edit", "rules:read"],
    },
    checked_at: NOW,
  };
}

function step(operation: string, method: string, url: string, body: Json | null): Json {
  return {
    operation,
    method,
    url,
    headers: { Authorization: "Bearer [REDACTED]", "Content-Type": "application/json" },
    ...(body === null ? {} : { body }),
    note: operation === "add" ? "dry_run: request is not sent" : "",
  };
}

function fail(route: Route, status: number, code: string, extras: Json = {}) {
  return route.fulfill({
    status,
    contentType: "application/json; charset=utf-8",
    body: JSON.stringify({ error: "error", code, request_id: "req-mock-1", ...extras }),
  });
}

function ok(route: Route, body: unknown, status = 200, headers: Record<string, string> = {}) {
  return route.fulfill({
    status,
    contentType: "application/json; charset=utf-8",
    headers,
    body: JSON.stringify(body),
  });
}

export class Backend {
  calls: Call[] = [];
  signedIn = false;
  setupNeeded = false;
  signupOpen = true;
  pendingMfa = false;
  mfaEnabled = false;
  staffRole: string | null = null;
  csrf = "";
  fresh = false;
  missingOnce = true;
  conflictOnce = false;
  agentDown = false;
  staleDetail = false;
  hideWideFlags = false;
  liveScopeOk = false;
  allApplicable = false;
  failSlug = "";
  halt: "" | "adds" | "all" = "";
  haltReason = "";
  connectors: StoredConnector[] = [];
  restrictions: Json[] = [];
  previews = new Map<string, { used: boolean; body: Json }>();
  memberships = [
    { organization_id: ORG, slug: "example", name: "Example Inc.", role: "owner" },
    { organization_id: ORG_B, slug: "second", name: "Second Ltd.", role: "read_only" },
  ];
  private sequence = 0;
  private readonly context: BrowserContext;
  private readonly origin: string;

  constructor(context: BrowserContext, origin: string) {
    this.context = context;
    this.origin = origin;
  }

  async install(): Promise<void> {
    await this.context.route(/\/(api|management)\/v1\/.+/, (route, request) => this.handle(route, request));
  }

  async signIn(): Promise<void> {
    this.signedIn = true;
    this.pendingMfa = false;
    this.csrf = "csrf_seeded";
    await this.cookie();
    await this.context.addInitScript((token) => window.sessionStorage.setItem("waf.csrf", token), this.csrf);
  }

  find(method: string, pattern: RegExp): Call[] {
    return this.calls.filter((call) => call.method === method && pattern.test(call.path));
  }

  seedConnector(slug: string, provider = "cloudflare", name = "Cloudflare Main"): StoredConnector {
    const connector = this.create({
      site_id: SITE,
      slug,
      provider,
      name,
      mode: "dry_run",
      scope: { environment: "production", host: "shop.example.com", method: "POST", path: "/api/login" },
      settings: this.settingsFor(provider),
    });
    const version = connector.versions[0];
    if (version) {
      version.status = "active";
      version.report = report([]);
      version.tested_at = NOW;
    }
    connector.active_version = 1;
    connector.state = "active";
    connector.health = "ok";
    return connector;
  }

  seedNetworkWide(slug: string): StoredConnector {
    const connector = this.seedConnector(slug, "fortigate", "FortiGate Edge");
    const version = connector.versions[0];
    if (version) {
      version.mode = "live";
      version.network_wide = true;
      version.report = report([], false, false);
    }
    return connector;
  }

  role(): string {
    return this.memberships[0]?.role ?? "";
  }

  seedRestriction(kind: "partial" | "active"): string {
    const id = this.id("aaaaaaaa");
    const target = (slug: string, provider: string, state: string, level: string, more: Json = {}): Json => ({
      action_id: `act_${slug}_0000000001`,
      connector_id: this.id("cccccccc"),
      slug,
      connector_version: 1,
      provider,
      mode: "dry_run",
      state,
      verification_level: level,
      remote_ref: "",
      checked_at: null,
      endpoint: "provider",
      expires_at: "2026-12-18T09:10:00Z",
      remaining_seconds: 540,
      attempts: 1,
      error_code: "",
      overdue: false,
      ...more,
    });
    const targets =
      kind === "partial"
        ? [
            target("cf-main", "cloudflare", "confirmed", "membership_checked", {
              remote_ref: "item-7f3a",
              checked_at: NOW,
            }),
            target("aws-backup", "aws_waf", "failed", "none", { error_code: "AUTH_REJECTED", attempts: 3 }),
            target("nginx-inner", "nginx_plus", "submitted", "accepted", { overdue: true, attempts: 2 }),
          ]
        : [
            target("cf-main", "cloudflare", "confirmed", "enforcement_checked", {
              remote_ref: "item-9b1c",
              checked_at: NOW,
            }),
          ];
    this.restrictions.unshift({
      id,
      site_id: SITE,
      preview_id: this.id("bbbbbbbb"),
      address: "203.0.113.7",
      scope: { environment: "production", host: "shop.example.com", method: "POST", path: "/api/login" },
      route_id: "login",
      reason: "Password guessing attack",
      state: kind === "partial" ? "partial" : "active",
      local_id: "loc_0000000001",
      expires_at: "2026-12-18T09:10:00Z",
      remaining_seconds: 540,
      created_by: "u1",
      approved_by: "u1",
      created_at: NOW,
      updated_at: NOW,
      revoke_reason: "",
      revoked_by: null,
      local: { state: "active", starts_at: NOW, expires_at: "2026-12-18T09:10:00Z" },
      targets,
    });
    return id;
  }

  private id(prefix: string): string {
    this.sequence += 1;
    return `${prefix}-0000-4000-8000-${String(this.sequence).padStart(12, "0")}`;
  }

  private settingsFor(provider: string): Record<string, string> {
    const profile = PROVIDERS.find((item) => item.id === provider);
    if (profile?.custom) {
      return { auth_ref: "agent://secret/custom-waf-demo" };
    }
    return Object.fromEntries(
      (profile?.config ?? []).map((key) => [
        key,
        key.endsWith("_ref") ? `agent://secret/${key.replace(/_ref$/, "")}` : `${key}-1`,
      ]),
    );
  }

  private templateFor(provider: string): Json | null {
    if (provider === "custom_rest") {
      return {
        version: 1,
        connector: "custom_rest",
        name: "Custom WAF",
        base_url: "https://waf.example.invalid",
        mode: "dry_run",
        auth: { type: "bearer", secret_ref: "agent://secret/custom-waf-demo" },
        scope: { environment: "production", host: "shop.example.com", method: "POST", path: "/api/login" },
        timeout_ms: 2000,
        max_attempts: 3,
        max_ttl_seconds: 600,
        follow_redirects: false,
        operations: {
          ban: {
            method: "POST",
            path: "/api/v1/restrictions",
            headers: { "Idempotency-Key": "{operation_id}" },
            body: {
              address: "{ip}",
              host: "{host}",
              method: "{method}",
              path: "{path}",
              ttl_seconds: "{remaining_seconds}",
              expires_at: "{expires_at}",
              reason_code: "{reason_code}",
              external_id: "{action_id}",
            },
            accept: [201, 202],
            remote_id_pointer: "/data/id",
          },
          status: {
            method: "GET",
            path: "/api/v1/restrictions/{remote_id}",
            accept: [200],
            state_pointer: "/data/state",
            active: ["active"],
            removed: ["revoked", "expired"],
          },
          unban: {
            method: "DELETE",
            path: "/api/v1/restrictions/{remote_id}",
            headers: { "Idempotency-Key": "{operation_id}" },
            accept: [200, 202, 204],
          },
        },
      };
    }
    return null;
  }

  private async setup(route: Route, body: Json | null): Promise<void> {
    if (!this.setupNeeded) {
      return fail(route, 404, "NOT_FOUND");
    }
    const text = (key: string) => (typeof body?.[key] === "string" ? String(body[key]).trim() : "");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(text("email"))) {
      return fail(route, 400, "EMAIL_INVALID");
    }
    if (text("name") === "") {
      return fail(route, 400, "NAME_INVALID");
    }
    if (text("organization_name") === "") {
      return fail(route, 400, "ORGANIZATION_NAME_INVALID");
    }
    if ([...String(body?.password ?? "")].length < 12) {
      return fail(route, 400, "PASSWORD_WEAK");
    }
    if (body?.setup_token !== SETUP_CODE) {
      return fail(route, 403, "SETUP_TOKEN_INVALID");
    }
    this.setupNeeded = false;
    this.signedIn = true;
    this.pendingMfa = false;
    this.csrf = "csrf_setup";
    this.memberships = [
      { organization_id: ORG, slug: "example", name: text("organization_name"), role: "owner" },
    ];
    await this.cookie();
    return ok(route, { status: "created", csrf_token: this.csrf, mfa_required: false }, 201);
  }

  private async cookie(): Promise<void> {
    await this.context.addCookies([
      {
        name: "__Host-waf_admin",
        value: "ses_mock",
        url: this.origin,
        secure: true,
        httpOnly: true,
        sameSite: "Lax",
      },
    ]);
  }

  private create(body: Json): StoredConnector {
    const connector: StoredConnector = {
      id: this.id("cccccccc"),
      site_id: String(body.site_id),
      slug: String(body.slug),
      provider: String(body.provider),
      name: String(body.name),
      region: String(body.region ?? ""),
      agent_group: String(body.agent_group ?? ""),
      state: "draft",
      health: "unknown",
      active_version: null,
      versions: [],
    };
    connector.versions.unshift(this.version(1, body, String(body.provider ?? "")));
    this.connectors.push(connector);
    return connector;
  }

  private version(number: number, body: Json, provider = ""): Version {
    return {
      version: number,
      mode: String(body.mode ?? "dry_run"),
      status: "draft",
      network_wide: false,
      scope: body.scope as Json,
      settings: body.settings as Record<string, string>,
      template: (body.template as Json) ?? this.templateFor(provider),
      automation: { enabled: false },
      report: null,
      tested_at: null,
      tested_by: null,
      created_by: "u1",
      created_at: NOW,
    };
  }

  private view(connector: StoredConnector): Json {
    const latest = connector.versions[0];
    const active = connector.versions.find((item) => item.version === connector.active_version);
    const tested = connector.versions.find((item) => item.report !== null);
    const last = tested?.report as
      { granted: string[]; missing: string[]; plan: string; quota: Json; scope_ok: boolean } | undefined;
    return {
      id: connector.id,
      site_id: connector.site_id,
      environment_id: "e1",
      environment: "production",
      slug: connector.slug,
      provider: connector.provider,
      name: connector.name,
      region: connector.region,
      agent_group: connector.agent_group,
      state: connector.state,
      health: connector.health,
      latest_version: latest?.version ?? 1,
      active_version: connector.active_version,
      mode: latest?.mode ?? "dry_run",
      active_mode: active?.mode ?? null,
      network_wide: latest?.network_wide ?? false,
      scope: latest?.scope,
      settings: latest?.settings,
      template: latest?.template ?? null,
      automation: latest?.automation,
      verified_permissions: last?.granted ?? [],
      missing_permissions: last?.missing ?? [],
      plan: last?.plan ?? "",
      quota: last?.quota ?? null,
      scope_ok: last?.scope_ok ?? null,
      tested_version: tested?.version ?? null,
      last_test_at: tested?.tested_at ?? null,
      versions: connector.versions,
      created_by: "u1",
      created_at: NOW,
      updated_at: NOW,
    };
  }

  private restrictionView(item: Json, live: boolean): Json {
    const targets = (item.targets as Json[]) ?? [];
    const count = (test: (target: Json) => boolean) => targets.filter(test).length;
    return {
      ...item,
      summary: {
        targets: targets.length,
        confirmed: count((target) => target.state === "confirmed"),
        pending: count(
          (target) =>
            target.state === "pending" || target.state === "submitted" || target.state === "revoking",
        ),
        failed: count((target) => target.state === "failed"),
        overdue: count((target) => target.overdue === true),
        finished: count((target) => ["revoked", "expired", "failed"].includes(String(target.state))),
      },
      stale: !live,
      ...(live ? {} : { stale_reason: this.staleDetail ? "AGENT_UNAVAILABLE" : "SNAPSHOT" }),
    };
  }

  private async handle(route: Route, request: Request): Promise<void> {
    const url = new URL(request.url());
    const method = request.method();
    const path = url.pathname;
    const headers = request.headers();
    let body: Json | null = null;
    try {
      body = request.postData() ? (JSON.parse(request.postData() ?? "") as Json) : null;
    } catch {
      body = null;
    }
    this.calls.push({ method, path, headers, body });

    if (path === "/api/v1/setup" && method === "GET") {
      return ok(route, { needed: this.setupNeeded, signup: this.signupOpen }, 200, {
        "Cache-Control": "no-store",
      });
    }
    if (path === "/api/v1/setup" && method === "POST") {
      return this.setup(route, body);
    }
    if (path === "/api/v1/auth/login" && method === "POST") {
      if (body?.email !== EMAIL || body?.password !== PASSWORD) {
        return fail(route, 401, "CREDENTIALS_INVALID");
      }
      this.signedIn = true;
      this.pendingMfa = this.mfaEnabled;
      this.csrf = this.mfaEnabled ? "csrf_pending" : "csrf_login";
      await this.cookie();
      return ok(route, { csrf_token: this.csrf, mfa_required: this.mfaEnabled });
    }
    if (!this.signedIn) {
      return fail(route, 401, "SESSION_REQUIRED");
    }
    if (method !== "GET" && headers["x-csrf-token"] !== this.csrf) {
      return fail(route, 403, "CSRF_REJECTED");
    }
    if (path === "/api/v1/auth/mfa/verify" && method === "POST") {
      if (!this.pendingMfa) {
        return fail(route, 403, "SESSION_ALREADY_VERIFIED");
      }
      if (body?.code !== TOTP) {
        return fail(route, 401, "MFA_INVALID");
      }
      this.pendingMfa = false;
      this.csrf = "csrf_verified";
      return ok(route, { csrf_token: this.csrf });
    }
    if (this.pendingMfa) {
      return fail(route, 403, "MFA_REQUIRED");
    }
    if (path === "/api/v1/auth/session" && method === "GET") {
      return ok(route, {
        user: { id: "u1", email: EMAIL, name: "Dana Operator", mfa_enabled: this.mfaEnabled },
        session: { id: "s1", expires_at: "2026-12-18T21:00:00Z", reauth_at: null },
        staff_role: this.staffRole,
        memberships: this.memberships,
      });
    }
    if (path === "/api/v1/auth/logout" && method === "POST") {
      this.signedIn = false;
      await this.context.clearCookies({ name: "__Host-waf_admin" });
      return route.fulfill({ status: 204 });
    }
    if (path === "/api/v1/auth/reauth" && method === "POST") {
      if (body?.password !== PASSWORD || (this.mfaEnabled && body?.code !== TOTP)) {
        return fail(route, 401, "CREDENTIALS_INVALID");
      }
      this.fresh = true;
      return ok(route, { reauth_at: NOW });
    }
    const fleet = path.match(/^\/api\/v1\/orgs\/([^/]+)\/(.+)$/);
    if (fleet && method === "GET") {
      if (fleet[1] === ORG_B) {
        return ok(route, []);
      }
      if (fleet[1] !== ORG) {
        return fail(route, 404, "ORGANIZATION_UNKNOWN");
      }
      if (fleet[2] === "projects") {
        return ok(route, [{ id: "p1", name: "Store", created_at: NOW }]);
      }
      if (fleet[2] === "projects/p1/environments") {
        return ok(route, [
          { id: "e1", project_id: "p1", name: "production", kind: "production", created_at: NOW },
        ]);
      }
      if (fleet[2] === "environments/e1/sites") {
        return ok(route, [
          {
            id: SITE,
            environment_id: "e1",
            name: "Storefront",
            hostname: "shop.example.com",
            profile: "web",
            verified: true,
            enforcement_ready: true,
            created_at: NOW,
          },
        ]);
      }
      return fail(route, 404, "NOT_FOUND");
    }
    if (!path.startsWith("/management/v1/")) {
      return fail(route, 404, "NOT_FOUND");
    }
    if (headers["x-waf-organization"] !== ORG) {
      return fail(route, 404, "ORGANIZATION_UNKNOWN");
    }
    const rest = path.slice("/management/v1".length);
    if (rest === "/providers" && method === "GET") {
      return ok(route, { providers: PROVIDERS });
    }
    if (rest === "/connectors" && method === "GET") {
      const site = url.searchParams.get("site_id");
      return ok(route, {
        connectors: this.connectors.filter((item) => item.site_id === site).map((item) => this.view(item)),
      });
    }
    if (rest === "/connectors" && method === "POST") {
      const settings = (body?.settings ?? {}) as Record<string, string>;
      for (const [key, value] of Object.entries(settings)) {
        if (key.endsWith("_ref") && !/^agent:\/\/secret\/[a-z0-9_-]{1,64}$/.test(value)) {
          return fail(route, 400, "CONNECTOR_INVALID", {
            detail: `${key} must be an agent vault reference`,
          });
        }
      }
      if (this.connectors.some((item) => item.site_id === body?.site_id && item.slug === body?.slug)) {
        return fail(route, 409, "SLUG_TAKEN");
      }
      const connector = this.create(body ?? {});
      return ok(route, this.view(connector), 201, { ETag: '"1"' });
    }
    const connectorPath = rest.match(/^\/connectors\/([^/]+)(\/(test|activate|disable))?$/);
    if (connectorPath) {
      const connector = this.connectors.find((item) => item.id === connectorPath[1]);
      if (!connector) {
        return fail(route, 404, "CONNECTOR_UNKNOWN");
      }
      const latest = connector.versions[0];
      if (!latest) {
        return fail(route, 404, "CONNECTOR_UNKNOWN");
      }
      const action = connectorPath[3];
      if (action === undefined && method === "GET") {
        return ok(route, this.view(connector), 200, { ETag: `"${latest.version}"` });
      }
      if (action === undefined && method === "PATCH") {
        if (this.conflictOnce) {
          this.conflictOnce = false;
          connector.versions.unshift({
            ...latest,
            version: latest.version + 1,
            network_wide: false,
            status: "draft",
            report: null,
            tested_at: null,
          });
          connector.name = "Changed elsewhere";
          return fail(route, 412, "VERSION_MISMATCH");
        }
        if (headers["if-match"] !== `"${latest.version}"`) {
          return fail(route, 412, "VERSION_MISMATCH");
        }
        const next = this.version(latest.version + 1, {
          mode: body?.mode ?? latest.mode,
          scope: body?.scope ?? latest.scope,
          settings: body?.settings ?? latest.settings,
        });
        connector.versions.unshift(next);
        connector.name = String(body?.name ?? connector.name);
        connector.region = String(body?.region ?? connector.region);
        connector.agent_group = String(body?.agent_group ?? connector.agent_group);
        return ok(route, this.view(connector), 200, { ETag: `"${next.version}"` });
      }
      if (this.agentDown && method === "POST") {
        return fail(route, 503, "AGENT_UNAVAILABLE");
      }
      if (action === "test" && method === "POST") {
        const target = connector.versions.find((item) => item.version === body?.version) ?? latest;
        const missing = this.missingOnce ? ["lists:edit"] : [];
        this.missingOnce = false;
        const perimeter = connector.provider === "fortigate";
        target.report = report(
          missing,
          target.mode !== "live" || (this.liveScopeOk && !perimeter),
          !perimeter,
        );
        target.network_wide = perimeter && target.mode === "live";
        target.tested_at = NOW;
        target.status = missing.length === 0 ? "tested" : "failed";
        connector.health = missing.length === 0 ? "ok" : "failing";
        return ok(route, {
          connector_id: connector.id,
          slug: connector.slug,
          version: target.version,
          status: target.status,
          health: connector.health,
          tested_at: NOW,
          report: target.report,
        });
      }
      if (action === "activate" && method === "POST") {
        if (!this.fresh) {
          return fail(route, 403, "REAUTH_REQUIRED");
        }
        const target = connector.versions.find((item) => item.version === body?.version);
        if (!target || target.status !== "tested") {
          return fail(route, 409, "VERSION_NOT_TESTED");
        }
        if (target.network_wide) {
          if (this.role() !== "owner") {
            return fail(route, 403, "PERMISSION_DENIED");
          }
          if (body?.acknowledge_network_wide !== true) {
            return fail(route, 409, "NETWORK_WIDE_ACK_REQUIRED");
          }
        } else if (
          target.mode === "live" &&
          (target.report as { scope_ok?: boolean } | null)?.scope_ok !== true
        ) {
          return fail(route, 409, "SCOPE_NOT_PROVEN");
        }
        for (const item of connector.versions) {
          if (item.status === "active") {
            item.status = "superseded";
          }
        }
        target.status = "active";
        connector.active_version = target.version;
        connector.state = "active";
        return ok(route, this.view(connector), 200, { ETag: `"${latest.version}"` });
      }
      if (action === "disable" && method === "POST") {
        if (connector.state === "disabled") {
          return fail(route, 409, "CONNECTOR_DISABLED");
        }
        for (const item of connector.versions) {
          if (item.status === "active") {
            item.status = "superseded";
          }
        }
        connector.active_version = null;
        connector.state = "disabled";
        return ok(route, this.view(connector));
      }
    }
    if (rest === "/restrictions/preview" && method === "POST") {
      if (this.agentDown) {
        return fail(route, 503, "AGENT_UNAVAILABLE");
      }
      const ids = (body?.connector_ids ?? []) as string[];
      const targets = ids.map((id, index) => {
        const connector = this.connectors.find((item) => item.id === id);
        const applicable = index === 0 || this.allApplicable;
        const active = connector?.versions.find((item) => item.version === connector.active_version);
        return {
          connector_id: id,
          slug: connector?.slug ?? "",
          version: connector?.active_version ?? 1,
          provider: connector?.provider ?? "",
          mode: active?.mode ?? "dry_run",
          network_wide: active?.network_wide ?? false,
          applicable,
          issues: applicable ? [] : [{ code: "IPV6_UNSUPPORTED", detail: "This target accepts IPv4 only." }],
          steps: applicable
            ? [
                step(
                  "add",
                  "POST",
                  "https://api.cloudflare.com/client/v4/accounts/account_id-1/rules/lists/list_id-1/items",
                  { ip: body?.address },
                ),
              ]
            : [],
          rollback: applicable
            ? [
                step(
                  "remove",
                  "DELETE",
                  "https://api.cloudflare.com/client/v4/accounts/account_id-1/rules/lists/list_id-1/items",
                  null,
                ),
              ]
            : [],
        };
      });
      const preview = {
        preview_id: this.id("bbbbbbbb"),
        expires_at: "2026-12-18T09:10:00Z",
        approval_token: APPROVAL,
        site_id: body?.site_id,
        address: body?.address,
        route_id: body?.route_id,
        scope: body?.scope,
        ttl_seconds: body?.ttl_seconds,
        reason: body?.reason,
        network_wide: targets.some((item) => item.network_wide),
        local: { applicable: true, issues: [] },
        targets,
        ...(body?.event_id
          ? {
              event: {
                id: String(body.event_id),
                at: "2026-12-18T09:00:00Z",
                address: String(body.address ?? "203.0.113.7"),
                route_id: String(body.route_id ?? "login"),
                action: "block",
                reason_code: "XSS_PATTERN",
              },
            }
          : {}),
        summary: {
          network_wide: targets.filter((item) => item.network_wide).length,
          targets: targets.length,
          applicable: targets.filter((item) => item.applicable).length,
          not_applicable: targets.filter((item) => !item.applicable).length,
        },
      };
      this.previews.set(preview.preview_id, { used: false, body: preview });
      if (this.hideWideFlags) {
        const { network_wide: omitted, ...bare } = preview;
        void omitted;
        return ok(
          route,
          {
            ...bare,
            targets: targets.map(({ network_wide: dropped, ...item }) => {
              void dropped;
              return item;
            }),
            summary: {
              targets: preview.summary.targets,
              applicable: preview.summary.applicable,
              not_applicable: preview.summary.not_applicable,
            },
          },
          201,
        );
      }
      return ok(route, preview, 201);
    }
    const approve = rest.match(/^\/restrictions\/([^/]+)\/approve$/);
    if (approve && method === "POST") {
      if (!this.fresh) {
        return fail(route, 403, "REAUTH_REQUIRED");
      }
      const preview = this.previews.get(approve[1] ?? "");
      if (!preview) {
        return fail(route, 404, "PREVIEW_UNKNOWN");
      }
      if (preview.used) {
        return fail(route, 409, "PREVIEW_USED");
      }
      if (body?.approval_token !== APPROVAL) {
        return fail(route, 403, "APPROVAL_REJECTED");
      }
      const wanted = preview.body.targets as {
        slug: string;
        provider: string;
        mode: string;
        network_wide: boolean;
        applicable: boolean;
      }[];
      if (preview.body.network_wide === true) {
        if (this.role() !== "owner") {
          return fail(route, 403, "PERMISSION_DENIED");
        }
        if (body?.confirm_network_wide !== true) {
          return fail(route, 409, "NETWORK_WIDE_CONFIRMATION_REQUIRED");
        }
      }
      preview.used = true;
      const id = this.seedRestriction("active");
      const created = this.restrictions[0];
      if (created) {
        const template = (created.targets as Json[])[0] ?? {};
        const chosen = wanted.filter((item) => item.applicable);
        if (chosen.length > 0) {
          created.targets = chosen.map((item, index) => ({
            ...template,
            action_id: `act_${item.slug}_000000000${index}`,
            slug: item.slug,
            provider: item.provider,
            mode: item.mode,
            network_wide: item.network_wide,
            ...(item.slug === this.failSlug
              ? {
                  state: "failed",
                  verification_level: "none",
                  remote_ref: "",
                  checked_at: null,
                  error_code: "AUTH_REJECTED",
                }
              : {}),
          }));
          if (chosen.some((item) => item.slug === this.failSlug)) {
            created.state = "partial";
          }
        }
        created.network_wide = preview.body.network_wide;
        created.address = preview.body.address;
        created.reason = preview.body.reason;
        created.scope = preview.body.scope;
        created.route_id = preview.body.route_id;
      }
      return ok(
        route,
        {
          restriction_id: id,
          local_id: "loc_0000000001",
          state: "active",
          expires_at: "2026-12-18T09:10:00Z",
          actions: [],
          rejected: [],
        },
        202,
      );
    }
    if (rest === "/restrictions" && method === "GET") {
      return ok(route, { restrictions: this.restrictions.map((item) => this.restrictionView(item, false)) });
    }
    const restriction = rest.match(/^\/restrictions\/([^/]+)(\/revoke)?$/);
    if (restriction) {
      const item = this.restrictions.find((entry) => entry.id === restriction[1]);
      if (!item) {
        return fail(route, 404, "RESTRICTION_UNKNOWN");
      }
      const targets = item.targets as Json[];
      if (restriction[2] === undefined && method === "GET") {
        if (item.state === "revoking" && item.revokePolls === 1) {
          item.state = "revoked";
          for (const target of targets) {
            target.state = target.state === "failed" ? "failed" : "revoked";
            target.verification_level =
              target.state === "revoked" ? "removal_checked" : target.verification_level;
            target.overdue = false;
          }
        } else if (item.state === "revoking") {
          item.revokePolls = 1;
        }
        return ok(route, this.restrictionView(item, !this.staleDetail));
      }
      if (restriction[2] === "/revoke" && method === "POST") {
        const reason = String(body?.reason ?? "");
        if (reason.length < 5) {
          return fail(route, 400, "REASON_INVALID");
        }
        if (["revoked", "expired"].includes(String(item.state))) {
          return fail(route, 409, "RESTRICTION_FINISHED");
        }
        item.state = "revoking";
        item.revoke_reason = reason;
        for (const target of targets) {
          if (target.state !== "failed") {
            target.state = "revoking";
          }
        }
        return ok(
          route,
          {
            restriction_id: item.id,
            operation_id: "op_0000000001",
            state: "revoking",
            receipts: targets.map((target) => ({
              action_id: target.action_id,
              receipt_id: "rcp_1",
              status: "accepted",
            })),
          },
          202,
        );
      }
    }
    if ((rest === "/enforcement/halt" || rest === "/enforcement/resume") && method === "POST") {
      if (!this.fresh) {
        return fail(route, 403, "REAUTH_REQUIRED");
      }
      const halting = rest.endsWith("halt");
      this.halt = halting ? (body?.level as "adds" | "all") : "";
      this.haltReason = halting ? String(body?.reason ?? "") : "";
      return ok(route, { site_id: body?.site_id, halted: halting, level: this.halt });
    }
    const designerPath = rest.match(/^\/designer\/([a-z]+)$/);
    if (designerPath && method === "GET" && designerPath[1] === "rules") {
      return ok(route, {
        format: "connector-template/v1",
        variables: [
          {
            name: "ip",
            type: "address",
            example: "192.0.2.25",
            header: false,
            required: true,
            operations: ["ban", "unban"],
          },
          {
            name: "action_id",
            type: "identifier",
            example: "act_preview_000000",
            header: true,
            required: true,
            operations: ["ban", "unban"],
          },
        ],
        headers: ["Idempotency-Key", "X-Request-Id"],
        auth: [{ type: "bearer", fields: [{ name: "secret_ref", kind: "reference", choices: [] }] }],
        methods: { ban: ["POST", "PUT"], status: ["GET"], unban: ["DELETE", "POST"], probe: ["GET"] },
        fields: { ban: ["method", "path", "headers", "body", "accept", "remote_id_pointer"] },
        bounds: {
          timeout_ms: 10000,
          max_attempts: 5,
          max_ttl_seconds: 3600,
          accept_codes: 8,
          states: 8,
          body_fields: 128,
          body_depth: 6,
          template_bytes: 65536,
        },
      });
    }
    if (designerPath && method === "POST") {
      if (designerPath[1] === "validate") {
        try {
          const tpl = body?.template as Json;
          if (tpl && typeof tpl === "object" && "connector" in tpl) {
            return ok(route, { valid: true, sha256: "a".repeat(64) });
          }
        } catch {}
        return ok(route, { valid: false, error: "template is incomplete" });
      }
      if (designerPath[1] === "export") {
        const tpl = body?.template;
        return ok(
          route,
          {
            format: "connector-template/v1",
            connector: body?.provider ?? "custom_rest",
            sha256: "b".repeat(64),
            template: tpl,
          },
          200,
          { "Content-Disposition": 'attachment; filename="template.json"' },
        );
      }
      if (designerPath[1] === "import") {
        const doc = body?.document as Json;
        if (doc && typeof doc === "object" && "sha256" in doc) {
          return ok(route, {
            provider: (doc as Record<string, Json>).connector ?? "custom_rest",
            template: (doc as Record<string, Json>).template,
            sha256: (doc as Record<string, Json>).sha256,
            verified: true,
          });
        }
        return fail(route, 400, "CONNECTOR_INVALID", { detail: "document is not an export envelope" });
      }
      if (designerPath[1] === "diff") {
        return ok(route, { changes: [] });
      }
      if (designerPath[1] === "simulate") {
        return ok(route, {
          operation: body?.operation ?? "ban",
          requests: [
            step("ban", "POST", "https://waf.example.invalid/api/v1/restrictions", { address: "192.0.2.25" }),
          ],
          verdict: "pending",
          code: "ACCEPTED_UNCONFIRMED",
          remote_id: "r-1001",
          evidence: "accepted",
          follow_up: "status",
          network_requests: 0,
        });
      }
      if (designerPath[1] === "starter") {
        return ok(route, {
          template: {
            version: 1,
            connector: "custom_rest",
            name: body?.name ?? "Custom WAF",
            base_url: "https://waf.example.invalid",
          },
        });
      }
    }
    if (rest === "/discovery/providers" && method === "GET") {
      return ok(route, { providers: ["cloudflare", "aws_waf"] });
    }
    const discoverPath = rest.match(/^\/connectors\/([^/]+)\/discover$/);
    if (discoverPath && method === "POST") {
      const connector = this.connectors.find((item) => item.id === discoverPath[1]);
      if (!connector) {
        return fail(route, 404, "CONNECTOR_UNKNOWN");
      }
      const discoverable = ["cloudflare", "aws_waf"];
      if (!discoverable.includes(connector.provider)) {
        return ok(route, {
          resources: [],
          issues: [
            { code: "DISCOVERY_NOT_SUPPORTED", detail: "This provider does not support resource discovery." },
          ],
          truncated: false,
        });
      }
      return ok(route, {
        resources: [
          {
            kind: "zone",
            id: "z1",
            name: "shop.example.com",
            detail: "active",
            selectable: true,
            settings: { zone_id: "z1" },
          },
          {
            kind: "list",
            id: "l1",
            name: "wafvox_block",
            detail: "ip list, 12 items",
            selectable: true,
            settings: { list_id: "l1" },
          },
          {
            kind: "list",
            id: "l2",
            name: "partner_hosts",
            detail: "hostname list, 0 items",
            selectable: false,
            settings: { list_id: "l2" },
          },
        ],
        issues: [],
        truncated: false,
      });
    }
    if (rest === "/enforcement/status" && method === "GET") {
      if (this.agentDown) {
        return fail(route, 503, "AGENT_UNAVAILABLE");
      }
      return ok(route, {
        halt: this.halt,
        reason: this.haltReason,
        depth: { add: 2, remove: 1, verify: 4 },
        adds: 2,
        removals: 1,
        verifications: 4,
        oldest_age_seconds: 95,
        overdue_removals: 1,
        paused_connectors: ["aws-backup"],
        alerts: [
          {
            id: "alert-1",
            kind: "removal_overdue",
            severity: "high",
            action_id: "act_1",
            connector_id: "aws-backup",
            code: "AUTH_REJECTED",
            at: NOW,
            open: true,
          },
          {
            id: "alert-2",
            kind: "quota_low",
            severity: "low",
            action_id: "",
            connector_id: "cf-main",
            code: "",
            at: NOW,
            open: false,
          },
        ],
      });
    }
    return fail(route, 404, "NOT_FOUND");
  }
}

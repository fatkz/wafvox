import type { BrowserContext, Page, Route } from "@playwright/test";
import { ORG, SITE } from "./backend";

export const NOW = "2026-12-18T09:00:00Z";
export const ALIAS = "5e".repeat(32);
export const JOIN_TOKEN = ["wj", "sample", "join", "value"].join("_");
export const ENVIRONMENT = "44444444-4444-4444-8444-444444444444";
export const SCORE_NOTE =
  "A score is the answer of the model to one question about one sampled value. It is not an attack probability and it is not a calibrated confidence.";

export const WIDTHS = [390, 768, 1024, 1440] as const;
export const THEMES = ["light", "dark"] as const;

type Json = Record<string, unknown>;

interface Seen {
  method: string;
  path: string;
  query: string;
  body: Json | null;
}

function event(
  id: number,
  action: string,
  would: string,
  route: string,
  reason: string,
  field: string,
): Json {
  return {
    id,
    environment_id: ENVIRONMENT,
    site_id: SITE,
    agent_id: "55555555-5555-4555-8555-555555555555",
    request_id: `req-sample-${id}`,
    decision_id: `dec-sample-${id}`,
    route_id: route,
    policy_version: "rev-7",
    mode: action === "allow" && would === "block" ? "observe" : "enforce",
    action,
    would_action: would,
    origin: reason.startsWith("SECURITY") ? "security" : reason === "" ? "none" : "contract",
    severity: "low",
    reason_code: reason,
    rule_id: reason === "" ? "" : "sample-rule-v1",
    field,
    http_status: action === "block" ? 400 : 200,
    client_address: "203.0.113.7",
    session_ref: ALIAS,
    subject_ref: "",
    at: NOW,
    received_at: NOW,
  };
}

export const EVENTS = [
  event(104, "block", "block", "search-v1", "PAGE_RANGE", "query.page"),
  event(103, "allow", "block", "search-v1", "SECURITY_XSS", "query.q"),
  event(102, "allow", "allow", "search-v1", "", ""),
  event(101, "rate_limit", "rate_limit", "login-v1", "RATE_LIMIT", ""),
];

const SEARCH_ROUTE = {
  id: "search-v1",
  method: "GET",
  path: "/search",
  mode: "enforce",
  description: "Product search",
  query: [
    {
      name: "q",
      type: "string",
      required: true,
      multi: false,
      min_length: 1,
      max_length: 100,
      deny: ["html_tag"],
    },
    { name: "page", type: "integer", required: false, multi: false, minimum: 1, maximum: 100 },
  ],
  additional_query: "reject",
  response: { fields: ["items[].id", "items[].name", "items[].price"] },
};

const VERDICT = {
  action: "allow",
  would_action: "allow",
  route_id: "search-v1",
  origin: "none",
  severity: "",
  reason_code: "",
  rule_id: "",
  field: "",
  client_status: 200,
};

function recommendation(id: string, more: Json = {}): Json {
  return {
    id,
    kind: "rule_may_be_too_strict",
    site_id: SITE,
    route_id: "search-v1",
    method: "GET",
    route: "/search",
    location: "query",
    field: "q",
    model: { provider: "local", name: "sample-model", version: "2026-12" },
    evaluation: {
      question: "Is this value a plausible product search?",
      reviews: 40,
      agreeing: 36,
      share_percent: 90,
      mean_score: 0.87,
      min_score: 0.61,
      max_score: 0.98,
      score_bound: 0.8,
      min_reviews: 30,
      min_share_percent: 80,
      window_start: "2026-12-11T09:00:00Z",
      window_end: NOW,
    },
    examples: [
      {
        sample_id: "smp_1",
        excerpt: "wireless headphones with [EMAIL] engraving",
        score: 0.93,
        truncated: true,
      },
    ],
    proposed_change: {
      available: true,
      change: {
        operation: "raise_max_length",
        site_id: SITE,
        route_id: "search-v1",
        location: "query",
        field: "q",
        max_length: 160,
        observed_reason: "Q_LENGTH",
      },
      reason: "",
    },
    state: "open",
    feedback: null,
    created_at: NOW,
    updated_at: NOW,
    decided_by: null,
    decided_at: null,
    decision_note: "",
    draft_revision: null,
    score_note: SCORE_NOTE,
    ...more,
  };
}

function linked(id: string, more: Json = {}): Json {
  return {
    id,
    site_id: SITE,
    state: "active",
    address: "198.51.100.24",
    route_id: "search-v1",
    linked_by: ["event", "address"],
    created_at: NOW,
    updated_at: NOW,
    expires_at: "2026-12-18T10:00:00Z",
    remaining_seconds: 3600,
    tasks: [
      { action_id: "act_sample_1", provider: "cloudflare", mode: "live", state: "confirmed" },
      { action_id: "act_sample_2", provider: "aws_waf", mode: "live", state: "failed" },
    ],
    ...more,
  };
}

function alertRule(id: string, kind: string, thresholds: Json | null, more: Json = {}): Json {
  return {
    id,
    kind,
    enabled: true,
    severity: "warning",
    threshold: 0,
    thresholds,
    window_seconds: 0,
    cooldown_seconds: 900,
    resolve_after: 2,
    channels: ["in_app", "webhook"],
    muted_until: null,
    default: true,
    revision: 1,
    created_at: NOW,
    updated_at: NOW,
    ...more,
  };
}

function alertItem(id: string, kind: string, state: string, severity: string, more: Json = {}): Json {
  return {
    id,
    rule_id: "rul_sample_1",
    kind,
    severity,
    state,
    key: `${kind}:${SITE}`,
    site_id: SITE,
    agent_id: null,
    numbers: { count: 12 },
    codes: null,
    occurrences: 3,
    opened_at: NOW,
    first_seen_at: NOW,
    last_seen_at: NOW,
    recovered_at: null,
    resolution: "",
    muted_until: null,
    mute_reason: "",
    ...more,
  };
}

const LEDGER_TOTALS = {
  allowed: 950,
  observed: 30,
  blocked_validation: 12,
  blocked_security: 5,
  blocked_policy: 2,
  blocked_restriction: 1,
  unavailable: 0,
  forwarded: 980,
  origin_failed: 0,
  response_held: 0,
  deferred_forwards: 0,
  requests: 1000,
  blocked: 20,
  origin_attempts: 980,
  decisions: 0,
  dropped_events: 0,
  dropped_samples: 0,
  records: 60,
  engine: { count: 1000, mean_ms: 0.4, p50_ms: 0.3, p95_ms: 0.9, p99_ms: 1.4 },
  total: { count: 1000, mean_ms: 20, p50_ms: 18, p95_ms: 40, p99_ms: 61.5 },
  upstream: { count: 980, mean_ms: 19, p50_ms: 17, p95_ms: 38, p99_ms: 60 },
};

function providerConnection(kind: string): Json {
  const builtIn = kind === "celeris";
  return {
    kind,
    configured: false,
    active: false,
    source: "none",
    address: builtIn ? "https://inference.celeris.ai" : "",
    decision_model: builtIn ? "celeris-1.1-decision" : "",
    draft_model: builtIn ? "celeris-1" : "",
    input_price: "0.000000000",
    output_price: "0.000000000",
    key_stored: false,
    key_updated_at: null,
    key_updated_by: null,
    revision: 0,
    updated_at: null,
    updated_by: null,
  };
}

export class Workspace {
  seen: Seen[] = [];
  offline = false;
  forbidden: RegExp | null = null;
  emptyEvents = false;
  emptyOrg = false;
  openGaps = 0;
  settled = true;
  refusal: { pattern: RegExp; status: number; code: string } | null = null;
  dispute: Json | null = null;
  retention: Json = {
    event_days: 30,
    minute_days: 90,
    summary_days: 400,
    bounds: {
      event_days: { min: 1, max: 90 },
      minute_days: { min: 7, max: 400 },
      summary_days: { min: 90, max: 1100 },
    },
    revision: 1,
    updated_by: null,
    updated_at: null,
  };
  rules: Json[] = [
    alertRule("rul_sample_1", "refusal_series", { count: 20 }),
    alertRule("rul_sample_2", "agent_silent", { minutes: 5 }, { severity: "critical" }),
    alertRule("rul_sample_3", "refusal_disputed", null, { severity: "info", channels: ["in_app"] }),
  ];
  alerts: Json[] = [
    alertItem("alr_sample_1", "refusal_series", "open", "warning"),
    alertItem("alr_sample_2", "agent_silent", "open", "critical", { numbers: { minutes: 9 } }),
    alertItem("alr_sample_3", "usage_gap", "recovered", "warning", { recovered_at: NOW }),
  ];
  webhooks: Json[] = [];
  deliveries: Json[] = [];
  withheld: string[] = [];
  routeRemoved = false;
  noSession = false;
  unknownSession = false;
  noMarkers = false;
  joinTokens: Json[] = [];
  grants: Json[] = [];
  settingsRefusal = "";
  connectionRefusal: { code: string; refusal: string } | null = null;
  connectionReauth = false;
  connections: Json = {
    items: [providerConnection("celeris"), providerConnection("openai_compatible")],
    installation_key: false,
    editable: true,
    allowed: true,
  };
  settings: Json = {
    provider: "local",
    external_calls: false,
    privacy_confirmed: false,
    privacy_confirmed_by: null,
    privacy_confirmed_at: null,
    privacy_basis: "self_declared",
    draft_assist: false,
    traffic_review: false,
    monthly_cap: "0.00",
    sampling: { enabled: false, random_per_million: 0, uncertain_per_million: 0, per_minute: 0, queue: 0 },
    limits: { timeout_seconds: 10, calls_per_minute: 30, intake_per_minute: 120, queue: 1000 },
    key_installed: false,
    required_acknowledgement: "external-calls-accepted",
    revision: 1,
    updated_by: null,
    updated_at: null,
  };
  recommendations: Json[] = [
    recommendation("rec_sample_1"),
    recommendation("rec_sample_2", {
      kind: "field_accepts_contradicting_values",
      field: "page",
      proposed_change: {
        available: false,
        change: null,
        reason: "No safe automatic change exists for this kind.",
      },
    }),
  ];

  find(method: string, pattern: RegExp): Seen[] {
    return this.seen.filter((call) => call.method === method && pattern.test(call.path));
  }

  async install(context: BrowserContext): Promise<void> {
    await context.route(
      /\/api\/v1\/orgs\/[^/]+\/(events|agents|members|invitations|audit|sites\/|ai\/|exports|traffic\/|usage|alert|sessions\/|support-grants)/,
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

  private refuse(route: Route, status: number, code: string) {
    return this.answer(route, { error: "error", code, request_id: "req-sample-1" }, status);
  }

  private async handle(route: Route): Promise<void> {
    const request = route.request();
    const url = new URL(request.url());
    const method = request.method();
    const path = url.pathname.split("/").slice(5).join("/");
    let body: Json | null = null;
    try {
      body = request.postData() ? (JSON.parse(request.postData() ?? "") as Json) : null;
    } catch {
      body = null;
    }
    this.seen.push({ method, path, query: url.search, body });
    if (this.offline) {
      return route.abort("connectionrefused");
    }
    const other = !url.pathname.includes(ORG);
    if (other && !path.startsWith("traffic/")) {
      return this.answer(
        route,
        path.startsWith("ai/") || path.startsWith("events") ? { items: [], next: null } : [],
      );
    }
    if (this.forbidden?.test(path)) {
      return this.refuse(route, 403, "PERMISSION_DENIED");
    }
    if (this.refusal?.pattern.test(`${method} ${path}`)) {
      return this.refuse(route, this.refusal.status, this.refusal.code);
    }
    const quiet = this.emptyOrg || other;
    if (path === "traffic/summary") {
      return this.answer(route, {
        from: url.searchParams.get("from"),
        to: url.searchParams.get("to"),
        source: "usage_ledger",
        sampling_rate: 1,
        requests_per_second: quiet ? 0 : 0.28,
        requests: quiet ? 0 : 1000,
        allowed: quiet ? 0 : 950,
        blocked: quiet ? 0 : 20,
        would_block: quiet ? 0 : 30,
        validation_rejected: quiet ? 0 : 12,
        security_rejected: quiet ? 0 : 5,
        policy_rejected: quiet ? 0 : 2,
        restriction_rejected: quiet ? 0 : 1,
        unavailable: 0,
        origin_errors: 0,
        latency_ms: quiet ? { p50: 0, p95: 0, p99: 0 } : { p50: 18, p95: 40, p99: 61.5 },
        latency_samples: quiet ? 0 : 1000,
        open_gaps: this.openGaps,
        complete: this.settled && this.openGaps === 0,
        generated_at: NOW,
      });
    }
    if (path === "traffic/series") {
      return this.answer(route, {
        step_seconds: 300,
        unit: "requests",
        source: "usage_ledger",
        sampling_rate: 1,
        from: url.searchParams.get("from"),
        to: url.searchParams.get("to"),
        points: quiet
          ? []
          : [0, 1, 2, 3].map((index) => ({
              at: `2026-12-18T08:${String(index * 5).padStart(2, "0")}:00Z`,
              allowed: 200 + index * 25,
              blocked: 3 + index,
              restriction_rejected: index === 0 ? 0 : 1,
              would_block: 5 + index,
              unavailable: 0,
            })),
      });
    }
    if (path === "traffic/reasons") {
      return this.answer(
        route,
        quiet
          ? []
          : [
              { reason_code: "PAGE_RANGE", count: 12 },
              { reason_code: "SECURITY_XSS", count: 5 },
            ],
      );
    }
    if (path === "traffic/latency") {
      return this.answer(
        route,
        ["local_inspection", "origin_wait", "total"].map((stage, index) => ({
          stage,
          unit: "ms",
          step_seconds: 300,
          p50: quiet ? 0 : 0.3 + index * 9,
          p95: quiet ? 0 : 0.9 + index * 19,
          p99: quiet ? 0 : 1.4 + index * 30,
          samples: quiet ? 0 : 1000,
          points: quiet
            ? []
            : [0, 1, 2].map((point) => ({
                at: `2026-12-18T08:${String(point * 5).padStart(2, "0")}:00Z`,
                p50: 0.3,
                p95: 0.9 + point,
                p99: 1.4,
                samples: 300,
              })),
        })),
      );
    }
    if (path === "traffic/markers") {
      return this.answer(route, {
        from: url.searchParams.get("from"),
        to: url.searchParams.get("to"),
        site_id: null,
        environment_id: null,
        items:
          quiet || this.noMarkers
            ? []
            : [
                {
                  at: "2026-12-18T08:11:00Z",
                  kind: "rollback",
                  site_id: SITE,
                  environment_id: ENVIRONMENT,
                  version_id: "v8",
                  version_label: "rev-8",
                  serial: 8,
                  actor_type: "user",
                  restored_label: "rev-6",
                },
                {
                  at: "2026-12-18T08:06:00Z",
                  kind: "rollout",
                  site_id: SITE,
                  environment_id: ENVIRONMENT,
                  version_id: "v7",
                  version_label: "rev-7",
                  serial: 7,
                  actor_type: "user",
                  restored_label: null,
                },
              ],
        truncated: false,
      });
    }
    if (path === "traffic/restrictions") {
      return this.answer(route, {
        window: url.searchParams.get("window") ?? "15m",
        from: NOW,
        to: NOW,
        source: "events",
        refused_sessions: quiet ? 0 : 3,
        refused_addresses: quiet ? 0 : 2,
        refusals: quiet ? 0 : 9,
        last_refused_at: quiet ? null : NOW,
        truncated: false,
        operator_restrictions: this.withheld.includes("restrictions")
          ? null
          : { active: quiet ? 0 : 1, source: "managed_restrictions" },
      });
    }
    const session = path.match(/^sessions\/([^/]+)$/);
    if (session) {
      if (this.unknownSession || session[1] !== ALIAS) {
        return this.refuse(route, 404, "SESSION_UNKNOWN");
      }
      const first = url.searchParams.get("before") === null;
      return this.answer(route, {
        session_ref: ALIAS,
        from: url.searchParams.get("from") ?? NOW,
        to: url.searchParams.get("to") ?? NOW,
        first_seen_at: "2026-12-18T08:00:00Z",
        last_seen_at: NOW,
        events: 4,
        truncated: false,
        by_action: { allow: 2, block: 1, rate_limit: 1 },
        by_reason: [
          { reason_code: "PAGE_RANGE", events: 1 },
          { reason_code: "RATE_LIMIT", events: 1 },
        ],
        routes: [
          { route_id: "search-v1", events: 3, blocked: 1 },
          { route_id: "login-v1", events: 1, blocked: 0 },
        ],
        sites: [{ site_id: SITE, events: 4 }],
        restricted: true,
        restriction: {
          state: this.withheld.includes("restrictions") ? "unknown" : "active",
          refused_events: 1,
          last_refused_at: NOW,
          operator_restrictions: this.withheld.includes("restrictions") ? null : [linked("res_sample_1")],
        },
        items: first ? EVENTS.slice(0, 3) : EVENTS.slice(3),
        next_before: first ? 102 : null,
      });
    }
    if (path === "ai/comparison") {
      const cell = (local: string, verdict: string, agreement: string, count: number) => ({
        local_action: local,
        verdict,
        agreement,
        count: quiet ? 0 : count,
      });
      return this.answer(route, {
        from: url.searchParams.get("from") ?? NOW,
        to: url.searchParams.get("to") ?? NOW,
        site_id: url.searchParams.get("site"),
        question: "contradicts_field_use",
        bounds: { plausible_at_most: 0.2, contradicts_from: 0.8 },
        samples: quiet ? 0 : 60,
        reviewed: quiet ? 0 : 50,
        agreed: quiet ? 0 : 41,
        disagreed: quiet ? 0 : 5,
        inconclusive: quiet ? 0 : 4,
        missed: quiet ? 0 : 2,
        possible_false_rejections: quiet ? 0 : 3,
        cells: [
          cell("allow", "plausible", "agreed", 38),
          cell("allow", "uncertain", "inconclusive", 3),
          cell("allow", "contradicts", "disagreed", 2),
          cell("allow", "unscored", "inconclusive", 0),
          cell("block", "plausible", "disagreed", 3),
          cell("block", "uncertain", "inconclusive", 1),
          cell("block", "contradicts", "agreed", 3),
          cell("block", "unscored", "inconclusive", 0),
        ],
        unreviewed: {
          queued: 4,
          reviewing: 0,
          failed: 3,
          expired: 1,
          skipped_budget: 2,
          skipped_provider: 0,
        },
        failed: 3,
        skipped: 2,
        expired: 1,
        pending: 4,
        spend: { cost: "0.003700000", input_tokens: 5200, cached_input_tokens: 0, output_tokens: 640 },
        models: quiet
          ? []
          : [
              {
                provider: "local",
                model: "sample-model",
                reviewed: 50,
                agreed: 41,
                disagreed: 5,
                inconclusive: 4,
                missed: 2,
                possible_false_rejections: 3,
                cost: "0.003700000",
              },
            ],
        truncated: false,
        note: SCORE_NOTE,
      });
    }
    if (path === "ai/missed") {
      return this.answer(route, {
        from: url.searchParams.get("from") ?? NOW,
        to: url.searchParams.get("to") ?? NOW,
        site_id: url.searchParams.get("site"),
        question: "contradicts_field_use",
        contradicts_from: 0.8,
        items: quiet
          ? []
          : [
              {
                id: "smp_9",
                site_id: SITE,
                route_id: "search-v1",
                method: "GET",
                route: "/search",
                field: { name: "q", location: "query", type: "string" },
                verdict: "contradicts",
                score: 0.91,
                local_action: "allow",
                local_reason: "",
                trigger: "uncertain",
                policy_version: "rev-7",
                provider: "local",
                model: "sample-model",
                at: NOW,
                reviewed_at: NOW,
                recommendation_id: "rec_sample_1",
                excerpt: "wireless [EMAIL] headphones",
                redactions: 1,
                truncated: false,
              },
            ],
        next: null,
        note: SCORE_NOTE,
      });
    }
    const tokens = path.match(/^sites\/[^/]+\/join-tokens(?:\/([^/]+)\/revoke)?$/);
    if (tokens) {
      if (tokens[1]) {
        const found = this.joinTokens.find((item) => item.id === tokens[1]);
        if (!found) {
          return this.refuse(route, 404, "JOIN_TOKEN_UNKNOWN");
        }
        found.status = "revoked";
        found.revoked_at = NOW;
        return this.answer(route, {
          id: found.id,
          status: "revoked",
          revoked_at: NOW,
          already_revoked: false,
        });
      }
      if (method === "POST") {
        const created = {
          id: `77777777-7777-4777-8777-00000000000${this.joinTokens.length + 1}`,
          site_id: SITE,
          label: String(body?.label),
          status: "active",
          created_at: NOW,
          created_by: "u1",
          expires_at: "2026-12-19T09:00:00Z",
          max_uses: (body?.max_uses as number | undefined) ?? null,
          uses: 0,
          last_used_at: null,
          refused_attempts: 0,
          last_refused_at: null,
          revoked_at: null,
        };
        this.joinTokens.unshift(created);
        return this.answer(route, { ...created, token: JOIN_TOKEN }, 201);
      }
      return this.answer(route, this.joinTokens);
    }
    const grant = path.match(/^support-grants(?:\/([^/]+))?$/);
    if (grant) {
      if (method === "POST") {
        const created = {
          id: `99999999-9999-4999-8999-00000000000${this.grants.length + 1}`,
          staff_user_id: "u9",
          granted_by: "u1",
          reason: String(body?.reason),
          expires_at: "2026-12-18T13:00:00Z",
          revoked_at: null,
          created_at: NOW,
          active: true,
        };
        this.grants.unshift(created);
        return this.answer(route, created, 201);
      }
      if (method === "DELETE") {
        const found = this.grants.find((item) => item.id === grant[1]);
        if (!found) {
          return this.refuse(route, 404, "SUPPORT_GRANT_UNKNOWN");
        }
        found.active = false;
        found.revoked_at = NOW;
        return this.answer(route, { id: found.id, revoked_at: NOW });
      }
      return this.answer(route, { items: this.grants });
    }
    if (path === "usage/summary") {
      return this.answer(route, {
        from: "2026-12-17T09:00:00Z",
        to: NOW,
        granularity: "hour",
        site_id: null,
        totals: quiet
          ? { ...LEDGER_TOTALS, requests: 0, blocked: 0, observed: 0, origin_attempts: 0 }
          : LEDGER_TOTALS,
        buckets: [],
        sites: quiet ? [] : [{ site_id: SITE, ...LEDGER_TOTALS }],
        minute_data_from: "2026-09-19T00:00:00Z",
        open_gaps: this.openGaps,
        settled: this.settled,
        complete: this.settled && this.openGaps === 0,
      });
    }
    if (path === "usage/routes") {
      return this.answer(route, {
        from: url.searchParams.get("from"),
        to: url.searchParams.get("to"),
        site_id: null,
        items: quiet ? [] : [{ site_id: SITE, route_id: "search-v1", ...LEDGER_TOTALS }],
        truncated: false,
      });
    }
    if (path === "usage/gaps") {
      return this.answer(route, {
        streams: quiet
          ? []
          : [
              {
                agent_id: "55555555-5555-4555-8555-555555555555",
                site_id: SITE,
                epoch: "ep-1",
                contiguous: 60,
                highest: 62,
                missing: this.openGaps,
                open_gaps: this.openGaps,
                records: 60,
                first_seen: NOW,
                last_seen: NOW,
                first_minute: "2026-12-18T08:00:00Z",
                last_minute: NOW,
                gaps: [],
                gaps_truncated: false,
              },
            ],
        epoch_changes: [],
        conflicts: [],
        truncated: false,
      });
    }
    if (path === "usage/reconcile") {
      return this.answer(route, {
        verdict: "explained",
        site_id: body?.site_id,
        from: body?.from,
        to: body?.to,
        evaluated_at: NOW,
        ledger: LEDGER_TOTALS,
        events: {
          blocked_validation: 12,
          blocked_security: 5,
          blocked_policy: 2,
          blocked_restriction: 1,
          blocked: 20,
        },
        origin: body?.origin ?? null,
        checks: [
          { class: "blocked", source: "events", ledger: 20, reference: 20, difference: 0, accounted: true },
          {
            class: "forwarded",
            source: "origin",
            ledger: 980,
            reference: 978,
            difference: -2,
            accounted: true,
          },
        ],
        differences: [],
        causes: [{ code: "origin_failed", count: 2, blocking: false }],
      });
    }
    if (path === "usage/retention") {
      if (method === "PUT") {
        this.retention = {
          ...this.retention,
          ...body,
          revision: Number(this.retention.revision) + 1,
          updated_by: "u1",
          updated_at: NOW,
        };
      }
      return this.answer(route, this.retention);
    }
    if (path === "alert-rules") {
      if (method === "POST") {
        const created = alertRule(`rul_sample_${this.rules.length + 1}`, String(body?.kind), null, {
          default: false,
        });
        this.rules.push(created);
        return this.answer(route, created, 201);
      }
      return this.answer(route, this.rules);
    }
    const rule = path.match(/^alert-rules\/([^/]+)$/);
    if (rule) {
      const index = this.rules.findIndex((item) => item.id === rule[1]);
      if (index < 0) {
        return this.refuse(route, 404, "RULE_UNKNOWN");
      }
      if (method === "DELETE") {
        this.rules.splice(index, 1);
        return route.fulfill({ status: 204 });
      }
      this.rules[index] = { ...this.rules[index], ...body };
      return this.answer(route, this.rules[index]);
    }
    if (path === "alerts") {
      const state = url.searchParams.get("state") ?? "";
      const kind = url.searchParams.get("kind") ?? "";
      const severity = url.searchParams.get("severity") ?? "";
      return this.answer(
        route,
        quiet
          ? []
          : this.alerts.filter(
              (item) =>
                (state === "" || item.state === state) &&
                (kind === "" || item.kind === kind) &&
                (severity === "" || item.severity === severity),
            ),
      );
    }
    const muting = path.match(/^alerts\/([^/]+)\/(mute|unmute)$/);
    if (muting) {
      const target = this.alerts.find((item) => item.id === muting[1]);
      if (!target) {
        return this.refuse(route, 404, "ALERT_UNKNOWN");
      }
      target.state = muting[2] === "mute" ? "muted" : "open";
      target.muted_until = muting[2] === "mute" ? "2026-12-18T10:00:00Z" : null;
      target.mute_reason = muting[2] === "mute" ? String(body?.reason ?? "") : "";
      return this.answer(route, target);
    }
    if (path === "alert-webhooks") {
      if (method === "POST") {
        const host = new URL(String(body?.url)).host;
        const kind = String(body?.kind ?? "webhook");
        const created = {
          id: `whk_sample_${this.webhooks.length + 1}`,
          kind,
          url: `https://${host}/***`,
          target: host,
          enabled: true,
          secret_version: 1,
          consecutive_failures: 0,
          last_status_class: "",
          last_delivery_at: null,
          created_at: NOW,
          updated_at: NOW,
        };
        this.webhooks.push(created);
        if (kind !== "webhook") {
          return this.answer(route, created, 201);
        }
        return this.answer(route, { ...created, secret: ["whsec", "sample", "one", "time"].join("_") }, 201);
      }
      return this.answer(route, this.webhooks);
    }
    const hook = path.match(/^alert-webhooks\/([^/]+)(?:\/(test|secret))?$/);
    if (hook) {
      const index = this.webhooks.findIndex((item) => item.id === hook[1]);
      const target = this.webhooks[index];
      if (!target) {
        return this.refuse(route, 404, "WEBHOOK_UNKNOWN");
      }
      if (hook[2] === "test") {
        target.last_status_class = "2xx";
        target.last_delivery_at = NOW;
        this.deliveries.unshift({
          id: `dlv_sample_${this.deliveries.length + 1}`,
          alert_id: null,
          rule_id: null,
          endpoint_id: target.id,
          channel: target.kind ?? "webhook",
          event: "test",
          sequence: 1,
          state: "delivered",
          attempts: 1,
          status_class: "2xx",
          error_class: "",
          duration_ms: 42,
          recipients: 0,
          created_at: NOW,
          next_attempt_at: null,
          finished_at: NOW,
        });
        return this.answer(route, {
          delivery_id: "dlv_sample_1",
          state: "delivered",
          status_class: "2xx",
          error_class: "",
          duration_ms: 42,
        });
      }
      if (hook[2] === "secret") {
        target.secret_version = Number(target.secret_version) + 1;
        return this.answer(route, { ...target, secret: ["whsec", "sample", "rotated"].join("_") });
      }
      if (method === "DELETE") {
        this.webhooks.splice(index, 1);
        return route.fulfill({ status: 204 });
      }
      this.webhooks[index] = { ...target, ...body };
      return this.answer(route, this.webhooks[index]);
    }
    if (path === "alert-deliveries") {
      const channel = url.searchParams.get("channel") ?? "";
      return this.answer(
        route,
        this.deliveries.filter((item) => channel === "" || item.channel === channel),
      );
    }
    const single = path.match(/^events\/([0-9]+)(\/dispute|\/context)?$/);
    if (single) {
      const found = EVENTS.find((item) => String(item.id) === single[1]);
      if (!found) {
        return this.refuse(route, 404, "EVENT_UNKNOWN");
      }
      if (single[2] === "/context") {
        const hidden = (section: string) => this.withheld.includes(section);
        const running = {
          id: "v9",
          serial: this.routeRemoved ? 9 : 7,
          label: this.routeRemoved ? "rev-9" : "rev-7",
          state: "active",
          route_present: !this.routeRemoved,
        };
        return this.answer(route, {
          event: found,
          dispute: found.id === 104 ? this.dispute : null,
          site: hidden("site")
            ? null
            : {
                id: SITE,
                name: "Shop",
                hostname: "shop.example.com",
                project_id: "p1",
                environment_id: "e1",
                environment_name: "production",
                environment_kind: "production",
              },
          agent: hidden("agent")
            ? null
            : {
                id: "55555555-5555-4555-8555-555555555555",
                name: "edge-1",
                version: "0.9.0",
                status: "active",
                health: "ok",
                policy_version: "rev-7",
                last_seen_at: NOW,
              },
          policy: hidden("policy")
            ? null
            : {
                version_label: "rev-7",
                route_id: found.route_id,
                rule_id: found.rule_id,
                reason_code: found.reason_code,
                field: found.field,
                decided: { id: "v7", serial: 7, label: "rev-7", state: "active", route_present: true },
                running,
                route_exists: !this.routeRemoved,
              },
          restrictions: hidden("restrictions") || found.id !== 104 ? [] : [linked("res_sample_1")],
          session: this.noSession
            ? null
            : {
                session_ref: ALIAS,
                window_seconds: 1800,
                before: EVENTS.filter((item) => Number(item.id) < Number(found.id)).slice(0, 2),
                after: EVENTS.filter((item) => Number(item.id) > Number(found.id)).reverse(),
                more_before: Number(found.id) === 104,
                more_after: false,
              },
          withheld: this.withheld,
        });
      }
      if (single[2]) {
        if (found.action === "allow" && found.would_action === "allow") {
          return this.refuse(route, 409, "EVENT_NOT_A_REFUSAL");
        }
        this.dispute = { note: String(body?.note ?? ""), by: "u1", at: NOW };
        return this.answer(route, { dispute: this.dispute }, 201);
      }
      return this.answer(route, { event: found, dispute: found.id === 104 ? this.dispute : null });
    }
    if (path === "events/summary") {
      return this.answer(route, {
        window: url.searchParams.get("window"),
        from: "2026-12-18T08:00:00Z",
        to: NOW,
        total: this.emptyEvents ? 0 : 4,
        by_action: this.emptyEvents
          ? { allow: 0, block: 0, rate_limit: 0 }
          : { allow: 2, block: 1, rate_limit: 1 },
        by_origin: this.emptyEvents ? {} : { contract: 1, security: 1, none: 2 },
        top_routes: this.emptyEvents ? [] : [{ route_id: "search-v1", total: 3, blocked: 1 }],
        generated_at: NOW,
        cached: false,
      });
    }
    if (path === "events") {
      const action = url.searchParams.get("action") ?? "";
      const reason = url.searchParams.get("reason") ?? "";
      if (reason !== "" && !/^[A-Z][A-Z0-9_]{0,63}$/.test(reason)) {
        return this.refuse(route, 400, "FILTER_INVALID");
      }
      const items = this.emptyEvents
        ? []
        : EVENTS.filter(
            (item) =>
              (action === "" || item.action === action) && (reason === "" || item.reason_code === reason),
          );
      const first = url.searchParams.get("before") === null;
      return this.answer(route, {
        items: first ? items : items.slice(-1),
        next_before: first && items.length > 1 ? 101 : null,
      });
    }
    if (path === "agents") {
      return this.answer(route, [
        {
          id: "55555555-5555-4555-8555-555555555555",
          site_id: SITE,
          name: "edge-1",
          status: "active",
          version: "0.9.0",
          policy_version: "rev-7",
          health: "ok",
          enrolled_at: NOW,
          last_seen_at: NOW,
          certificate: { serial: "01", not_after: "2099-01-01T00:00:00Z", revoked: false },
          connected: true,
          inactive: false,
          origin: { kind: "join_token", join_token_id: "t1", label: "autoscaling group" },
        },
      ]);
    }
    if (path === "members") {
      return this.answer(route, [
        {
          user_id: "u1",
          email: "operator@example.com",
          name: "Dana Operator",
          role: "owner",
          joined_at: NOW,
          mfa_enabled: true,
        },
        {
          user_id: "u2",
          email: "analyst@example.com",
          name: "Sam Analyst",
          role: "security_analyst",
          joined_at: NOW,
          mfa_enabled: false,
        },
      ]);
    }
    if (path === "invitations") {
      return this.answer(
        route,
        method === "GET" ? [] : { id: "i1", email: body?.email, role: body?.role, expires_at: NOW },
      );
    }
    if (path === "audit") {
      return this.answer(route, [
        {
          id: 9,
          at: NOW,
          actor_type: "user",
          actor_id: "u1",
          action: "policy.rollout",
          target_type: "policy_version",
          target_id: "rev-7",
          summary: {},
          reason: "",
        },
      ]);
    }
    if (path === `sites/${SITE}`) {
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
        enforcement_ready: true,
        created_at: NOW,
        verification: {
          method: "dns_txt",
          dns_name: "_waf.shop.example.com",
          dns_value: "waf-verify-sample",
          http_url: "https://shop.example.com/.well-known/waf/verify",
        },
      });
    }
    if (path.endsWith("/policy/draft")) {
      return this.answer(route, {
        revision: 12,
        routes: [
          SEARCH_ROUTE,
          { ...SEARCH_ROUTE, id: "login-v1", method: "POST", path: "/api/login", mode: "observe" },
        ],
        paranoia: 1,
        anomaly_threshold: 5,
        updated_at: NOW,
        updated_by: "u1",
      });
    }
    if (path.endsWith("/policy/versions")) {
      const version = {
        id: "88888888-8888-4888-8888-888888888888",
        serial: 7,
        label: "rev-7",
        state: "active",
        source: "draft",
        note: "Search limits",
        created_by: "u1",
        created_at: NOW,
        checksum: "sample",
        routes: 2,
        rollback_of: null,
        tested_at: NOW,
        approved_by: "u2",
        approved_at: NOW,
        activated_at: NOW,
      };
      return this.answer(route, method === "POST" ? version : [version]);
    }
    if (path.endsWith("/policy/promote/targets")) {
      return this.answer(route, {
        items: [
          {
            site_id: "33333333-3333-4333-8333-333333333333",
            hostname: "staging.shop.example.com",
            environment_id: "e2",
            environment_name: "Staging",
            environment_kind: "staging",
            project_name: "Storefront",
            same_hostname: false,
          },
        ],
      });
    }
    if (path.endsWith("/policy/rollout")) {
      return this.answer(route, {
        active: { id: "88888888-8888-4888-8888-888888888888", label: "rev-7", serial: 7 },
        canary: null,
        shadow: null,
        agents: [],
      });
    }
    if (path.endsWith("/policy/impact")) {
      return this.answer(route, {
        state: "ready",
        candidate: { kind: "draft", revision: 1 },
        baseline: { id: "88888888-8888-4888-8888-888888888888", label: "rev-7" },
        window: { from: "2026-12-17T09:00:00Z", to: "2026-12-18T09:00:00Z", hours: 24 },
        samples: {
          evaluated: 15,
          reliable: 12,
          masked: 3,
          events: { evaluated: 10, reliable: 8, masked: 2 },
          field_samples: { evaluated: 5, reliable: 4, masked: 1 },
          masked_reasons: { redacted: 2, truncated: 1 },
        },
        decisions: {
          changed: 3,
          allowed_to_refused: 2,
          refused_to_allowed: 1,
          observed_only: 0,
          routes: [
            {
              route_id: "search-v1",
              evaluated: 15,
              reliable: 12,
              masked: 3,
              allowed_to_refused: 2,
              refused_to_allowed: 1,
              observed_only: 0,
            },
          ],
          routes_omitted: 0,
        },
        sessions: { affected: 2, newly_refused: 1, newly_allowed: 1, unverified: 0 },
        tasks: {
          estimate: true,
          eligible_refusals: 4,
          addresses: 1,
          sessions: 0,
          temporary_tasks: 1,
          thresholds: { severity: "HIGH", count: 5, window_seconds: 120, duration_seconds: 600 },
        },
        limits: { max_events: 5000, max_samples: 300, max_versions: 6, time_limit_ms: 2000 },
        partial: { events_capped: false, samples_capped: false, time_limit_reached: false, skipped: 0 },
        generated_at: NOW,
      });
    }
    if (path.endsWith("/policy/simulate")) {
      return this.answer(route, {
        results: [{ name: "search-v1", draft: VERDICT, active: VERDICT, changed: false }],
      });
    }
    if (path === "ai/settings") {
      if (method === "PUT") {
        if (this.settingsRefusal !== "") {
          return this.refuse(route, 409, this.settingsRefusal);
        }
        this.settings = {
          ...this.settings,
          ...body,
          revision: Number(this.settings.revision) + 1,
          updated_at: NOW,
        };
      }
      return this.answer(route, this.settings);
    }
    if (path === "ai/connections") {
      return this.answer(route, this.connections);
    }
    const link = /^ai\/connections\/(celeris|openai_compatible)(\/key)?$/.exec(path);
    if (link) {
      if (this.connectionReauth) {
        this.connectionReauth = false;
        return this.refuse(route, 403, "REAUTH_REQUIRED");
      }
      if (this.connectionRefusal !== null && method === "PUT") {
        return this.answer(
          route,
          { error: "invalid_request", request_id: "req-sample-1", ...this.connectionRefusal },
          400,
        );
      }
      const items = this.connections.items as Json[];
      const index = items.findIndex((item) => item.kind === link[1]);
      const current = items[index] ?? providerConnection(link[1] ?? "");
      let next: Json = providerConnection(String(current.kind));
      if (method === "PUT") {
        const { api_key: key, ...fields } = body ?? {};
        next = { ...current, ...fields, configured: true, source: "panel", updated_at: NOW };
        next.revision = Number(current.revision) + 1;
        if (!next.draft_model) {
          next.draft_model = next.decision_model;
        }
        if (typeof key === "string" && key !== "") {
          next.key_stored = true;
          next.key_updated_at = NOW;
        }
      } else if (link[2] && current.kind === "openai_compatible") {
        next = { ...current, key_stored: false, key_updated_at: null, updated_at: NOW };
      }
      items[index] = next;
      return this.answer(route, next);
    }
    if (path === "ai/status") {
      return this.answer(route, {
        provider: this.settings.provider,
        key_installed: false,
        connection: "local",
        month: "2026-12",
        spent: "0.00",
        unreconciled: "0.00",
        reserved: "0.00",
        cap: this.settings.monthly_cap,
        queue_depth: 0,
        reviews: { queued: 0, reviewed: 1 },
        last_error_class: null,
        last_error_at: null,
        paused_until: null,
      });
    }
    if (path === "ai/test") {
      return this.answer(route, {
        provider: "local",
        model: "sample-model",
        outcome: "reviewed",
        connection: "local",
        scores: { plausible: 0.9 },
        cost: "0.00",
        latency_ms: 3,
        note: "",
      });
    }
    if (path === "ai/samples") {
      return this.answer(route, {
        items: [
          {
            id: "smp_1",
            site_id: SITE,
            route_id: "search-v1",
            policy_version: "rev-7",
            trigger: "uncertain",
            at: NOW,
            received_at: NOW,
            field: { name: "q", location: "query", type: "string", length: 42 },
            excerpt: "wireless headphones with [EMAIL] engraving",
            redactions: 1,
            truncated: false,
            state: "reviewed",
            scores: { plausible: 0.93 },
            provider: "local",
            model: "sample-model",
            error_class: "",
            finished_at: NOW,
          },
        ],
        next: null,
        note: SCORE_NOTE,
      });
    }
    if (path === "ai/recommendations") {
      const state = url.searchParams.get("state") ?? "";
      return this.answer(route, {
        items: this.recommendations.filter((item) => state === "" || item.state === state),
        next: null,
        note: SCORE_NOTE,
      });
    }
    const decision = path.match(/^ai\/recommendations\/([^/]+)\/(feedback|dismiss|approve)$/);
    if (decision) {
      const target = this.recommendations.find((item) => item.id === decision[1]);
      if (!target) {
        return this.refuse(route, 404, "NOT_FOUND");
      }
      if (decision[2] === "feedback") {
        target.feedback = { verdict: body?.verdict, note: body?.note ?? "", by: "u1", at: NOW };
      } else {
        target.state = decision[2] === "approve" ? "approved" : "dismissed";
        target.decided_by = "u1";
        target.decided_at = NOW;
        target.decision_note = String(body?.note ?? "");
      }
      return this.answer(route, target);
    }
    return this.refuse(route, 404, "NOT_FOUND");
  }
}

export async function useTheme(
  context: BrowserContext,
  baseURL: string | undefined,
  theme: string,
): Promise<void> {
  await context.addCookies([{ name: "waf_theme", value: theme, url: baseURL ?? "" }]);
}

export async function settled(page: Page): Promise<void> {
  await page.getByTestId("page-title").waitFor();
  await page.getByTestId("loading").first().waitFor({ state: "detached" });
}

export async function overflow(page: Page): Promise<number> {
  return page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
}

export async function clipped(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const width = document.documentElement.clientWidth;
    return [...document.querySelectorAll("h1, h2, h3, p, a, button, label, dt, dd, th, li")]
      .filter((node) => {
        if (node.closest("[role='region'], pre, .sr-only, dialog:not([open])")) {
          return false;
        }
        const box = node.getBoundingClientRect();
        return box.width > 1 && box.height > 1 && (box.left < -1 || box.right > width + 1);
      })
      .map((node) => `${node.tagName.toLowerCase()} "${(node.textContent ?? "").trim().slice(0, 40)}"`);
  });
}

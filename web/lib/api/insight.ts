import { ApiError, segment } from "./client.ts";
import type { Client } from "./client.ts";
import type { EventDispute, SecurityEvent } from "./types.ts";

export const ALIAS = /^[0-9a-f]{64}$/;
export const CONTEXT_SECTIONS = ["site", "agent", "policy", "restrictions"] as const;
export type ContextSection = (typeof CONTEXT_SECTIONS)[number];
export const MARKER_KINDS = [
  "publish",
  "observe",
  "canary",
  "rollout",
  "rollback",
  "cancel_canary",
  "cancel_observe",
] as const;
export const RESTRICTION_WINDOWS = ["5m", "15m", "1h"] as const;
export type RestrictionWindow = (typeof RESTRICTION_WINDOWS)[number];
export const VERDICTS = ["plausible", "uncertain", "contradicts", "unscored"] as const;

export interface VersionRef {
  id: string;
  serial: number;
  label: string;
  state: string;
  route_present: boolean;
}

export interface PolicyContext {
  version_label: string;
  route_id: string;
  rule_id: string;
  reason_code: string;
  field: string;
  decided: VersionRef | null;
  running: VersionRef | null;
  route_exists: boolean;
}

export interface LinkedTask {
  action_id: string;
  provider: string;
  mode: string;
  state: string;
}

export interface LinkedRestriction {
  id: string;
  site_id: string;
  state: string;
  address: string;
  route_id: string;
  linked_by: string[] | null;
  created_at: string;
  updated_at: string;
  expires_at: string;
  remaining_seconds: number;
  tasks: LinkedTask[] | null;
}

export interface SessionContext {
  session_ref: string;
  window_seconds: number;
  before: SecurityEvent[] | null;
  after: SecurityEvent[] | null;
  more_before: boolean;
  more_after: boolean;
}

export interface EventContext {
  event: SecurityEvent;
  dispute: EventDispute | null;
  site: {
    id: string;
    name: string;
    hostname: string;
    project_id: string;
    environment_id: string;
    environment_name: string;
    environment_kind: string;
  } | null;
  agent: {
    id: string;
    name: string;
    version: string;
    status: string;
    health: string;
    policy_version: string;
    last_seen_at: string | null;
  } | null;
  policy: PolicyContext | null;
  restrictions: LinkedRestriction[] | null;
  session: SessionContext | null;
  withheld: string[] | null;
}

export interface SessionQuery {
  from?: string;
  to?: string;
  site?: string;
  environment?: string;
  limit?: number;
  before?: number;
}

export interface SessionView {
  session_ref: string;
  from: string;
  to: string;
  first_seen_at: string;
  last_seen_at: string;
  events: number;
  truncated: boolean;
  by_action: Record<string, number> | null;
  by_reason: { reason_code: string; events: number }[] | null;
  routes: { route_id: string; events: number; blocked: number }[] | null;
  sites: { site_id: string; events: number }[] | null;
  restricted: boolean;
  restriction: {
    state: string;
    refused_events: number;
    last_refused_at: string | null;
    operator_restrictions: LinkedRestriction[] | null;
  };
  items: SecurityEvent[] | null;
  next_before: number | null;
}

export interface QualityQuery {
  from?: string;
  to?: string;
  site?: string;
  limit?: number;
  after?: string;
}

export interface ComparisonCell {
  local_action: string;
  verdict: string;
  agreement: string;
  count: number;
}

export interface ModelComparison {
  provider: string;
  model: string;
  reviewed: number;
  agreed: number;
  disagreed: number;
  inconclusive: number;
  missed: number;
  possible_false_rejections: number;
  cost: string;
}

export interface Comparison {
  from: string;
  to: string;
  site_id: string | null;
  question: string;
  bounds: { plausible_at_most: number; contradicts_from: number };
  samples: number;
  reviewed: number;
  agreed: number;
  disagreed: number;
  inconclusive: number;
  missed: number;
  possible_false_rejections: number;
  cells: ComparisonCell[] | null;
  unreviewed: Record<string, number> | null;
  failed: number;
  skipped: number;
  expired: number;
  pending: number;
  spend: { cost: string; input_tokens: number; cached_input_tokens: number; output_tokens: number };
  models: ModelComparison[] | null;
  truncated: boolean;
  note: string;
}

export interface MissedItem {
  id: string;
  site_id: string;
  route_id: string;
  method: string;
  route: string;
  field: { name: string; location: string; type: string };
  verdict: string;
  score: number;
  local_action: string;
  local_reason: string;
  trigger: string;
  policy_version: string;
  provider: string;
  model: string;
  at: string;
  reviewed_at: string | null;
  recommendation_id: string | null;
  excerpt: string;
  redactions: number;
  truncated: boolean;
}

export interface MissedPage {
  from: string;
  to: string;
  site_id: string | null;
  question: string;
  contradicts_from: number;
  items: MissedItem[] | null;
  next: string | null;
  note: string;
}

export interface MarkerQuery {
  from: string;
  to: string;
  environment?: string;
  site?: string;
  limit?: number;
}

export interface Marker {
  at: string;
  kind: string;
  site_id: string;
  environment_id: string;
  version_id: string;
  version_label: string;
  serial: number;
  actor_type: string;
  restored_label: string | null;
}

export interface MarkerPage {
  from: string;
  to: string;
  site_id: string | null;
  environment_id: string | null;
  items: Marker[] | null;
  truncated: boolean;
}

export interface RestrictionFigures {
  window: string;
  from: string;
  to: string;
  source: string;
  refused_sessions: number;
  refused_addresses: number;
  refusals: number;
  last_refused_at: string | null;
  truncated: boolean;
  operator_restrictions: { active: number; source: string } | null;
}

export function createInsight(client: Client, org: () => string) {
  return {
    context: (id: number, signal?: AbortSignal) =>
      client.request<EventContext>({
        method: "GET",
        path: `${org()}/events/${segment(String(id))}/context`,
        signal,
      }),
    sessions: {
      get: async (sessionRef: string, query: SessionQuery, signal?: AbortSignal) => {
        if (!ALIAS.test(sessionRef)) {
          throw new ApiError(404, "SESSION_UNKNOWN", "");
        }
        return client.request<SessionView>({
          method: "GET",
          path: `${org()}/sessions/${sessionRef}`,
          query: {
            from: query.from,
            to: query.to,
            site: query.site,
            environment: query.environment,
            limit: query.limit,
            before: query.before,
          },
          signal,
        });
      },
    },
    quality: {
      comparison: (query: QualityQuery, signal?: AbortSignal) =>
        client.request<Comparison>({
          method: "GET",
          path: `${org()}/ai/comparison`,
          query: { from: query.from, to: query.to, site: query.site },
          signal,
        }),
      missed: (query: QualityQuery, signal?: AbortSignal) =>
        client.request<MissedPage>({
          method: "GET",
          path: `${org()}/ai/missed`,
          query: { from: query.from, to: query.to, site: query.site, limit: query.limit, after: query.after },
          signal,
        }),
    },
    markers: (query: MarkerQuery, signal?: AbortSignal) =>
      client.request<MarkerPage>({
        method: "GET",
        path: `${org()}/traffic/markers`,
        query: {
          from: query.from,
          to: query.to,
          environment: query.environment,
          site: query.site,
          limit: query.limit,
        },
        signal,
      }),
    restrictions: (
      query: { window?: RestrictionWindow; environment?: string; site?: string },
      signal?: AbortSignal,
    ) =>
      client.request<RestrictionFigures>({
        method: "GET",
        path: `${org()}/traffic/restrictions`,
        query: { window: query.window, environment: query.environment, site: query.site },
        signal,
      }),
  };
}

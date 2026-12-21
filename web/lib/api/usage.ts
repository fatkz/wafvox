import type { Client } from "./client.ts";

export type Step = "minute" | "hour" | "day";

export interface TrafficQuery {
  from: string;
  to: string;
  environment?: string;
  site?: string;
  step?: Step;
  limit?: number;
}

export interface Percentiles {
  p50: number;
  p95: number;
  p99: number;
}

export interface TrafficSummary {
  from: string;
  to: string;
  source: string;
  sampling_rate: number;
  requests_per_second: number;
  requests: number;
  allowed: number;
  blocked: number;
  would_block: number;
  validation_rejected: number;
  security_rejected: number;
  policy_rejected: number;
  restriction_rejected: number;
  unavailable: number;
  origin_errors: number;
  latency_ms: Percentiles;
  latency_samples: number;
  open_gaps: number;
  complete: boolean;
  generated_at: string;
}

export interface TrafficPoint {
  at: string;
  allowed: number;
  blocked: number;
  restriction_rejected: number;
  would_block: number;
  unavailable: number;
}

export interface TrafficSeries {
  step_seconds: number;
  unit: string;
  source: string;
  sampling_rate: number;
  from: string;
  to: string;
  points: TrafficPoint[] | null;
}

export interface ReasonTotal {
  reason_code: string;
  count: number;
}

export interface LatencyStage {
  stage: string;
  unit: string;
  step_seconds: number;
  p50: number;
  p95: number;
  p99: number;
  samples: number;
  points: { at: string; p50: number; p95: number; p99: number; samples: number }[] | null;
}

export interface LatencyTotals {
  count: number;
  mean_ms: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
}

export interface LedgerCounts {
  allowed: number;
  observed: number;
  blocked_validation: number;
  blocked_security: number;
  blocked_policy: number;
  blocked_restriction: number;
  unavailable: number;
  forwarded: number;
  origin_failed: number;
  response_held: number;
  deferred_forwards: number;
}

export interface LedgerTotals extends LedgerCounts {
  requests: number;
  blocked: number;
  origin_attempts: number;
  decisions: number;
  dropped_events: number;
  dropped_samples: number;
  records: number;
  engine: LatencyTotals;
  total: LatencyTotals;
  upstream: LatencyTotals;
}

export interface LedgerSummaryQuery {
  period?: "hour" | "day" | "month";
  from?: string;
  to?: string;
  granularity?: Step;
  environment?: string;
  site?: string;
}

export interface LedgerSummary {
  from: string;
  to: string;
  granularity: string;
  site_id: string | null;
  totals: LedgerTotals;
  buckets: ({ start: string } & LedgerTotals)[] | null;
  sites: ({ site_id: string } & LedgerTotals)[] | null;
  minute_data_from: string;
  open_gaps: number;
  settled: boolean;
  complete: boolean;
}

export interface LedgerRoute extends LedgerCounts {
  site_id: string;
  route_id: string;
  requests: number;
  blocked: number;
  origin_attempts: number;
}

export interface LedgerRoutes {
  from: string;
  to: string;
  site_id: string | null;
  items: LedgerRoute[] | null;
  truncated: boolean;
}

export interface LedgerGap {
  from: number;
  to: number;
  missing: number;
  opened_at: string;
  after_minute: string | null;
  before_minute: string;
  repairable: boolean;
}

export interface LedgerStream {
  agent_id: string;
  site_id: string;
  epoch: string;
  contiguous: number;
  highest: number;
  missing: number;
  open_gaps: number;
  records: number;
  first_seen: string;
  last_seen: string;
  first_minute: string;
  last_minute: string;
  gaps: LedgerGap[] | null;
  gaps_truncated: boolean;
}

export interface LedgerGaps {
  streams: LedgerStream[] | null;
  epoch_changes:
    | {
        agent_id: string;
        site_id: string;
        previous_epoch: string;
        epoch: string;
        previous_missing: number;
        detected_at: string;
        possible_loss: boolean;
      }[]
    | null;
  conflicts:
    | { agent_id: string; site_id: string; epoch: string; seq: number; minute: string; attempts: number }[]
    | null;
  truncated: boolean;
}

export interface ReconcileInput {
  site_id: string;
  from: string;
  to: string;
  origin?: { requests: number };
}

export interface ReconcileCheck {
  class: string;
  source: string;
  ledger: number;
  reference: number;
  difference: number;
  accounted: boolean;
}

export interface ReconcileVerdict {
  verdict: string;
  site_id: string;
  from: string;
  to: string;
  evaluated_at: string;
  ledger: LedgerTotals;
  events: {
    blocked_validation: number;
    blocked_security: number;
    blocked_policy: number;
    blocked_restriction: number;
    blocked: number;
  };
  origin: { requests: number } | null;
  checks: ReconcileCheck[] | null;
  differences: ReconcileCheck[] | null;
  causes: { code: string; count: number; blocking: boolean }[] | null;
}

export interface RetentionBound {
  min: number;
  max: number;
}

export interface Retention {
  event_days: number;
  minute_days: number;
  summary_days: number;
  bounds: { event_days: RetentionBound; minute_days: RetentionBound; summary_days: RetentionBound };
  revision: number;
  updated_by: string | null;
  updated_at: string | null;
}

export interface RetentionPatch {
  event_days?: number;
  minute_days?: number;
  summary_days?: number;
}

export function createUsage(client: Client, org: () => string) {
  const traffic =
    <T>(name: string) =>
    (query: TrafficQuery, signal?: AbortSignal) =>
      client.request<T>({
        method: "GET",
        path: `${org()}/traffic/${name}`,
        query: {
          from: query.from,
          to: query.to,
          environment: query.environment,
          site: query.site,
          step: query.step,
          limit: query.limit,
        },
        signal,
      });
  return {
    traffic: {
      summary: traffic<TrafficSummary>("summary"),
      series: traffic<TrafficSeries>("series"),
      reasons: traffic<ReasonTotal[] | null>("reasons"),
      latency: traffic<LatencyStage[] | null>("latency"),
    },
    ledger: {
      summary: (query: LedgerSummaryQuery, signal?: AbortSignal) =>
        client.request<LedgerSummary>({
          method: "GET",
          path: `${org()}/usage/summary`,
          query: {
            period: query.period,
            from: query.from,
            to: query.to,
            granularity: query.granularity,
            environment: query.environment,
            site: query.site,
          },
          signal,
        }),
      routes: (
        query: { from: string; to: string; environment?: string; site?: string; limit?: number },
        signal?: AbortSignal,
      ) =>
        client.request<LedgerRoutes>({
          method: "GET",
          path: `${org()}/usage/routes`,
          query: {
            from: query.from,
            to: query.to,
            environment: query.environment,
            site: query.site,
            limit: query.limit,
          },
          signal,
        }),
      gaps: (query: { environment?: string; site?: string; agent?: string }, signal?: AbortSignal) =>
        client.request<LedgerGaps>({
          method: "GET",
          path: `${org()}/usage/gaps`,
          query: { environment: query.environment, site: query.site, agent: query.agent },
          signal,
        }),
      reconcile: (body: ReconcileInput) =>
        client.request<ReconcileVerdict>({ method: "POST", path: `${org()}/usage/reconcile`, body }),
    },
    retention: {
      get: (signal?: AbortSignal) =>
        client.request<Retention>({ method: "GET", path: `${org()}/usage/retention`, signal }),
      put: (body: RetentionPatch) =>
        client.request<Retention>({ method: "PUT", path: `${org()}/usage/retention`, body }),
    },
  };
}

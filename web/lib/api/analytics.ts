import { segment } from "./client.ts";
import type { Client } from "./client.ts";
import type { Percentiles, Step } from "./usage.ts";

export const DIMENSIONS = ["route", "site", "outcome"] as const;
export type Dimension = (typeof DIMENSIONS)[number];

export const REFUSAL_TABLES = ["reason", "family", "route", "source"] as const;
export type RefusalTable = (typeof REFUSAL_TABLES)[number];

export const OUTCOMES = [
  "allowed",
  "observed",
  "blocked_validation",
  "blocked_security",
  "blocked_policy",
  "blocked_restriction",
  "unavailable",
] as const;
export type Outcome = (typeof OUTCOMES)[number];

export interface AnalyticsQuery {
  from: string;
  to: string;
  environment?: string;
  site?: string;
  step?: Step;
  limit?: number;
}

export interface OutcomeCounts {
  allowed: number;
  observed: number;
  blocked_validation: number;
  blocked_security: number;
  blocked_policy: number;
  blocked_restriction: number;
  unavailable: number;
}

export interface Figures extends OutcomeCounts {
  requests: number;
  refusals: number;
  refusal_rate: number;
}

export interface AnalyticsState {
  settled: boolean;
  open_gaps: number;
  partial: boolean;
  complete: boolean;
  data_from: string;
}

export type EventFilters = Record<string, string>;

export interface BreakdownItem extends Figures {
  key: string;
  site_id: string | null;
  route_id: string | null;
  outcome: string | null;
  share: number;
  latency_ms: Percentiles | null;
  latency_samples: number;
  filters: EventFilters | null;
}

export interface Breakdown {
  dimension: Dimension;
  from: string;
  to: string;
  site_id: string | null;
  source: string;
  items: BreakdownItem[] | null;
  unlisted: Figures;
  totals: Figures;
  latency_ms: Percentiles | null;
  latency_samples: number;
  truncated: boolean;
  state: AnalyticsState;
  generated_at: string;
}

export interface SeriesPoint extends Figures {
  at: string;
  latency_ms: Percentiles;
  latency_samples: number;
}

export interface SeriesWindow {
  from: string;
  to: string;
  points: SeriesPoint[] | null;
  totals: Figures;
  latency_ms: Percentiles;
  latency_samples: number;
  state: AnalyticsState;
}

export interface Delta {
  current: number;
  previous: number;
  change: number;
  ratio: number | null;
}

export interface OutcomeSeries {
  step: Step;
  step_seconds: number;
  source: string;
  current: SeriesWindow;
  previous: SeriesWindow | null;
  deltas: Record<string, Delta> | null;
  generated_at: string;
}

export interface RefusalItem {
  key: string;
  reason_code?: string;
  origin?: string;
  family?: string;
  site_id?: string;
  route_id?: string;
  client_address?: string;
  top_rule?: string;
  refusals: number;
  share: number;
  security: number;
  validation: number;
  policy: number;
  restriction: number;
  sources: number;
  routes: number;
  rules: number;
  first_at: string;
  last_at: string;
  filters: EventFilters | null;
}

export interface FamilyRange {
  from: number;
  to: number;
  family: string;
}

export interface RefusalTableView {
  table: RefusalTable;
  from: string;
  to: string;
  site_id: string | null;
  source: string;
  items: RefusalItem[] | null;
  totals: {
    refusals: number;
    security: number;
    validation: number;
    policy: number;
    restriction: number;
    sources: number | null;
    routes: number;
  };
  rows: number;
  unlisted: number;
  truncated: boolean;
  families?: FamilyRange[] | null;
  state: AnalyticsState;
  generated_at: string;
}

function params(query: AnalyticsQuery): Record<string, string | number | undefined> {
  return {
    from: query.from,
    to: query.to,
    environment: query.environment,
    site: query.site,
    step: query.step,
    limit: query.limit,
  };
}

export function analyticsPath(organization: string, path: string): string {
  return `/api/v1/orgs/${segment(organization)}/analytics/${path}`;
}

export function csvHref(
  organization: string,
  path: string,
  query: AnalyticsQuery,
  extra: Record<string, string> = {},
): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries({ ...params(query), ...extra, format: "csv" })) {
    if (value !== undefined && value !== "") {
      search.set(key, String(value));
    }
  }
  return `${analyticsPath(organization, path)}?${search.toString()}`;
}

export interface AnalyticsApi {
  breakdown: (dimension: Dimension, query: AnalyticsQuery, signal?: AbortSignal) => Promise<Breakdown>;
  series: (query: AnalyticsQuery & { compare: boolean }, signal?: AbortSignal) => Promise<OutcomeSeries>;
  refusals: (table: RefusalTable, query: AnalyticsQuery, signal?: AbortSignal) => Promise<RefusalTableView>;
}

export function createAnalytics(client: Client): AnalyticsApi {
  const base = (path: string) => analyticsPath(client.organization(), path);
  return {
    breakdown: (dimension: Dimension, query: AnalyticsQuery, signal?: AbortSignal) =>
      client.request<Breakdown>({
        method: "GET",
        path: base("breakdown"),
        query: { ...params(query), dimension },
        signal,
      }),
    series: (query: AnalyticsQuery & { compare: boolean }, signal?: AbortSignal) =>
      client.request<OutcomeSeries>({
        method: "GET",
        path: base("series"),
        query: { ...params(query), compare: query.compare ? "true" : undefined },
        signal,
      }),
    refusals: (table: RefusalTable, query: AnalyticsQuery, signal?: AbortSignal) =>
      client.request<RefusalTableView>({
        method: "GET",
        path: base(`refusals/${table}`),
        query: params(query),
        signal,
      }),
  };
}

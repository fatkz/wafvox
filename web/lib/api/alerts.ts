import { segment } from "./client.ts";
import type { Client } from "./client.ts";

export const ALERT_KINDS = [
  "agent_silent",
  "agent_certificate_expiring",
  "traffic_surge",
  "refusal_series",
  "usage_gap",
  "usage_conflict",
  "usage_storage_full",
  "usage_epoch_change",
  "events_dropped",
  "spend_cap",
  "task_backlog",
  "restriction_stuck",
  "refusal_disputed",
  "task_ownerless",
  "response_withheld",
] as const;

export const ALERT_SEVERITIES = ["info", "warning", "critical"] as const;
export const ALERT_STATES = ["open", "muted", "recovered"] as const;
export const ALERT_CHANNELS = ["in_app", "webhook", "slack", "teams", "email"] as const;
export const ENDPOINT_KINDS = ["webhook", "slack", "teams"] as const;
export type EndpointKind = (typeof ENDPOINT_KINDS)[number];
export const DELIVERY_STATES = ["queued", "sending", "delivered", "failed", "dropped", "expired"] as const;
export const DELIVERY_CHANNELS = ["webhook", "slack", "teams", "email"] as const;

export interface AlertRule {
  id: string;
  kind: string;
  enabled: boolean;
  severity: string;
  threshold: number;
  thresholds: Record<string, number> | null;
  cooldown_seconds: number;
  resolve_after: number;
  channels: string[] | null;
  default: boolean;
  revision: number;
  created_at: string;
  updated_at: string;
}

export interface AlertRuleInput {
  kind: string;
  enabled?: boolean;
  severity?: string;
  thresholds?: Record<string, number>;
  cooldown_seconds?: number;
  resolve_after?: number;
  channels?: string[];
}

export type AlertRulePatch = Omit<AlertRuleInput, "kind">;

export interface Alert {
  id: string;
  rule_id: string;
  kind: string;
  severity: string;
  state: string;
  key: string;
  site_id: string | null;
  agent_id: string | null;
  numbers: Record<string, number> | null;
  codes: Record<string, string> | null;
  occurrences: number;
  opened_at: string;
  first_seen_at: string;
  last_seen_at: string;
  recovered_at: string | null;
  resolution: string;
  muted_until: string | null;
  mute_reason: string;
}

export interface AlertQuery {
  state?: string;
  kind?: string;
  severity?: string;
  site_id?: string;
  rule_id?: string;
  after?: string;
  limit?: number;
}

export interface AlertWebhook {
  id: string;
  kind: EndpointKind;
  url: string;
  target: string;
  enabled: boolean;
  secret_version: number;
  consecutive_failures: number;
  last_status_class: string;
  last_delivery_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface AlertWebhookCreated extends AlertWebhook {
  secret?: string;
}

export interface AlertDelivery {
  id: string;
  alert_id: string | null;
  rule_id: string | null;
  endpoint_id: string | null;
  channel: string;
  event: string;
  sequence: number;
  state: string;
  attempts: number;
  status_class: string;
  error_class: string;
  duration_ms: number;
  recipients: number;
  created_at: string;
  next_attempt_at: string | null;
  finished_at: string | null;
}

export interface DeliveryQuery {
  alert_id?: string;
  endpoint_id?: string;
  channel?: string;
  state?: string;
  after?: string;
  limit?: number;
}

export interface WebhookTestResult {
  delivery_id: string;
  state: string;
  status_class: string;
  error_class: string;
  duration_ms: number;
}

export function createAlerts(client: Client, org: () => string) {
  const rule = (id: string) => `${org()}/alert-rules/${segment(id)}`;
  const alert = (id: string) => `${org()}/alerts/${segment(id)}`;
  const webhook = (id: string) => `${org()}/alert-webhooks/${segment(id)}`;
  return {
    rules: {
      list: async (signal?: AbortSignal) =>
        (await client.request<AlertRule[] | null>({ method: "GET", path: `${org()}/alert-rules`, signal })) ??
        [],
      create: (body: AlertRuleInput) =>
        client.request<AlertRule>({ method: "POST", path: `${org()}/alert-rules`, body }),
      update: (id: string, body: AlertRulePatch) =>
        client.request<AlertRule>({ method: "PATCH", path: rule(id), body }),
      remove: (id: string) => client.request<void>({ method: "DELETE", path: rule(id) }),
    },
    list: async (query: AlertQuery, signal?: AbortSignal) =>
      (await client.request<Alert[] | null>({
        method: "GET",
        path: `${org()}/alerts`,
        query: {
          state: query.state,
          kind: query.kind,
          severity: query.severity,
          site_id: query.site_id,
          rule_id: query.rule_id,
          after: query.after,
          limit: query.limit,
        },
        signal,
      })) ?? [],
    mute: (id: string, body: { minutes: number; reason: string }) =>
      client.request<Alert>({ method: "POST", path: `${alert(id)}/mute`, body }),
    unmute: (id: string) => client.request<Alert>({ method: "POST", path: `${alert(id)}/unmute` }),
    webhooks: {
      list: async (signal?: AbortSignal) =>
        (await client.request<AlertWebhook[] | null>({
          method: "GET",
          path: `${org()}/alert-webhooks`,
          signal,
        })) ?? [],
      create: (url: string, kind: EndpointKind = "webhook") =>
        client.request<AlertWebhookCreated>({
          method: "POST",
          path: `${org()}/alert-webhooks`,
          body: kind === "webhook" ? { url } : { url, kind },
        }),
      update: (id: string, body: { url?: string; enabled?: boolean }) =>
        client.request<AlertWebhook>({ method: "PATCH", path: webhook(id), body }),
      remove: (id: string) => client.request<void>({ method: "DELETE", path: webhook(id) }),
      test: (id: string) =>
        client.request<WebhookTestResult>({ method: "POST", path: `${webhook(id)}/test` }),
      rotate: (id: string) =>
        client.request<AlertWebhookCreated>({ method: "POST", path: `${webhook(id)}/secret` }),
    },
    deliveries: async (query: DeliveryQuery, signal?: AbortSignal) =>
      (await client.request<AlertDelivery[] | null>({
        method: "GET",
        path: `${org()}/alert-deliveries`,
        query: {
          alert_id: query.alert_id,
          endpoint_id: query.endpoint_id,
          channel: query.channel,
          state: query.state,
          after: query.after,
          limit: query.limit,
        },
        signal,
      })) ?? [],
  };
}

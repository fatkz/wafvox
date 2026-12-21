import { segment } from "./client.ts";
import type { Client } from "./client.ts";

export const UNSEEN_REASONS = ["edge_cache", "static_files", "cdn", "proxy_refusals"] as const;
export type UnseenReason = (typeof UNSEEN_REASONS)[number];

export type ConnectionTestState = "running" | "passed" | "failed";
export type ProbeKind = "allow" | "refuse";

export interface ConnectionSettings {
  listener_port: number;
  probe_path: string;
  probe_content_type: string;
  probe_body: string;
  counter_url: string;
  declared: UnseenReason[];
  updated_at: string | null;
}

export type ConnectionSettingsUpdate = Partial<Omit<ConnectionSettings, "updated_at">>;

export interface OriginEvidence {
  kind: "counter" | "forward_record";
  expected_delta: number;
  delta: number | null;
  forwarded: boolean | null;
  ok: boolean;
}

export interface RequestEvidence {
  kind: ProbeKind;
  sent: boolean;
  arrived: boolean;
  agent_id: string;
  agent_name: string;
  entry: string;
  body_intact: boolean;
  applied: string;
  action: string;
  would_action: string;
  reason_code: string;
  rule_id: string;
  route_id: string;
  mode: string;
  policy_version: string;
  agent_status: number;
  client_status: number;
  client_code: string;
  request_id: string;
  origin: OriginEvidence;
  problems: string[];
  passed: boolean;
}

export interface ConnectionTestResult {
  entry: string;
  dialed: "resolved" | "override";
  counter: "none" | "read" | "unreadable";
  requests: RequestEvidence[];
  measured: Partial<Record<UnseenReason, boolean>>;
  evidence: Partial<Record<UnseenReason, string[]>>;
}

export interface ConnectionTest {
  id: string;
  state: ConnectionTestState;
  failure_code: string;
  entry: string;
  path: string;
  counter: boolean;
  created_at: string;
  expires_at: string;
  finished_at: string | null;
  result: ConnectionTestResult | null;
}

export interface Readiness {
  ready: boolean;
  connection: boolean;
  connectors: boolean;
  connector_count: number;
  required: boolean;
}

export interface ConnectionView {
  entry: string;
  profile: string;
  settings: ConnectionSettings;
  latest_test: ConnectionTest | null;
  readiness: Readiness;
}

export interface CoverageSource {
  entry: string;
  agent_id: string;
  agent_name: string;
  requests: number;
}

export interface CoverageRoute {
  id: string;
  method: string;
  path: string;
  mode: string;
  stream: string;
  requests: number;
  inspected: boolean;
}

export interface CoverageUnseen {
  reason: UnseenReason;
  declared: boolean;
  measured: boolean;
  source: "none" | "declared" | "measured" | "declared_and_measured";
  evidence: string[];
}

export interface Coverage {
  site_id: string;
  window_hours: number;
  from: string;
  to: string;
  policy_version: string | null;
  sources: CoverageSource[];
  entries: Record<string, number>;
  routes: {
    defined: number;
    with_traffic: number;
    without_traffic: number;
    streamed_uninspected: number;
    items: CoverageRoute[];
  };
  unseen: CoverageUnseen[];
  measured_at: string | null;
}

export function connectionPassed(test: ConnectionTest | null | undefined): boolean {
  return test?.state === "passed" && (test.result?.requests ?? []).length === 2;
}

export function createConnection(client: Client, org: () => string) {
  const site = (id: string) => `${org()}/sites/${segment(id)}`;
  return {
    show: (id: string, signal?: AbortSignal) =>
      client.request<ConnectionView>({ method: "GET", path: `${site(id)}/connection`, signal }),
    configure: (id: string, body: ConnectionSettingsUpdate) =>
      client.request<ConnectionView>({ method: "PUT", path: `${site(id)}/connection`, body }),
    start: (id: string) =>
      client.request<ConnectionTest>({ method: "POST", path: `${site(id)}/connection-tests`, body: {} }),
    test: (id: string, test: string, signal?: AbortSignal) =>
      client.request<ConnectionTest>({
        method: "GET",
        path: `${site(id)}/connection-tests/${segment(test)}`,
        signal,
      }),
    coverage: (id: string, signal?: AbortSignal) =>
      client.request<Coverage>({ method: "GET", path: `${site(id)}/coverage`, signal }),
  };
}

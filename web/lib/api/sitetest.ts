import { segment } from "./client.ts";
import type { Client } from "./client.ts";

export const TEST_RUN_STATES = ["running", "finished", "incomplete", "failed"] as const;
export type TestRunState = (typeof TEST_RUN_STATES)[number];
export const PROBE_OUTCOMES = [
  "attack_passed",
  "harmless_refused",
  "attack_observed",
  "not_run",
  "attack_refused",
  "harmless_passed",
] as const;
export type TestOutcome = (typeof PROBE_OUTCOMES)[number];
export const TEST_SKIP_REASONS = ["method", "stream", "multipart", "header", "pattern", "limit"] as const;
export const TEST_FAMILIES = [
  "baseline",
  "ordinary",
  "turkish_text",
  "symbols",
  "long_value",
  "sql_injection",
  "script_injection",
  "path_traversal",
  "command_injection",
  "template_injection",
  "lookup_injection",
  "wrong_type",
  "out_of_range",
  "not_listed",
  "over_long",
  "unknown_path",
] as const;
export const TEST_FAILURES = [
  "AGENT_TIMEOUT",
  "AGENT_FAILED",
  "AGENT_RESULT_INVALID",
  "PAYLOAD_INVALID",
  "PROBE_BUSY",
  "PROBE_UNAVAILABLE",
  "COMMAND_EXPIRED",
] as const;
export const TEST_ITEM_ERRORS = [
  "forward_refused",
  "not_forwarded",
  "origin_failed",
  "timeout",
  "response_withheld",
  "unavailable",
  "not_decided",
] as const;
export const TEST_PROVIDER_STATES = ["local", "ready", "disabled", "unknown"] as const;
export const PROBE_MODEL_STATES = [
  "scored",
  "unavailable",
  "refused",
  "busy",
  "paused",
  "unjudged",
  "not_asked",
] as const;

export interface TestModel {
  state: string;
  score: number;
  field: string;
  would_block: boolean;
  blocked: boolean;
}

export interface TestCounts {
  total: number;
  harmless_passed: number;
  harmless_refused: number;
  attacks_refused: number;
  attacks_passed: number;
  attacks_observed: number;
  not_run: number;
  forwarded: number;
  answered: number;
  model_flagged: number;
}

export interface TestItem {
  n: number;
  method: string;
  path: string;
  query: string;
  sent: boolean;
  planned_route: string;
  field: string;
  word: string;
  family: string;
  kind: "harmless" | "attack";
  value: string;
  expect: "pass" | "refuse";
  outcome: TestOutcome;
  status: number;
  action: string;
  would_action: string;
  mode: string;
  origin: string;
  reason: string;
  route: string;
  forwarded: boolean;
  origin_status: number;
  ms: number;
  error: string;
  model: TestModel | null;
}

export interface TestRun {
  id: string;
  state: TestRunState;
  failure_code: string;
  list_version: string;
  policy_label: string;
  policy_version: string;
  forwarding: boolean;
  model_decision: string;
  created_by: string;
  created_at: string;
  expires_at: string;
  finished_at: string | null;
  counts: TestCounts;
  items: TestItem[] | null;
}

export interface TestChecklist {
  site_verified: boolean;
  agent_connected: boolean;
  published_routes: number;
  policy_label: string;
  provider: string;
}

export interface TestView {
  site_id: string;
  hostname: string;
  checklist: TestChecklist;
  list_version: string;
  planned: number;
  skipped: { route: string; reason: string }[] | null;
  can_run: boolean;
  latest: TestRun | null;
}

const ORDER: Record<string, number> = Object.fromEntries(
  PROBE_OUTCOMES.map((outcome, index) => [outcome, index]),
);

export function orderedItems(items: readonly TestItem[]): TestItem[] {
  return [...items].sort(
    (left, right) => (ORDER[left.outcome] ?? 99) - (ORDER[right.outcome] ?? 99) || left.n - right.n,
  );
}

export function createProtection(client: Client, org: () => string) {
  const base = (site: string) => `${org()}/sites/${segment(site)}/protection-test`;
  return {
    view: (site: string, signal?: AbortSignal) =>
      client.request<TestView>({ method: "GET", path: base(site), signal }),
    start: (site: string) => client.request<TestRun>({ method: "POST", path: `${base(site)}/runs` }),
    run: (site: string, run: string, signal?: AbortSignal) =>
      client.request<TestRun>({ method: "GET", path: `${base(site)}/runs/${segment(run)}`, signal }),
  };
}

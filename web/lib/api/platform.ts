import { segment } from "./client.ts";
import type { Client } from "./client.ts";

const PLATFORM = "/api/v1/platform";

export interface PlatformOrganization {
  id: string;
  slug: string;
  name: string;
  status: string;
  created_at: string;
  members: number;
  sites: number;
  agents: number;
}

export interface SupportEvent {
  id: number;
  environment_id: string;
  site_id: string;
  agent_id: string;
  request_id: string;
  decision_id: string;
  route_id: string;
  policy_version: string;
  mode: string;
  action: string;
  would_action: string;
  origin: string;
  severity: string;
  reason_code: string;
  rule_id: string;
  field: string;
  http_status: number;
  client_address: string;
  at: string;
}

export interface SupportAccess {
  id: string;
  organization_id: string;
  staff_user_id: string;
  reason: string;
  created_at: string;
  expires_at: string;
  remaining_seconds: number;
}

export interface SupportEvents {
  grant_id: string;
  grant: SupportAccess;
  items: SupportEvent[] | null;
}

export interface PlatformHealth {
  organizations: { active: number; suspended: number; deleted: number; computed_at: string };
  agents: {
    active: number;
    seen_recently: number;
    seen_window_seconds: number;
    certificates_expiring: number;
    certificate_window_days: number;
    computed_at: string;
  };
  migrations: { applied: number; latest: string; computed_at: string };
  alert_deliveries: { queued: number; sending: number; failed_last_hour: number; computed_at: string };
  usage: { open_gaps: number; minute_rows_last_hour: number; computed_at: string };
  review: {
    halted: boolean;
    halted_organizations: number;
    queued: number;
    reviewing: number;
    computed_at: string;
  };
  build: { version: string; computed_at: string };
}

export function createPlatform(client: Client) {
  return {
    organizations: async (signal?: AbortSignal) =>
      (
        await client.request<{ items: PlatformOrganization[] | null }>({
          method: "GET",
          path: `${PLATFORM}/organizations`,
          signal,
        })
      ).items ?? [],
    events: (org: string, signal?: AbortSignal) =>
      client.request<SupportEvents>({
        method: "GET",
        path: `${PLATFORM}/organizations/${segment(org)}/events`,
        signal,
      }),
    health: (signal?: AbortSignal) =>
      client.request<PlatformHealth>({ method: "GET", path: `${PLATFORM}/health`, signal }),
  };
}

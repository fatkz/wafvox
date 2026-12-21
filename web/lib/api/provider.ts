import { segment } from "./client.ts";
import type { Client } from "./client.ts";

export const CONNECTION_KINDS = ["celeris", "openai_compatible"] as const;
export type ConnectionKind = (typeof CONNECTION_KINDS)[number];
export const CONNECTION_SOURCES = ["panel", "installation", "none"] as const;
export const TEST_OUTCOMES = [
  "ok",
  "address_refused",
  "unauthorized",
  "payment_required",
  "model_not_found",
  "invalid_response",
  "unavailable",
  "rate_limited",
  "bad_request",
  "budget",
] as const;
export const ADDRESS_REFUSALS = ["scheme", "userinfo", "syntax", "port", "forbidden"] as const;

export interface ProviderConnection {
  kind: ConnectionKind;
  configured: boolean;
  active: boolean;
  source: string;
  address: string;
  decision_model: string;
  draft_model: string;
  input_price: string;
  output_price: string;
  key_stored: boolean;
  key_updated_at: string | null;
  key_updated_by: string | null;
  revision: number;
  updated_at: string | null;
  updated_by: string | null;
}

export interface ProviderConnections {
  items: ProviderConnection[] | null;
  installation_key: boolean;
  editable: boolean;
  allowed?: boolean;
}

export interface ProviderConnectionUpdate {
  address?: string;
  decision_model?: string;
  draft_model?: string;
  input_price?: string;
  output_price?: string;
  api_key?: string;
}

export function createProvider(client: Client, org: () => string) {
  const base = (kind: ConnectionKind) => `${org()}/ai/connections/${segment(kind)}`;
  return {
    connections: (signal?: AbortSignal) =>
      client.request<ProviderConnections>({ method: "GET", path: `${org()}/ai/connections`, signal }),
    saveConnection: (kind: ConnectionKind, body: ProviderConnectionUpdate) =>
      client.request<ProviderConnection>({ method: "PUT", path: base(kind), body }),
    removeConnectionKey: (kind: ConnectionKind) =>
      client.request<ProviderConnection>({ method: "DELETE", path: `${base(kind)}/key` }),
    removeConnection: (kind: ConnectionKind) =>
      client.request<ProviderConnection>({ method: "DELETE", path: base(kind) }),
  };
}

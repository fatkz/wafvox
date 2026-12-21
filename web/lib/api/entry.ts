import { segment } from "./client.ts";
import type { Client } from "./client.ts";

export const ENTRY_KINDS = ["nginx", "apache"] as const;
export type EntryKind = (typeof ENTRY_KINDS)[number];

export const ENTRY_CHECKS = [
  "fields",
  "site_verified",
  "agents_enrolled",
  "agents_connected",
  "certificate_paths",
  "stream_routes",
  "stream_modules",
  "stream_version",
  "tls_library",
  "syntax",
] as const;
export type EntryCheckId = (typeof ENTRY_CHECKS)[number];

export type EntryCheckState = "pass" | "fail" | "manual";

export interface EntryAgentAddress {
  agent_id: string;
  address: string;
}

export const ENTRY_STREAM_KINDS = ["websocket", "sse"] as const;
export type EntryStreamKind = (typeof ENTRY_STREAM_KINDS)[number];

export const ENTRY_STREAM_MATCHES = ["exact", "prefix"] as const;
export type EntryStreamMatch = (typeof ENTRY_STREAM_MATCHES)[number];

export interface EntryStreamPath {
  path: string;
  kind: EntryStreamKind;
  match: EntryStreamMatch;
}

export interface EntrySettings {
  listen_address: string;
  listen_port: number;
  agents: EntryAgentAddress[];
  agent_server_name: string;
  certificate_file: string;
  certificate_key_file: string;
  agent_ca_file: string;
  client_certificate_file: string;
  client_certificate_key_file: string;
  body_limit_bytes: number;
  connect_timeout_seconds: number;
  read_timeout_seconds: number;
  trusted_proxies: string[];
  stream_paths: EntryStreamPath[];
  stream_timeout_seconds: number;
}

export interface EntryAgent {
  id: string;
  name: string;
  connected: boolean;
}

export interface EntryCheck {
  id: EntryCheckId;
  state: EntryCheckState;
  count: number;
  total: number;
  command: string;
  items?: string[];
}

export interface EntryStep {
  id: "restore" | "check" | "reload" | "streams";
  command: string;
  version: number | null;
}

export interface EntryVersion {
  version: number;
  created_at: string;
  digest: string;
  file_name: string;
  content: string;
  settings?: EntrySettings;
}

export interface EntryDraftView {
  site_id: string;
  hostname: string;
  profile: string;
  verified: boolean;
  kind: EntryKind;
  kinds: EntryKind[];
  agents: EntryAgent[];
  defaults: EntrySettings;
  current: EntryVersion | null;
  previous: EntryVersion | null;
  diff: string;
  changed: boolean;
  checks: EntryCheck[];
  ready: boolean;
  rollback: EntryStep[];
}

export interface EntryDraftRequest {
  kind: EntryKind;
  settings: EntrySettings;
}

export function createEntryDrafts(client: Client, org: () => string) {
  const path = (site: string) => `${org()}/sites/${segment(site)}/entry-drafts`;
  return {
    show: (site: string, kind?: EntryKind, signal?: AbortSignal) =>
      client.request<EntryDraftView>({ method: "GET", path: path(site), query: { kind }, signal }),
    generate: (site: string, body: EntryDraftRequest) =>
      client.request<EntryDraftView>({ method: "POST", path: path(site), body }),
  };
}

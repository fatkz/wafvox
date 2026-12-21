import type {
  EntryAgent,
  EntryCheckState,
  EntryDraftRequest,
  EntryDraftView,
  EntryKind,
  EntrySettings,
  EntryStreamMatch,
  EntryStreamPath,
} from "../api/entry.ts";

export const ENTRY_FIELDS = [
  "listen_address",
  "listen_port",
  "agents",
  "agent_server_name",
  "certificate_file",
  "certificate_key_file",
  "agent_ca_file",
  "client_certificate_file",
  "client_certificate_key_file",
  "body_limit_bytes",
  "connect_timeout_seconds",
  "read_timeout_seconds",
  "trusted_proxies",
  "stream_paths",
  "stream_timeout_seconds",
] as const;
export type EntryField = (typeof ENTRY_FIELDS)[number];

export const ENTRY_PATH_FIELDS = [
  "certificate_file",
  "certificate_key_file",
  "agent_ca_file",
  "client_certificate_file",
  "client_certificate_key_file",
] as const;
export type EntryPathField = (typeof ENTRY_PATH_FIELDS)[number];

export const ENTRY_LIMITS = {
  agents: 16,
  proxies: 32,
  path: 255,
  bodyMin: 1024,
  bodyMax: 1073741824,
  connectMax: 60,
  readMax: 3600,
  streams: 32,
  streamPath: 128,
  streamMin: 10,
  streamMax: 86400,
} as const;

export interface EntryForm {
  listen_address: string;
  listen_port: string;
  agents: Record<string, string>;
  agent_server_name: string;
  certificate_file: string;
  certificate_key_file: string;
  agent_ca_file: string;
  client_certificate_file: string;
  client_certificate_key_file: string;
  body_limit_bytes: string;
  connect_timeout_seconds: string;
  read_timeout_seconds: string;
  trusted_proxies: string;
  stream_paths: EntryStreamPath[];
  stream_timeout_seconds: string;
}

export type EntryProblems = Partial<Record<EntryField, true>>;

export type EntryRequestResult =
  { ok: true; body: EntryDraftRequest } | { ok: false; problems: EntryProblems };

export function entryFields(kind: EntryKind): readonly EntryPathField[] {
  return kind === "nginx"
    ? ENTRY_PATH_FIELDS
    : ENTRY_PATH_FIELDS.filter((field) => field !== "client_certificate_key_file");
}

export function entryForm(view: EntryDraftView): EntryForm {
  const settings: EntrySettings = view.current?.settings ?? view.defaults;
  const agents: Record<string, string> = {};
  for (const agent of view.agents) {
    agents[agent.id] = "";
  }
  for (const item of settings.agents) {
    if (Object.hasOwn(agents, item.agent_id)) {
      agents[item.agent_id] = item.address;
    }
  }
  return {
    listen_address: settings.listen_address,
    listen_port: String(settings.listen_port),
    agents,
    agent_server_name: settings.agent_server_name,
    certificate_file: settings.certificate_file,
    certificate_key_file: settings.certificate_key_file,
    agent_ca_file: settings.agent_ca_file,
    client_certificate_file: settings.client_certificate_file,
    client_certificate_key_file: settings.client_certificate_key_file,
    body_limit_bytes: String(settings.body_limit_bytes),
    connect_timeout_seconds: String(settings.connect_timeout_seconds),
    read_timeout_seconds: String(settings.read_timeout_seconds),
    trusted_proxies: settings.trusted_proxies.join("\n"),
    stream_paths: (settings.stream_paths ?? []).map((item) => ({ ...item })),
    stream_timeout_seconds: String(settings.stream_timeout_seconds || 3600),
  };
}

function whole(raw: string, min: number, max: number): number | null {
  const text = raw.trim();
  if (!/^[1-9][0-9]{0,9}$/.test(text)) {
    return null;
  }
  const value = Number(text);
  return value >= min && value <= max ? value : null;
}

const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4 =
  /^(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$/;
const IPV6 = /^[0-9A-Fa-f:.]{2,45}$/;
const PATH = /^\/[A-Za-z0-9._/-]+$/;
const STREAM_PATH = /^\/[A-Za-z0-9._~/-]+$/;

function hostName(text: string): boolean {
  if (text.length === 0 || text.length > 253) {
    return false;
  }
  const labels = text.split(".");
  const last = labels.at(-1) ?? "";
  return labels.every((label) => HOST_LABEL.test(label)) && !/^[0-9]+$/.test(last) && !last.startsWith("0x");
}

function address(text: string): boolean {
  if (/^0\.0\.0\.0$|^::$/.test(text)) {
    return false;
  }
  return IPV4.test(text) || (text.includes(":") && IPV6.test(text));
}

export function agentAddress(raw: string): boolean {
  const text = raw.trim();
  const bracket = /^\[([^\]]+)\]:([0-9]{1,5})$/.exec(text);
  const plain = /^([^:[\]]+):([0-9]{1,5})$/.exec(text);
  const host = bracket?.[1] ?? plain?.[1];
  const port = bracket?.[2] ?? plain?.[2];
  if (host === undefined || port === undefined || whole(port, 1, 65535) === null) {
    return false;
  }
  return bracket ? host.includes(":") && address(host) : address(host) || hostName(host);
}

export function filePath(raw: string): boolean {
  const text = raw.trim();
  if (text.length < 2 || text.length > ENTRY_LIMITS.path || !PATH.test(text) || text.endsWith("/")) {
    return false;
  }
  return text
    .slice(1)
    .split("/")
    .every((part) => part !== "" && part !== "." && part !== "..");
}

export function trustedProxy(raw: string): boolean {
  const [host, bits, extra] = raw.trim().split("/");
  if (host === undefined || extra !== undefined || !address(host)) {
    return false;
  }
  if (bits === undefined) {
    return true;
  }
  return whole(bits, 1, host.includes(":") ? 128 : 32) !== null;
}

export function entryRequest(
  kind: EntryKind,
  form: EntryForm,
  agents: readonly EntryAgent[],
): EntryRequestResult {
  const problems: EntryProblems = {};
  const listen = form.listen_address.trim();
  if (listen !== "" && !address(listen)) {
    problems.listen_address = true;
  }
  const port = whole(form.listen_port, 1, 65535);
  if (port === null) {
    problems.listen_port = true;
  }
  const chosen = agents
    .map((agent) => ({ agent_id: agent.id, address: (form.agents[agent.id] ?? "").trim() }))
    .filter((item) => item.address !== "");
  const unique = new Set(chosen.map((item) => item.address));
  if (
    chosen.length === 0 ||
    chosen.length > ENTRY_LIMITS.agents ||
    unique.size !== chosen.length ||
    !chosen.every((item) => agentAddress(item.address))
  ) {
    problems.agents = true;
  }
  const serverName = form.agent_server_name.trim();
  if (kind === "nginx" && !hostName(serverName)) {
    problems.agent_server_name = true;
  }
  const paths = entryFields(kind);
  for (const field of paths) {
    if (!filePath(form[field])) {
      problems[field] = true;
    }
  }
  const body = whole(form.body_limit_bytes, ENTRY_LIMITS.bodyMin, ENTRY_LIMITS.bodyMax);
  if (body === null) {
    problems.body_limit_bytes = true;
  }
  const connect = whole(form.connect_timeout_seconds, 1, ENTRY_LIMITS.connectMax);
  if (connect === null) {
    problems.connect_timeout_seconds = true;
  }
  const read = whole(form.read_timeout_seconds, 1, ENTRY_LIMITS.readMax);
  if (read === null) {
    problems.read_timeout_seconds = true;
  }
  const proxies = form.trusted_proxies
    .split(/[\n,]/)
    .map((item) => item.trim())
    .filter((item) => item !== "");
  if (
    proxies.length > ENTRY_LIMITS.proxies ||
    !proxies.every(trustedProxy) ||
    new Set(proxies).size !== proxies.length
  ) {
    problems.trusted_proxies = true;
  }
  const streams = form.stream_paths.map((item) => ({ ...item, path: item.path.trim() }));
  if (streams.length > ENTRY_LIMITS.streams || streamRowFaults(streams).some((fault) => fault !== null)) {
    problems.stream_paths = true;
  }
  const stream = whole(form.stream_timeout_seconds, ENTRY_LIMITS.streamMin, ENTRY_LIMITS.streamMax);
  if (stream === null) {
    problems.stream_timeout_seconds = true;
  }
  if (
    Object.keys(problems).length > 0 ||
    port === null ||
    body === null ||
    connect === null ||
    read === null ||
    stream === null
  ) {
    return { ok: false, problems };
  }
  return {
    ok: true,
    body: {
      kind,
      settings: {
        listen_address: listen,
        listen_port: port,
        agents: chosen,
        agent_server_name: kind === "nginx" ? serverName : "",
        certificate_file: form.certificate_file.trim(),
        certificate_key_file: form.certificate_key_file.trim(),
        agent_ca_file: form.agent_ca_file.trim(),
        client_certificate_file: form.client_certificate_file.trim(),
        client_certificate_key_file: paths.includes("client_certificate_key_file")
          ? form.client_certificate_key_file.trim()
          : "",
        body_limit_bytes: body,
        connect_timeout_seconds: connect,
        read_timeout_seconds: read,
        trusted_proxies: proxies,
        stream_paths: streams,
        stream_timeout_seconds: stream,
      },
    },
  };
}

export type StreamFault = "path" | "prefix" | "duplicate";

export function streamPathFault(raw: string, match: EntryStreamMatch): StreamFault | null {
  const text = raw.trim();
  if (text.length < 2 || text.length > ENTRY_LIMITS.streamPath || !STREAM_PATH.test(text)) {
    return "path";
  }
  const parts = text.slice(1).split("/");
  if (
    parts.some((part, index) => part === "." || part === ".." || (part === "" && index < parts.length - 1))
  ) {
    return "path";
  }
  return match === "prefix" && !text.endsWith("/") ? "prefix" : null;
}

export function streamRowFaults(rows: readonly EntryStreamPath[]): (StreamFault | null)[] {
  const seen = new Set<string>();
  return rows.map((row) => {
    const path = row.path.trim();
    const fault = streamPathFault(path, row.match);
    if (fault !== null) {
      return fault;
    }
    if (seen.has(path)) {
      return "duplicate";
    }
    seen.add(path);
    return null;
  });
}

export function addStreamRow(rows: readonly EntryStreamPath[]): EntryStreamPath[] {
  return rows.length >= ENTRY_LIMITS.streams
    ? [...rows]
    : [...rows, { path: "", kind: "websocket", match: "prefix" }];
}

export function editStreamRow(
  rows: readonly EntryStreamPath[],
  index: number,
  change: Partial<EntryStreamPath>,
): EntryStreamPath[] {
  return rows.map((row, at) => (at === index ? { ...row, ...change } : row));
}

export function removeStreamRow(rows: readonly EntryStreamPath[], index: number): EntryStreamPath[] {
  return rows.filter((_, at) => at !== index);
}

export function entryField(raw: string): EntryField | null {
  return (ENTRY_FIELDS as readonly string[]).includes(raw) ? (raw as EntryField) : null;
}

export type DiffRowKind = "header" | "hunk" | "add" | "remove" | "context";

export interface DiffRow {
  kind: DiffRowKind;
  text: string;
}

export function diffRows(diff: string): DiffRow[] {
  if (diff === "") {
    return [];
  }
  return diff
    .replace(/\n$/, "")
    .split("\n")
    .map((text) => {
      if (text.startsWith("--- ") || text.startsWith("+++ ")) {
        return { kind: "header", text };
      }
      if (text.startsWith("@@")) {
        return { kind: "hunk", text };
      }
      if (text.startsWith("+")) {
        return { kind: "add", text };
      }
      if (text.startsWith("-")) {
        return { kind: "remove", text };
      }
      return { kind: "context", text };
    });
}

export function diffSize(rows: readonly DiffRow[]): { added: number; removed: number } {
  return {
    added: rows.filter((row) => row.kind === "add").length,
    removed: rows.filter((row) => row.kind === "remove").length,
  };
}

export function checkTone(state: EntryCheckState): "allow" | "block" | "info" {
  if (state === "pass") {
    return "allow";
  }
  return state === "fail" ? "block" : "info";
}

export const DOCUMENT_JSON = "/api/v1/openapi.json";
export const DOCUMENT_YAML = "/api/v1/openapi.yaml";

const HTTP_METHODS = ["get", "post", "put", "patch", "delete"] as const;
const ALLOWED_PREFIXES = ["/api/v1/", "/management/v1/"];
const MAX_DEPTH = 6;

export type HttpMethod = (typeof HTTP_METHODS)[number];

type Json = Record<string, unknown>;

export interface ApiDocument {
  openapi: string;
  tags?: { name: string; description?: string }[];
  paths: Record<string, Record<string, unknown>>;
  components?: Json;
}

export interface Parameter {
  name: string;
  in: "path" | "query" | "header" | "cookie";
  required: boolean;
  type: string;
}

export interface ResponseView {
  status: string;
  description: string;
  media: string[];
  schema: SchemaNode | null;
  codes: string[];
}

export interface Operation {
  id: string;
  method: HttpMethod;
  path: string;
  tag: string;
  summary: string;
  permission: string;
  auth: string;
  sessionOnly: boolean;
  keyAllowed: boolean;
  parameters: Parameter[];
  body: SchemaNode | null;
  bodyRequired: boolean;
  responses: ResponseView[];
}

export interface Group {
  tag: string;
  description: string;
  operations: Operation[];
}

export interface SchemaNode {
  name: string;
  type: string;
  required: boolean;
  values: string[];
  ref: string;
  children: SchemaNode[];
}

function record(value: unknown): Json {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};
}

function text(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

export function isDocument(value: unknown): value is ApiDocument {
  const doc = record(value);
  return text(doc.openapi).startsWith("3.1.") && Object.keys(record(doc.paths)).length > 0;
}

export function resolve(doc: ApiDocument, ref: string): Json | null {
  if (!ref.startsWith("#/")) {
    return null;
  }
  let node: unknown = doc;
  for (const raw of ref.slice(2).split("/")) {
    const part = raw.replaceAll("~1", "/").replaceAll("~0", "~");
    const current = record(node);
    if (!Object.hasOwn(current, part)) {
      return null;
    }
    node = current[part];
  }
  return record(node);
}

function typeName(schema: Json): string {
  const kind = schema.type;
  if (Array.isArray(kind)) {
    return kind.filter((item) => typeof item === "string").join(" | ");
  }
  return text(kind);
}

export function describeSchema(
  doc: ApiDocument,
  input: unknown,
  name = "",
  required = false,
  trail: readonly string[] = [],
): SchemaNode {
  let schema = record(input);
  const ref = text(schema.$ref);
  const node: SchemaNode = { name, type: "", required, values: [], ref: "", children: [] };
  if (ref !== "") {
    node.ref = ref.slice(ref.lastIndexOf("/") + 1);
    if (trail.includes(ref) || trail.length >= MAX_DEPTH) {
      node.type = node.ref;
      return node;
    }
    schema = { ...(resolve(doc, ref) ?? {}), ...schema, $ref: undefined };
    trail = [...trail, ref];
  }
  if (trail.length >= MAX_DEPTH + 1) {
    node.type = typeName(schema) || "object";
    return node;
  }
  node.values = [
    ...(Array.isArray(schema.enum) ? schema.enum.map((item) => (item === null ? "null" : String(item))) : []),
    ...(schema.const !== undefined ? [String(schema.const)] : []),
  ];
  const variants = Array.isArray(schema.oneOf)
    ? schema.oneOf
    : Array.isArray(schema.anyOf)
      ? schema.anyOf
      : null;
  if (variants) {
    const described = variants.map((item) => describeSchema(doc, item, "", false, trail));
    const plain = described.filter((item) => item.type !== "null");
    if (plain.length === 1 && plain[0]) {
      const only = plain[0];
      return {
        ...only,
        name,
        required,
        type: described.length > plain.length ? `${only.type} | null` : only.type,
      };
    }
    node.type = described.map((item) => item.type || item.ref).join(" | ");
    node.children = described.filter((item) => item.children.length > 0);
    return node;
  }
  const kind = typeName(schema);
  const properties = record(schema.properties);
  if (Object.keys(properties).length > 0) {
    const needed = new Set(strings(schema.required));
    node.type = kind || "object";
    node.children = Object.entries(properties).map(([key, value]) =>
      describeSchema(doc, value, key, needed.has(key), trail),
    );
    return node;
  }
  if (schema.items !== undefined) {
    const item = describeSchema(doc, schema.items, "", false, trail);
    node.type = `${kind || "array"} of ${item.type || item.ref || "any"}`;
    node.children = item.children;
    return node;
  }
  if (typeof schema.additionalProperties === "object" && schema.additionalProperties !== null) {
    const value = describeSchema(doc, schema.additionalProperties, "", false, trail);
    node.type = `map of ${value.type || value.ref || "any"}`;
    node.children = value.children;
    return node;
  }
  node.type = kind || (node.ref !== "" ? node.ref : "any");
  return node;
}

function parameters(doc: ApiDocument, raw: unknown): Parameter[] {
  const out: Parameter[] = [];
  for (const item of Array.isArray(raw) ? raw : []) {
    let param = record(item);
    const ref = text(param.$ref);
    if (ref !== "") {
      param = resolve(doc, ref) ?? {};
    }
    const location = text(param.in);
    if (location !== "path" && location !== "query" && location !== "header" && location !== "cookie") {
      continue;
    }
    out.push({
      name: text(param.name),
      in: location,
      required: param.required === true,
      type: typeName(record(param.schema)) || "string",
    });
  }
  return out;
}

function responses(doc: ApiDocument, raw: unknown): ResponseView[] {
  return Object.entries(record(raw))
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([status, value]) => {
      const response = record(value);
      const content = record(response.content);
      const media = Object.keys(content);
      const schema = record(record(content["application/json"]).schema);
      const isError = Number(status) >= 400;
      const codes = isError ? strings(record(record(schema.properties).code).enum) : [];
      return {
        status,
        description: text(response.description),
        media,
        schema: !isError && Object.keys(schema).length > 0 ? describeSchema(doc, schema) : null,
        codes,
      };
    });
}

export function operations(doc: ApiDocument): Operation[] {
  const out: Operation[] = [];
  for (const [path, item] of Object.entries(record(doc.paths))) {
    for (const method of HTTP_METHODS) {
      const op = record(record(item)[method]);
      if (Object.keys(op).length === 0) {
        continue;
      }
      const security = Array.isArray(op.security) ? op.security.map(record) : [];
      const body = record(record(record(op.requestBody).content)["application/json"]).schema;
      out.push({
        id: text(op.operationId) || `${method} ${path}`,
        method,
        path,
        tag: strings(op.tags)[0] ?? "",
        summary: text(op.summary),
        permission: text(op["x-permission"]),
        auth: text(op["x-auth"]),
        sessionOnly: op["x-session-only"] === true,
        keyAllowed: security.some((requirement) => Object.hasOwn(requirement, "managementKey")),
        parameters: parameters(doc, op.parameters),
        body: body === undefined ? null : describeSchema(doc, body),
        bodyRequired: record(op.requestBody).required === true,
        responses: responses(doc, op.responses),
      });
    }
  }
  return out;
}

export function groups(doc: ApiDocument, list: readonly Operation[]): Group[] {
  const declared = (doc.tags ?? []).map((tag) => ({ tag: tag.name, description: tag.description ?? "" }));
  const known = new Set(declared.map((tag) => tag.tag));
  const extra = [...new Set(list.map((op) => op.tag))].filter((tag) => !known.has(tag)).sort();
  const order = HTTP_METHODS as readonly string[];
  return [...declared, ...extra.map((tag) => ({ tag, description: "" }))]
    .map((group) => ({
      ...group,
      operations: list
        .filter((op) => op.tag === group.tag)
        .sort((left, right) =>
          left.path === right.path
            ? order.indexOf(left.method) - order.indexOf(right.method)
            : left.path.localeCompare(right.path),
        ),
    }))
    .filter((group) => group.operations.length > 0);
}

export function matches(op: Operation, query: string): boolean {
  const needle = query.trim().toLowerCase();
  if (needle === "") {
    return true;
  }
  return [op.method, op.path, op.summary, op.permission, op.tag, op.id].some((value) =>
    value.toLowerCase().includes(needle),
  );
}

export type Values = Readonly<Record<string, string>>;

export class PathError extends Error {
  readonly parameter: string;

  constructor(parameter: string) {
    super(parameter);
    this.name = "PathError";
    this.parameter = parameter;
  }
}

function segment(name: string, value: string): string {
  if (value === "" || value === "." || value === ".." || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new PathError(name);
  }
  return encodeURIComponent(value);
}

export function fillPath(op: Operation, values: Values): string {
  const path = op.path.replace(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_, name: string) =>
    segment(name, (values[`path:${name}`] ?? "").trim()),
  );
  if (!ALLOWED_PREFIXES.some((prefix) => path.startsWith(prefix))) {
    throw new PathError("");
  }
  const query = new URLSearchParams();
  for (const param of op.parameters) {
    if (param.in !== "query") {
      continue;
    }
    const value = (values[`query:${param.name}`] ?? "").trim();
    if (value !== "") {
      query.set(param.name, value);
    } else if (param.required) {
      throw new PathError(param.name);
    }
  }
  const search = query.toString();
  return search === "" ? path : `${path}?${search}`;
}

export function canTry(op: Operation): boolean {
  return op.method === "get" && ALLOWED_PREFIXES.some((prefix) => op.path.startsWith(prefix));
}

export interface TryRequest {
  url: string;
  init: RequestInit;
}

export function tryInit(op: Operation, values: Values): TryRequest {
  if (!canTry(op)) {
    throw new PathError("");
  }
  const url = fillPath(op, values);
  const headers: Record<string, string> = { Accept: "application/json" };
  for (const param of op.parameters) {
    if (param.in !== "header") {
      continue;
    }
    const value = (values[`header:${param.name}`] ?? "").trim();
    if (value === "" && param.required) {
      throw new PathError(param.name);
    }
    if (value !== "") {
      if (/[\r\n]/.test(value)) {
        throw new PathError(param.name);
      }
      headers[param.name] = value;
    }
  }
  return {
    url,
    init: {
      method: "GET",
      headers,
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      referrerPolicy: "same-origin",
      mode: "same-origin",
    },
  };
}

export function shellQuote(value: string): string {
  return `'${value.replaceAll("'", `'"'"'`)}'`;
}

export function curl(op: Operation, origin: string, values: Values = {}): string {
  const path = op.path.replace(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_, name: string) => {
    const value = (values[`path:${name}`] ?? "").trim();
    return value === "" ? `{${name}}` : encodeURIComponent(value);
  });
  const query = new URLSearchParams();
  for (const param of op.parameters) {
    const value = (values[`query:${param.name}`] ?? "").trim();
    if (param.in === "query" && value !== "") {
      query.set(param.name, value);
    }
  }
  const search = query.toString();
  const lines = [
    `curl --fail-with-body -sS -X ${op.method.toUpperCase()} ${shellQuote(origin + path + (search ? `?${search}` : ""))}`,
  ];
  const unsafe = op.method !== "get";
  if (op.auth !== "public") {
    if (op.keyAllowed) {
      lines.push(`-H "Authorization: Bearer $WAF_KEY"`);
    } else {
      lines.push(`-H "Cookie: __Host-waf_admin=$WAF_SESSION"`);
      if (unsafe) {
        lines.push(`-H "X-CSRF-Token: $WAF_CSRF"`);
      }
    }
  }
  for (const param of op.parameters) {
    if (param.in !== "header") {
      continue;
    }
    const value = (values[`header:${param.name}`] ?? "").trim();
    lines.push(`-H ${shellQuote(`${param.name}: ${value === "" ? `{${param.name}}` : value}`)}`);
  }
  if (op.body !== null) {
    lines.push(`-H "Content-Type: application/json"`, "--data-binary @body.json");
  }
  return lines.join(" \\\n  ");
}

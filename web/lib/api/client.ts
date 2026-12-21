export const CSRF_HEADER = "X-CSRF-Token";
export const ORGANIZATION_HEADER = "X-Waf-Organization";

export type Method = "GET" | "POST" | "PATCH" | "PUT" | "DELETE";

export interface RequestSpec {
  method: Method;
  path: string;
  query?: Record<string, string | number | undefined>;
  body?: unknown;
  ifMatch?: number;
  signal?: AbortSignal;
}

export interface ClientContext {
  csrf: () => string | null;
  organization: () => string | null;
}

export interface ClientOptions extends ClientContext {
  fetch: (url: string, init: RequestInit) => Promise<Response>;
}

export interface BuiltRequest {
  url: string;
  init: RequestInit & { headers: Record<string, string> };
}

export interface Client {
  request<T>(spec: RequestSpec): Promise<T>;
  organization(): string;
}

const SEGMENT = /^[A-Za-z0-9._~-]+$/;
const CODE = /^[A-Z][A-Z0-9_]{1,63}$/;
const ALLOWED_PREFIXES = ["/api/v1/", "/management/v1/"];

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string;
  readonly detail: string;
  readonly field: string;
  readonly extras: Readonly<Record<string, string>>;

  constructor(
    status: number,
    code: string,
    requestId = "",
    detail = "",
    field = "",
    extras: Record<string, string> = {},
  ) {
    super(code);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.detail = detail;
    this.field = field;
    this.extras = extras;
  }
}

export function isApiError(value: unknown, code?: string): value is ApiError {
  return value instanceof ApiError && (code === undefined || value.code === code);
}

export function segment(value: string): string {
  if (!SEGMENT.test(value) || value === "." || value === "..") {
    throw new ApiError(0, "CLIENT_PATH_INVALID");
  }
  return encodeURIComponent(value);
}

export function unsafeMethod(method: Method): boolean {
  return method !== "GET";
}

export function buildRequest(spec: RequestSpec, context: ClientContext): BuiltRequest {
  if (!ALLOWED_PREFIXES.some((prefix) => spec.path.startsWith(prefix)) || spec.path.includes("..")) {
    throw new ApiError(0, "CLIENT_PATH_INVALID");
  }
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(spec.query ?? {})) {
    if (value !== undefined && value !== "") {
      params.set(key, String(value));
    }
  }
  const search = params.toString();
  const headers: Record<string, string> = { Accept: "application/json" };
  if (spec.path.startsWith("/management/")) {
    const organization = context.organization();
    if (!organization) {
      throw new ApiError(0, "ORGANIZATION_REQUIRED");
    }
    headers[ORGANIZATION_HEADER] = organization;
  }
  if (unsafeMethod(spec.method)) {
    const token = context.csrf();
    if (token) {
      headers[CSRF_HEADER] = token;
    }
  }
  if (spec.ifMatch !== undefined) {
    headers["If-Match"] = `"${spec.ifMatch}"`;
  }
  const init: BuiltRequest["init"] = {
    method: spec.method,
    headers,
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
    referrerPolicy: "same-origin",
  };
  if (spec.body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(spec.body);
  }
  if (spec.signal) {
    init.signal = spec.signal;
  }
  return { url: search === "" ? spec.path : `${spec.path}?${search}`, init };
}

function text(value: unknown): string {
  return typeof value === "string" ? value : "";
}

export function errorFromBody(status: number, body: unknown): ApiError {
  if (typeof body !== "object" || body === null) {
    return new ApiError(status, `HTTP_${status}`);
  }
  const record = body as Record<string, unknown>;
  const code = text(record.code);
  const extras: Record<string, string> = {};
  for (const key of ["restriction_id", "operation_id", "refusal"]) {
    const value = text(record[key]);
    if (value !== "") {
      extras[key] = value;
    }
  }
  return new ApiError(
    status,
    CODE.test(code) ? code : `HTTP_${status}`,
    text(record.request_id),
    text(record.detail),
    text(record.field),
    extras,
  );
}

export async function parseResponse<T>(response: Response): Promise<T> {
  if (response.status === 204 || response.status === 205) {
    return undefined as T;
  }
  let body: unknown = null;
  const type = response.headers.get("Content-Type") ?? "";
  if (type.toLowerCase().startsWith("application/json")) {
    try {
      body = await response.json();
    } catch {
      body = null;
    }
  }
  if (!response.ok) {
    throw errorFromBody(response.status, body);
  }
  if (body === null) {
    throw new ApiError(response.status, "RESPONSE_INVALID");
  }
  return body as T;
}

export function createClient(options: ClientOptions): Client {
  return {
    organization() {
      const organization = options.organization();
      if (!organization) {
        throw new ApiError(0, "ORGANIZATION_REQUIRED");
      }
      return organization;
    },
    async request<T>(spec: RequestSpec): Promise<T> {
      const built = buildRequest(spec, options);
      let response: Response;
      try {
        response = await options.fetch(built.url, built.init);
      } catch (cause) {
        if (cause instanceof DOMException && cause.name === "AbortError") {
          throw cause;
        }
        throw new ApiError(0, "NETWORK_FAILED");
      }
      return parseResponse<T>(response);
    },
  };
}

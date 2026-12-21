import { CSRF_HEADER, createClient } from "./client.ts";
import { createApi } from "./endpoints.ts";

const CSRF_STORE = "waf.csrf";
const QUIET_PATHS = [
  "/api/v1/auth/login",
  "/api/v1/auth/reauth",
  "/api/v1/auth/mfa/verify",
  "/api/v1/auth/mfa/activate",
];

let csrf: string | null = null;
let organization: string | null = null;
let unauthorized: (() => void) | null = null;

type Area = "sessionStorage" | "localStorage";

function stored(area: Area): string | null {
  try {
    return typeof window === "undefined" ? null : window[area].getItem(CSRF_STORE);
  } catch {
    return null;
  }
}

function keep(area: Area, token: string | null): void {
  try {
    if (typeof window === "undefined") {
      return;
    }
    if (token === null) {
      window[area].removeItem(CSRF_STORE);
    } else {
      window[area].setItem(CSRF_STORE, token);
    }
  } catch {
    return;
  }
}

export function readCsrf(): string | null {
  if (csrf === null) {
    csrf = stored("sessionStorage");
  }
  if (csrf === null) {
    csrf = stored("localStorage");
    if (csrf !== null) {
      keep("sessionStorage", csrf);
    }
  }
  return csrf;
}

export function writeCsrf(token: string | null): void {
  csrf = token;
  keep("sessionStorage", token);
  keep("localStorage", token);
}

async function withNewerToken(response: Response, init: RequestInit): Promise<RequestInit | null> {
  const headers = new Headers(init.headers);
  const sent = headers.get(CSRF_HEADER);
  const shared = stored("localStorage");
  if (shared === null || shared === sent) {
    return null;
  }
  let body: unknown = null;
  try {
    body = await response.clone().json();
  } catch {
    return null;
  }
  if (typeof body !== "object" || body === null || !("code" in body) || body.code !== "CSRF_REJECTED") {
    return null;
  }
  csrf = shared;
  keep("sessionStorage", shared);
  headers.set(CSRF_HEADER, shared);
  return { ...init, headers };
}

export function setOrganization(id: string | null): void {
  organization = id;
}

export function onUnauthorized(handler: (() => void) | null): void {
  unauthorized = handler;
}

export async function send(url: string, init: RequestInit): Promise<Response> {
  let response = await fetch(url, init);
  if (response.status === 403) {
    const again = await withNewerToken(response, init);
    if (again !== null) {
      response = await fetch(url, again);
    }
  }
  if (response.status === 401 && !QUIET_PATHS.some((path) => url.startsWith(path))) {
    unauthorized?.();
  }
  return response;
}

export const api = createApi(
  createClient({
    csrf: readCsrf,
    organization: () => organization,
    fetch: send,
  }),
);

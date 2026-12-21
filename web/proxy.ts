import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { SESSION_COOKIE } from "@/lib/prefs";

const UPSTREAM_PREFIXES = ["/api/", "/management/"];
const SESSION_AREAS = ["/panel", "/app", "/platform"];
const STAFF_ORGANIZATION = /^\/platform\/organizations\/([^/]+)\/?$/;
const IDENTIFIER = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function unknownPage(pathname: string): boolean {
  const found = STAFF_ORGANIZATION.exec(pathname);
  return found !== null && !IDENTIFIER.test(found[1] ?? "");
}

function unavailable(): NextResponse {
  return NextResponse.json(
    { error: "unavailable", code: "CONTROL_UNAVAILABLE", request_id: "" },
    { status: 503, headers: { "Cache-Control": "no-store" } },
  );
}

function upstream(pathname: string, search: string): URL | null {
  try {
    const base = new URL(process.env.CONTROL_INTERNAL_URL ?? "");
    if (base.protocol !== "https:" && base.protocol !== "http:") {
      return null;
    }
    return new URL(base.origin + pathname + search);
  } catch {
    return null;
  }
}

function policy(nonce: string): string {
  const dev = process.env.NODE_ENV === "development";
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    dev ? "style-src 'self' 'unsafe-inline'" : `style-src 'self' 'nonce-${nonce}'`,
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

export function proxy(request: NextRequest): NextResponse {
  const { pathname, search } = request.nextUrl;
  if (UPSTREAM_PREFIXES.some((prefix) => pathname.startsWith(prefix))) {
    const target = upstream(pathname, search);
    return target === null ? unavailable() : NextResponse.rewrite(target);
  }
  if (unknownPage(pathname)) {
    return new NextResponse("Not found\n", {
      status: 404,
      headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
    });
  }
  const guarded = SESSION_AREAS.some((area) => pathname === area || pathname.startsWith(`${area}/`));
  if (guarded && !request.cookies.has(SESSION_COOKIE)) {
    const target = request.nextUrl.clone();
    target.pathname = "/login";
    target.search = `?next=${encodeURIComponent(pathname + search)}`;
    const response = NextResponse.redirect(target, 307);
    response.headers.set("Cache-Control", "no-store");
    return response;
  }
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
  const value = policy(nonce);
  const headers = new Headers(request.headers);
  headers.set("x-nonce", nonce);
  headers.set("Content-Security-Policy", value);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", value);
  response.headers.set("Cache-Control", "no-store");
  return response;
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|brand/|icon.svg|favicon.ico).*)"],
};

import type { BrowserContext, Route } from "@playwright/test";
import { ORG } from "./backend";
import type { Backend } from "./backend";

type Json = Record<string, unknown>;

const NOW = "2026-12-21T09:00:00Z";
const PORTS = [25, 465, 587, 2525];
const SECURITY = ["starttls", "tls", "none"];

export interface MailCall {
  method: string;
  path: string;
  body: Json | null;
}

export class MailMock {
  calls: MailCall[] = [];
  failure: string | null = null;
  password = "";
  settings = {
    configured: false,
    host: "",
    port: 0,
    security: "",
    username: "",
    password_set: false,
    from_address: "",
    from_name: "",
    revision: 0,
    updated_at: null as string | null,
    updated_by: null as string | null,
    last: null as { state: string; at: string; code: string } | null,
    queued: 0,
  };
  private readonly backend: Backend;

  constructor(backend: Backend) {
    this.backend = backend;
  }

  seed(): void {
    this.password = "stored-secret";
    Object.assign(this.settings, {
      configured: true,
      host: "smtp.example.com",
      port: 587,
      security: "starttls",
      username: "relay",
      password_set: true,
      from_address: "waf@example.com",
      from_name: "Example WAF",
      revision: 3,
      updated_at: NOW,
      updated_by: "u1",
      queued: 2,
    });
  }

  find(method: string, pattern: RegExp): MailCall[] {
    return this.calls.filter((call) => call.method === method && pattern.test(call.path));
  }

  async install(context: BrowserContext): Promise<void> {
    await context.route(/\/api\/v1\/orgs\/[^/]+\/mail(\/test)?(\?|$)/, (route) => this.handle(route));
  }

  private answer(route: Route, body: unknown, status = 200) {
    return route.fulfill({
      status,
      contentType: "application/json; charset=utf-8",
      body: JSON.stringify(body),
    });
  }

  private refuse(route: Route, status: number, code: string, detail = "") {
    const body: Json = { error: "error", code, request_id: "req-mail-1" };
    if (detail !== "") {
      body.detail = detail;
    }
    return this.answer(route, body, status);
  }

  private reset() {
    this.password = "";
    Object.assign(this.settings, {
      configured: false,
      host: "",
      port: 0,
      security: "",
      username: "",
      password_set: false,
      from_address: "",
      from_name: "",
      revision: this.settings.revision + 1,
      updated_at: NOW,
      updated_by: "u1",
    });
  }

  private async handle(route: Route): Promise<void> {
    const request = route.request();
    const url = new URL(request.url());
    const method = request.method();
    const path = url.pathname.split("/").slice(5).join("/");
    let body: Json | null = null;
    try {
      body = request.postData() ? (JSON.parse(request.postData() ?? "") as Json) : null;
    } catch {
      body = null;
    }
    this.calls.push({ method, path, body });
    if (!url.pathname.includes(ORG)) {
      return this.refuse(route, 404, "ORGANIZATION_UNKNOWN");
    }
    const role = this.backend.role();
    if (role !== "owner" && role !== "admin") {
      return this.refuse(route, 403, "PERMISSION_DENIED");
    }
    if (path === "mail" && method === "GET") {
      return this.answer(route, this.settings);
    }
    if (path === "mail" && method === "PUT") {
      const next = body ?? {};
      if (!PORTS.includes(Number(next.port))) {
        return this.refuse(route, 400, "MAIL_PORT_INVALID");
      }
      if (!SECURITY.includes(String(next.security))) {
        return this.refuse(route, 400, "MAIL_SECURITY_INVALID");
      }
      if (String(next.host) === "127.0.0.1") {
        return this.refuse(route, 400, "MAIL_ADDRESS_REFUSED");
      }
      if (next.revision !== this.settings.revision) {
        return this.refuse(route, 409, "STALE_REVISION");
      }
      if (typeof next.password === "string" && next.password !== "" && !this.backend.fresh) {
        return this.refuse(route, 403, "REAUTH_REQUIRED");
      }
      if (typeof next.password === "string") {
        this.password = next.password;
      }
      Object.assign(this.settings, {
        configured: true,
        host: next.host,
        port: next.port,
        security: next.security,
        username: next.username,
        password_set: this.password !== "",
        from_address: next.from_address,
        from_name: next.from_name,
        revision: this.settings.revision + 1,
        updated_at: NOW,
        updated_by: "u1",
      });
      return this.answer(route, this.settings);
    }
    if (path === "mail" && method === "DELETE") {
      if (!this.settings.configured) {
        return this.refuse(route, 404, "MAIL_NOT_CONFIGURED");
      }
      this.reset();
      return this.answer(route, this.settings);
    }
    if (path === "mail/test" && method === "POST") {
      if (!this.settings.configured) {
        return this.refuse(route, 409, "MAIL_NOT_CONFIGURED");
      }
      if (this.failure !== null) {
        this.settings.last = { state: "failed", at: NOW, code: this.failure };
        return this.refuse(route, 502, "MAIL_SEND_FAILED", this.failure);
      }
      this.settings.last = { state: "sent", at: NOW, code: "" };
      return this.answer(route, { state: "sent" });
    }
    return this.refuse(route, 404, "NOT_FOUND");
  }
}

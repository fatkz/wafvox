import { createServer } from "node:http";
import type { Server } from "node:http";
import { connect } from "node:tls";
import { expect, test } from "@playwright/test";

const port = Number(process.env.E2E_UPSTREAM_PORT ?? "4010");
const seen: {
  method: string;
  url: string;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}[] = [];
let server: Server;

test.beforeAll(async () => {
  server = createServer((request, response) => {
    let body = "";
    request.on("data", (chunk: Buffer) => {
      body += chunk.toString("utf8");
    });
    request.on("end", () => {
      seen.push({ method: request.method ?? "", url: request.url ?? "", headers: request.headers, body });
      response.writeHead(request.url?.startsWith("/management/") ? 412 : 200, {
        "Content-Type": "application/json; charset=utf-8",
        "Set-Cookie": "__Host-waf_admin=ses_upstream; Path=/; Secure; HttpOnly; SameSite=Lax",
      });
      response.end(JSON.stringify({ code: "VERSION_MISMATCH", echoed: request.url }));
    });
  });
  await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
});

test.afterAll(async () => {
  await new Promise((resolve) => server.close(resolve));
});

test("api and management paths are forwarded unchanged to the control plane", async ({ request }) => {
  const login = await request.post("/api/v1/auth/login?x=1", {
    data: { email: "a@example.com", password: "p" },
    headers: { "X-CSRF-Token": "csrf_1", Origin: "https://panel.example" },
  });
  expect(login.status()).toBe(200);
  expect(await login.json()).toEqual({ code: "VERSION_MISMATCH", echoed: "/api/v1/auth/login?x=1" });
  expect(login.headers()["set-cookie"]).toContain("__Host-waf_admin=ses_upstream");
  const first = seen.at(-1);
  expect(first?.method).toBe("POST");
  expect(first?.url).toBe("/api/v1/auth/login?x=1");
  expect(first?.body).toBe('{"email":"a@example.com","password":"p"}');
  expect(first?.headers["x-csrf-token"]).toBe("csrf_1");
  expect(first?.headers.origin).toBe("https://panel.example");

  const patch = await request.patch("/management/v1/connectors/abc", {
    data: { name: "x" },
    headers: { "If-Match": '"3"', "X-Waf-Organization": "11111111-1111-4111-8111-111111111111" },
  });
  expect(patch.status()).toBe(412);
  const second = seen.at(-1);
  expect(second?.method).toBe("PATCH");
  expect(second?.headers["if-match"]).toBe('"3"');
  expect(second?.headers["x-waf-organization"]).toBe("11111111-1111-4111-8111-111111111111");
});

test("other paths do not reach the control plane", async ({ request }) => {
  const before = seen.length;
  for (const path of ["/internal/v1/actions", "/agent/v1/commands/sync", "/apix/v1/x", "/metrics"]) {
    const response = await request.get(path, { maxRedirects: 0 });
    expect(response.status(), path).toBe(404);
  }
  expect(seen.length).toBe(before);
});

test("static assets and the brand mark are served from the same origin", async ({ request }) => {
  const mark = await request.get("/brand/mark.svg");
  expect(mark.status()).toBe(200);
  expect(mark.headers()["content-type"]).toContain("image/svg+xml");
  expect(mark.headers()["content-security-policy"]).toBe("default-src 'none'; frame-ancestors 'none'");
  expect(mark.headers()["x-content-type-options"]).toBe("nosniff");
});

test("a TLS 1.2 connection is refused, TLS 1.3 is accepted", async ({ baseURL }) => {
  const target = new URL(baseURL ?? "");
  const attempt = (version: "TLSv1.2" | "TLSv1.3") =>
    new Promise<string>((resolve) => {
      const socket = connect({
        host: target.hostname,
        port: Number(target.port),
        rejectUnauthorized: false,
        minVersion: version,
        maxVersion: version,
      });
      socket.once("secureConnect", () => {
        const protocol = socket.getProtocol() ?? "";
        socket.destroy();
        resolve(protocol);
      });
      socket.once("error", () => resolve("rejected"));
    });
  expect(await attempt("TLSv1.2")).toBe("rejected");
  expect(await attempt("TLSv1.3")).toBe("TLSv1.3");
});

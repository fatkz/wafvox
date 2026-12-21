import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import { readCsrf, send, writeCsrf } from "./browser.ts";

class Area {
  private readonly values = new Map<string, string>();
  getItem(key: string): string | null {
    return this.values.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    this.values.set(key, value);
  }
  removeItem(key: string): void {
    this.values.delete(key);
  }
}

interface Tab {
  sessionStorage: Area;
  localStorage: Area;
}

const scope = globalThis as unknown as { window?: Tab; fetch: typeof fetch };
const realFetch = scope.fetch;

function tab(shared: Area): Tab {
  const opened = { sessionStorage: new Area(), localStorage: shared };
  scope.window = opened;
  return opened;
}

function rejected(): Response {
  return new Response(JSON.stringify({ code: "CSRF_REJECTED", request_id: "req_1" }), {
    status: 403,
    headers: { "Content-Type": "application/json" },
  });
}

function token(init: RequestInit | undefined): string | null {
  return new Headers(init?.headers).get("X-CSRF-Token");
}

afterEach(() => {
  writeCsrf(null);
  delete scope.window;
  scope.fetch = realFetch;
});

test("a tab opened after sign-in uses the token of the browser session", () => {
  const shared = new Area();
  const first = tab(shared);
  writeCsrf("csrf_first");
  assert.equal(first.sessionStorage.getItem("waf.csrf"), "csrf_first");

  const second = tab(shared);
  writeCsrf(null);
  shared.setItem("waf.csrf", "csrf_first");
  assert.equal(second.sessionStorage.getItem("waf.csrf"), null);
  assert.equal(readCsrf(), "csrf_first");
});

test("sign-out removes the token for every tab", () => {
  const shared = new Area();
  const opened = tab(shared);
  writeCsrf("csrf_first");
  writeCsrf(null);
  assert.equal(opened.sessionStorage.getItem("waf.csrf"), null);
  assert.equal(shared.getItem("waf.csrf"), null);
  assert.equal(readCsrf(), null);
});

test("a tab with an outdated token takes the newer one and sends the change again", async () => {
  const shared = new Area();
  const opened = tab(shared);
  writeCsrf("csrf_old");
  shared.setItem("waf.csrf", "csrf_new");
  const seen: (string | null)[] = [];
  scope.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    const sent = token(init);
    seen.push(sent);
    return sent === "csrf_new" ? new Response("{}", { status: 200 }) : rejected();
  }) as typeof fetch;

  const answer = await send("/api/v1/auth/logout", {
    method: "POST",
    headers: { "X-CSRF-Token": "csrf_old", Accept: "application/json" },
    body: "{}",
  });

  assert.equal(answer.status, 200);
  assert.deepEqual(seen, ["csrf_old", "csrf_new"]);
  assert.equal(opened.sessionStorage.getItem("waf.csrf"), "csrf_new");
  assert.equal(readCsrf(), "csrf_new");
});

test("a rejected token is not sent twice when the browser has no newer one", async () => {
  const shared = new Area();
  tab(shared);
  writeCsrf("csrf_old");
  let calls = 0;
  scope.fetch = (async () => {
    calls += 1;
    return rejected();
  }) as typeof fetch;

  const answer = await send("/api/v1/auth/logout", {
    method: "POST",
    headers: { "X-CSRF-Token": "csrf_old" },
  });

  assert.equal(answer.status, 403);
  assert.equal(calls, 1);
  assert.equal((await answer.json()).code, "CSRF_REJECTED");
});

test("another refusal is passed on untouched", async () => {
  const shared = new Area();
  tab(shared);
  writeCsrf("csrf_old");
  shared.setItem("waf.csrf", "csrf_new");
  let calls = 0;
  scope.fetch = (async () => {
    calls += 1;
    return new Response(JSON.stringify({ code: "FORBIDDEN" }), { status: 403 });
  }) as typeof fetch;

  const answer = await send("/api/v1/orgs/x/sites", {
    method: "POST",
    headers: { "X-CSRF-Token": "csrf_old" },
  });

  assert.equal(answer.status, 403);
  assert.equal(calls, 1);
  assert.equal(readCsrf(), "csrf_old");
});

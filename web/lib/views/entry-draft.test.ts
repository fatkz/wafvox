import assert from "node:assert/strict";
import { test } from "node:test";
import type { EntryDraftView, EntrySettings, EntryStreamPath } from "../api/entry.ts";
import {
  ENTRY_LIMITS,
  addStreamRow,
  agentAddress,
  checkTone,
  diffRows,
  diffSize,
  editStreamRow,
  entryField,
  entryFields,
  entryForm,
  entryRequest,
  filePath,
  removeStreamRow,
  streamPathFault,
  streamRowFaults,
  trustedProxy,
} from "./entry-draft.ts";

const AGENT = "44444444-4444-4444-8444-444444444441";
const AGENT_2 = "44444444-4444-4444-8444-444444444442";

function settings(over: Partial<EntrySettings> = {}): EntrySettings {
  return {
    listen_address: "",
    listen_port: 443,
    agents: [{ agent_id: AGENT, address: "" }],
    agent_server_name: "agent",
    certificate_file: "/etc/waf/entry/tls.crt",
    certificate_key_file: "/etc/waf/entry/tls.key",
    agent_ca_file: "/etc/waf/entry/agents-ca.crt",
    client_certificate_file: "/etc/waf/entry/client.crt",
    client_certificate_key_file: "/etc/waf/entry/client.key",
    body_limit_bytes: 1048576,
    connect_timeout_seconds: 1,
    read_timeout_seconds: 30,
    trusted_proxies: [],
    stream_paths: [],
    stream_timeout_seconds: 3600,
    ...over,
  };
}

function view(over: Partial<EntryDraftView> = {}): EntryDraftView {
  return {
    site_id: "33333333-3333-4333-8333-333333333333",
    hostname: "shop.example.com",
    profile: "nginx",
    verified: true,
    kind: "nginx",
    kinds: ["nginx", "apache"],
    agents: [
      { id: AGENT, name: "edge-1", connected: true },
      { id: AGENT_2, name: "edge-2", connected: false },
    ],
    defaults: settings(),
    current: null,
    previous: null,
    diff: "",
    changed: false,
    checks: [],
    ready: false,
    rollback: [],
    ...over,
  };
}

test("the form starts from the defaults and lists every enrolled agent", () => {
  const form = entryForm(view());
  assert.deepEqual(form.agents, { [AGENT]: "", [AGENT_2]: "" });
  assert.equal(form.listen_port, "443");
  assert.equal(form.trusted_proxies, "");
  assert.equal(form.certificate_file, "/etc/waf/entry/tls.crt");
});

test("the form starts from the stored version and drops agents that left the site", () => {
  const stored = settings({
    agents: [
      { agent_id: AGENT_2, address: "10.0.0.2:8444" },
      { agent_id: "44444444-4444-4444-8444-444444444449", address: "gone:8444" },
    ],
    trusted_proxies: ["10.0.0.0/8", "192.0.2.7/32"],
    listen_port: 8443,
  });
  const current = { version: 3, created_at: "", digest: "", file_name: "x", content: "x", settings: stored };
  const form = entryForm(view({ current }));
  assert.deepEqual(form.agents, { [AGENT]: "", [AGENT_2]: "10.0.0.2:8444" });
  assert.equal(form.trusted_proxies, "10.0.0.0/8\n192.0.2.7/32");
  assert.equal(form.listen_port, "8443");
});

test("a filled form becomes the request the server expects", () => {
  const form = entryForm(view());
  form.agents[AGENT] = " agent:8444 ";
  form.trusted_proxies = "172.31.250.0/24\n 2001:db8::/32 ,192.0.2.1";
  form.listen_address = "192.0.2.10";
  const result = entryRequest("nginx", form, view().agents);
  assert.equal(result.ok, true);
  assert.deepEqual(result.ok && result.body, {
    kind: "nginx",
    settings: settings({
      listen_address: "192.0.2.10",
      agents: [{ agent_id: AGENT, address: "agent:8444" }],
      trusted_proxies: ["172.31.250.0/24", "2001:db8::/32", "192.0.2.1"],
    }),
  });
});

test("apache requests carry neither the agent certificate name nor a separate client key", () => {
  const form = entryForm(view());
  form.agents[AGENT_2] = "[2001:db8::7]:8444";
  form.client_certificate_key_file = "";
  form.agent_server_name = "";
  const result = entryRequest("apache", form, view().agents);
  assert.equal(result.ok, true);
  if (result.ok) {
    assert.equal(result.body.settings.agent_server_name, "");
    assert.equal(result.body.settings.client_certificate_key_file, "");
    assert.deepEqual(result.body.settings.agents, [{ agent_id: AGENT_2, address: "[2001:db8::7]:8444" }]);
  }
  assert.deepEqual(entryFields("apache").includes("client_certificate_key_file"), false);
  assert.deepEqual(entryFields("nginx").includes("client_certificate_key_file"), true);
  assert.deepEqual(entryRequest("nginx", form, view().agents), {
    ok: false,
    problems: { agent_server_name: true, client_certificate_key_file: true },
  });
});

test("every hostile or out-of-range value is marked on its own field", () => {
  const form = entryForm(view());
  form.agents[AGENT] = "agent:8444; server 203.0.113.9:80";
  form.listen_address = "0.0.0.0 default_server";
  form.listen_port = "70000";
  form.agent_server_name = "agent; proxy_ssl_verify off";
  form.certificate_file = "/etc/tls.crt; include /etc/passwd";
  form.certificate_key_file = "../tls.key";
  form.agent_ca_file = "/etc/${SECRET}";
  form.client_certificate_file = "/etc/a b";
  form.client_certificate_key_file = "/etc/key\ninclude /etc/x";
  form.body_limit_bytes = "12";
  form.connect_timeout_seconds = "0";
  form.read_timeout_seconds = "1e3";
  form.trusted_proxies = "0.0.0.0/0";
  const result = entryRequest("nginx", form, view().agents);
  assert.equal(result.ok, false);
  assert.deepEqual(Object.keys(result.ok ? {} : result.problems).sort(), [
    "agent_ca_file",
    "agent_server_name",
    "agents",
    "body_limit_bytes",
    "certificate_file",
    "certificate_key_file",
    "client_certificate_file",
    "client_certificate_key_file",
    "connect_timeout_seconds",
    "listen_address",
    "listen_port",
    "read_timeout_seconds",
    "trusted_proxies",
  ]);
});

test("an agent list needs one address and no address twice", () => {
  const form = entryForm(view());
  assert.deepEqual(entryRequest("apache", form, view().agents), { ok: false, problems: { agents: true } });
  form.agents[AGENT] = "agent:8444";
  form.agents[AGENT_2] = "agent:8444";
  assert.deepEqual(entryRequest("apache", form, view().agents), { ok: false, problems: { agents: true } });
});

test("address, path and proxy rules", () => {
  for (const good of ["agent:8444", "edge-1.internal.example:1", "10.0.0.1:65535", "[2001:db8::1]:8444"]) {
    assert.equal(agentAddress(good), true, good);
  }
  for (const bad of [
    "agent",
    "agent:0",
    "agent:65536",
    "Agent:8444",
    "-agent:8444",
    "2001:db8::1:8444",
    "[agent]:8444",
    "0.0.0.0:8444",
    "https://agent:8444",
    "agent:8444/x",
    "agent :8444",
    "10.0.0:8444",
  ]) {
    assert.equal(agentAddress(bad), false, bad);
  }
  for (const good of ["/etc/tls.crt", "/run/secrets/waf/front/tls.crt", "/a"]) {
    assert.equal(filePath(good), true, good);
  }
  for (const bad of [
    "",
    "/",
    "tls.crt",
    "/etc/",
    "/etc//a",
    "/etc/../a",
    "/etc/./a",
    "/etc/a b",
    "/etc/a;b",
    "/etc/\u00e4",
  ]) {
    assert.equal(filePath(bad), false, bad);
  }
  for (const good of ["10.0.0.0/8", "192.0.2.1", "2001:db8::/32", "2001:db8::1"]) {
    assert.equal(trustedProxy(good), true, good);
  }
  for (const bad of [
    "0.0.0.0/0",
    "10.0.0.0/0",
    "10.0.0.0/33",
    "all",
    "10.0.0.0/8/8",
    "::/0",
    "10.0.0.0/08",
  ]) {
    assert.equal(trustedProxy(bad), false, bad);
  }
});

test("server field names map back to the form, unknown names do not", () => {
  assert.equal(entryField("certificate_file"), "certificate_file");
  assert.equal(entryField("settings"), null);
  assert.equal(entryField("__proto__"), null);
});

test("the unified diff is split into rows that keep their meaning", () => {
  const rows = diffRows(
    "--- version 1\n+++ version 2\n@@ -1,3 +1,3 @@\n server {\n-  listen 443 ssl;\n+  listen 8443 ssl;\n   http2 on;\n",
  );
  assert.deepEqual(
    rows.map((row) => row.kind),
    ["header", "header", "hunk", "context", "remove", "add", "context"],
  );
  assert.equal(rows[4]?.text, "-  listen 443 ssl;");
  assert.deepEqual(diffSize(rows), { added: 1, removed: 1 });
  assert.deepEqual(diffRows(""), []);
});

test("check states have one tone each", () => {
  assert.equal(checkTone("pass"), "allow");
  assert.equal(checkTone("fail"), "block");
  assert.equal(checkTone("manual"), "info");
});

test("the form starts with the stream paths and the stream timeout of the defaults", () => {
  const plain = entryForm(view());
  assert.deepEqual(plain.stream_paths, []);
  assert.equal(plain.stream_timeout_seconds, "3600");
  const defaults = settings({
    stream_paths: [
      { path: "/ws/", kind: "websocket", match: "prefix" },
      { path: "/events", kind: "sse", match: "exact" },
    ],
  });
  const form = entryForm(view({ defaults }));
  assert.deepEqual(form.stream_paths, defaults.stream_paths);
  assert.notEqual(form.stream_paths, defaults.stream_paths);
  const stored = settings({ stream_paths: [], stream_timeout_seconds: 900 });
  const current = { version: 2, created_at: "", digest: "", file_name: "x", content: "x", settings: stored };
  const later = entryForm(view({ defaults, current }));
  assert.deepEqual(later.stream_paths, []);
  assert.equal(later.stream_timeout_seconds, "900");
});

test("stream rows are added, edited and removed without touching the others", () => {
  const start: EntryStreamPath[] = [{ path: "/ws/", kind: "websocket", match: "prefix" }];
  const added = addStreamRow(start);
  assert.deepEqual(added, [...start, { path: "", kind: "websocket", match: "prefix" }]);
  assert.equal(start.length, 1);
  const edited = editStreamRow(added, 1, { path: "/events", kind: "sse", match: "exact" });
  assert.deepEqual(edited[1], { path: "/events", kind: "sse", match: "exact" });
  assert.equal(edited[0], added[0]);
  assert.deepEqual(editStreamRow(edited, 0, { kind: "sse" })[0], {
    path: "/ws/",
    kind: "sse",
    match: "prefix",
  });
  assert.deepEqual(removeStreamRow(edited, 0), [{ path: "/events", kind: "sse", match: "exact" }]);
  assert.deepEqual(removeStreamRow(edited, 5), edited);
  let full = start;
  for (let index = 0; index < 40; index += 1) {
    full = addStreamRow(full);
  }
  assert.equal(full.length, ENTRY_LIMITS.streams);
  assert.equal(ENTRY_LIMITS.streams, 32);
});

test("stream path rules follow the server", () => {
  for (const [path, match] of [
    ["/ws/", "prefix"],
    ["/socket.io/", "prefix"],
    ["/events", "exact"],
    ["/api/v1/events/", "exact"],
    ["/~user/feed_1-a", "exact"],
    ["/" + "a".repeat(127), "exact"],
  ] as const) {
    assert.equal(streamPathFault(path, match), null, path);
  }
  for (const path of [
    "",
    "/",
    "ws/",
    "/a/../b",
    "/a/..",
    "/a/./b",
    "/a//b",
    "/ws/ {} location /",
    "/ws/;proxy_pass http://203.0.113.9;",
    "/ws/\n  proxy_ssl_verify off",
    "/ws/{room}",
    '/ev"ents',
    "/ev'ents",
    "/ev$ents",
    "/ev%2Fents",
    "/ev\\ents",
    "/ev#ents",
    "/ev*",
    "/ev?x=1",
    "/\u00e9vents",
    "/" + "a".repeat(128),
  ]) {
    assert.equal(streamPathFault(path, "exact"), "path", path);
  }
  assert.equal(streamPathFault("/ws", "prefix"), "prefix");
  assert.equal(streamPathFault("/ws", "exact"), null);
  assert.deepEqual(
    streamRowFaults([
      { path: " /ws/ ", kind: "websocket", match: "prefix" },
      { path: "/events", kind: "sse", match: "exact" },
      { path: "/ws/", kind: "sse", match: "exact" },
      { path: "/live", kind: "sse", match: "prefix" },
      { path: "/a b", kind: "sse", match: "exact" },
      { path: "", kind: "sse", match: "exact" },
    ]),
    [null, null, "duplicate", "prefix", "path", "path"],
  );
});

test("stream paths and the stream timeout become part of the request", () => {
  const form = entryForm(view());
  form.agents[AGENT] = "agent:8444";
  form.stream_paths = [
    { path: " /ws/ ", kind: "websocket", match: "prefix" },
    { path: "/events", kind: "sse", match: "exact" },
  ];
  form.stream_timeout_seconds = " 1800 ";
  const result = entryRequest("apache", form, view().agents);
  assert.equal(result.ok, true);
  if (result.ok) {
    assert.deepEqual(result.body.settings.stream_paths, [
      { path: "/ws/", kind: "websocket", match: "prefix" },
      { path: "/events", kind: "sse", match: "exact" },
    ]);
    assert.equal(result.body.settings.stream_timeout_seconds, 1800);
  }
  for (const rows of [
    [{ path: "/ws/ { proxy_ssl_verify off; }", kind: "websocket", match: "prefix" }],
    [{ path: "/ws", kind: "websocket", match: "prefix" }],
    [
      { path: "/events", kind: "sse", match: "exact" },
      { path: "/events", kind: "websocket", match: "exact" },
    ],
    [{ path: "", kind: "sse", match: "exact" }],
    Array.from({ length: 33 }, (_, index) => ({ path: `/s${index}`, kind: "sse", match: "exact" })),
  ] as EntryStreamPath[][]) {
    form.stream_paths = rows;
    assert.deepEqual(entryRequest("apache", form, view().agents), {
      ok: false,
      problems: { stream_paths: true },
    });
  }
  form.stream_paths = [];
  for (const value of ["", "0", "9", "86401", "1e3", "-5"]) {
    form.stream_timeout_seconds = value;
    assert.deepEqual(entryRequest("apache", form, view().agents), {
      ok: false,
      problems: { stream_timeout_seconds: true },
    });
  }
  assert.equal(entryField("stream_paths"), "stream_paths");
  assert.equal(entryField("stream_timeout_seconds"), "stream_timeout_seconds");
});

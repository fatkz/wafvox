import assert from "node:assert/strict";
import { test } from "node:test";
import type { Membership } from "../api/types.ts";
import {
  ENTRY_ADDRESSES,
  ONBOARDING,
  OVERVIEW,
  confirmCommand,
  entryFileCommands,
  firstRunNeeded,
  guideSteps,
  identifier,
  landingAfterSetup,
  landingAfterSignIn,
  loopbackOrigin,
  onboardingSteps,
  placed,
  publishFirst,
  publishedMode,
  originKind,
  placementEntry,
  reloadCommands,
  startCommands,
  suggestedAgents,
  switchLearning,
} from "./first-run.ts";
import type { FirstRunSource } from "./first-run.ts";

const OWNER: Membership = { organization_id: "org-a", slug: "a", name: "A", role: "owner" };
const READER: Membership = { organization_id: "org-b", slug: "b", name: "B", role: "read_only" };

function source(over: Partial<FirstRunSource> & { calls?: string[] } = {}): FirstRunSource {
  const calls = over.calls ?? [];
  return {
    status: async () => {
      calls.push("status");
      return { needed: false, demo: false };
    },
    memberships: async () => {
      calls.push("memberships");
      return [OWNER];
    },
    sites: async (org) => {
      calls.push(`sites:${org}`);
      return 0;
    },
    remembered: () => "",
    ...over,
  };
}

test("an owner of an organisation without a site in a real installation is on the first run", async () => {
  const calls: string[] = [];
  assert.equal(await firstRunNeeded(source({ calls })), true);
  assert.deepEqual(calls, ["status", "memberships", "sites:org-a"]);
});

test("a demo installation never starts the first run and is not asked for sites", async () => {
  const calls: string[] = [];
  const demo = source({ calls, status: async () => ({ needed: false, demo: true }) });
  assert.equal(await firstRunNeeded(demo), false);
  assert.deepEqual(calls, []);
  assert.equal(await landingAfterSetup(demo), OVERVIEW);
  assert.equal(await landingAfterSignIn("/panel", demo), "/panel");
});

test("a control plane that does not report the demo setting keeps today's landing", async () => {
  const calls: string[] = [];
  assert.equal(await firstRunNeeded(source({ calls, status: async () => ({ needed: false }) })), false);
  assert.deepEqual(calls, []);
});

test("an organisation that has a site, a role that cannot create one and no membership keep today's landing", async () => {
  assert.equal(await firstRunNeeded(source({ sites: async () => 2 })), false);
  assert.equal(await firstRunNeeded(source({ memberships: async () => [READER] })), false);
  assert.equal(await firstRunNeeded(source({ memberships: async () => [] })), false);
});

test("the organisation chosen earlier in this browser decides, as in the workspace", async () => {
  const asked: string[] = [];
  const second: Membership = { ...OWNER, organization_id: "org-c" };
  const chosen = source({
    memberships: async () => [OWNER, second],
    remembered: () => "org-c",
    sites: async (org) => {
      asked.push(org);
      return org === "org-c" ? 1 : 0;
    },
  });
  assert.equal(await firstRunNeeded(chosen), false);
  assert.deepEqual(asked, ["org-c"]);
  assert.equal(await firstRunNeeded({ ...chosen, remembered: () => "gone" }), true);
});

test("after the setup the first run opens the site steps, otherwise the overview", async () => {
  assert.equal(await landingAfterSetup(source()), ONBOARDING);
  assert.equal(await landingAfterSetup(source({ sites: async () => 1 })), OVERVIEW);
});

test("after sign-in only the default destination is replaced", async () => {
  assert.equal(await landingAfterSignIn("/panel", source()), ONBOARDING);
  assert.equal(await landingAfterSignIn("/panel", source({ sites: async () => 1 })), OVERVIEW);
  const calls: string[] = [];
  for (const next of ["/app/events?action=block", "/app", "/panel/restrictions", "/platform", ONBOARDING]) {
    assert.equal(await landingAfterSignIn(next, source({ calls })), next);
  }
  assert.deepEqual(calls, [], "an explicit destination must not cost a request");
});

test("a failing request never blocks the way into the panel", async () => {
  const broken = source({
    sites: async () => {
      throw new Error("offline");
    },
  });
  assert.equal(await firstRunNeeded(broken), false);
  assert.equal(await landingAfterSignIn("/panel", broken), OVERVIEW);
  assert.equal(await landingAfterSetup(broken), OVERVIEW);
  const refused = source({
    status: async () => {
      throw new Error("offline");
    },
  });
  assert.equal(await landingAfterSetup(refused), OVERVIEW);
  assert.equal(await landingAfterSignIn("/panel", refused), "/panel");
});

test("the start commands carry the origin of the site and nothing secret", () => {
  assert.equal(
    startCommands({ origin_url: "https://app.internal:8443", origin_server_name: "app.internal" }),
    ["sh scripts/install.sh token", "ORIGIN_URL=https://app.internal:8443 make install-agent"].join("\n"),
  );
  assert.equal(
    startCommands({ origin_url: "https://10.0.4.7:8443", origin_server_name: "app.internal" }),
    [
      "sh scripts/install.sh token",
      "ORIGIN_URL=https://10.0.4.7:8443 ORIGIN_SERVER_NAME=app.internal make install-agent",
    ].join("\n"),
  );
  assert.equal(
    startCommands({ origin_url: "https://[2001:db8::7]:8443", origin_server_name: "" }),
    ["sh scripts/install.sh token", "ORIGIN_URL=https://[2001:db8::7]:8443 make install-agent"].join("\n"),
  );
  assert.equal(startCommands({ origin_url: "https://app.internal;reboot", origin_server_name: "" }), "");
  assert.equal(startCommands({ origin_url: "https://app.internal", origin_server_name: "a b" }), "");
});

test("the confirmation command carries the host name of the site and nothing that a shell would run", () => {
  assert.equal(confirmCommand("billing.internal"), "make install-confirm HOST=billing.internal");
  assert.equal(confirmCommand("shop.example.org"), "make install-confirm HOST=shop.example.org");
  for (const hostname of [
    "",
    "shop.example.org; reboot",
    "shop example.org",
    "$(id)",
    "shop.example.org\nid",
  ]) {
    assert.equal(confirmCommand(hostname), "", hostname);
  }
});

test("every placement names where traffic enters in the installation profile", () => {
  assert.deepEqual(placementEntry("inline"), { bundled: true, setting: "GATEWAY_PORT", port: 7445 });
  assert.deepEqual(placementEntry("nginx"), { bundled: true, setting: "ENTRY_PORT", port: 7444 });
  assert.deepEqual(placementEntry("apache"), { bundled: false, setting: "", port: 8444 });
  assert.deepEqual(placementEntry("adapter"), { bundled: false, setting: "", port: 8445 });
});

test("a plain http application is started with the explicit choice and never with a server name", () => {
  assert.equal(originKind("http://10.0.4.7:8080"), "plain");
  assert.equal(originKind("https://app.internal"), "tls");
  assert.equal(originKind("ftp://app.internal"), "invalid");
  assert.equal(
    startCommands({ origin_url: "http://10.0.4.7:8080", origin_server_name: "10.0.4.7" }),
    [
      "sh scripts/install.sh token",
      "ORIGIN_TRUST=plain ORIGIN_URL=http://10.0.4.7:8080 make install-agent",
    ].join("\n"),
  );
  assert.equal(
    startCommands({ origin_url: "http://app:8080", origin_server_name: "other.internal" }, "system"),
    ["sh scripts/install.sh token", "ORIGIN_TRUST=plain ORIGIN_URL=http://app:8080 make install-agent"].join(
      "\n",
    ),
  );
});

test("an https application names how its certificate is trusted", () => {
  const site = { origin_url: "https://app.example.org", origin_server_name: "app.example.org" };
  assert.equal(
    startCommands(site, "installation"),
    ["sh scripts/install.sh token", "ORIGIN_URL=https://app.example.org make install-agent"].join("\n"),
  );
  assert.equal(
    startCommands(site, "system"),
    [
      "sh scripts/install.sh token",
      "ORIGIN_TRUST=system ORIGIN_URL=https://app.example.org make install-agent",
    ].join("\n"),
  );
  assert.equal(
    startCommands(site, "ca"),
    [
      "sh scripts/install.sh token",
      "ORIGIN_TRUST=ca ORIGIN_CA_FILE=/path/to/your-ca.pem ORIGIN_URL=https://app.example.org make install-agent",
    ].join("\n"),
  );
});

test("the entry files and the reload commands are those of the chosen server", () => {
  assert.equal(
    entryFileCommands("nginx"),
    [
      "sh scripts/install.sh entry-files nginx",
      "sudo install -d -m 0700 /etc/waf/entry",
      "sudo install -m 0600 ~/waf-entry/nginx/* /etc/waf/entry/",
      "rm -r ~/waf-entry/nginx",
    ].join("\n"),
  );
  assert.match(
    entryFileCommands("apache"),
    /entry-files apache\n[^]*~\/waf-entry\/apache\/\* \/etc\/waf\/entry\/\nrm -r ~\/waf-entry\/apache$/,
  );
  assert.doesNotMatch(entryFileCommands("nginx") + entryFileCommands("apache"), /\.local/);
  assert.equal(reloadCommands("nginx"), "sudo nginx -t\nsudo nginx -s reload");
  assert.equal(reloadCommands("apache"), "sudo httpd -t\nsudo httpd -k graceful");
  assert.deepEqual(ENTRY_ADDRESSES, ["127.0.0.1:7448", "127.0.0.1:7449"]);
});

test("agent addresses are suggested in name order and never over what was entered", () => {
  const agents = [
    { id: "b", name: "agent-2" },
    { id: "a", name: "agent-1" },
    { id: "c", name: "agent-3" },
  ];
  assert.deepEqual(suggestedAgents(agents, { a: "", b: "", c: "" }), {
    a: "127.0.0.1:7448",
    b: "127.0.0.1:7449",
    c: "",
  });
  assert.deepEqual(suggestedAgents(agents, { a: "", b: "10.0.0.5:8444", c: "" }), {
    a: "",
    b: "10.0.0.5:8444",
    c: "",
  });
});

test("every placement has its own steps and ends with analysing and the live check", () => {
  assert.deepEqual(guideSteps("inline"), ["mode", "token", "agents", "clients", "observe", "check"]);
  assert.deepEqual(guideSteps("nginx"), [
    "mode",
    "token",
    "agents",
    "files",
    "config",
    "reload",
    "observe",
    "check",
  ]);
  assert.deepEqual(guideSteps("apache"), guideSteps("nginx"));
  assert.deepEqual(guideSteps("adapter"), ["mode", "token", "agents", "adapter", "observe", "check"]);
});

test("learning is saved in the draft and published through build, test and rollout", async () => {
  const calls: string[] = [];
  const steps = {
    draft: async (site: string) => {
      calls.push(`draft ${site}`);
      return { revision: 4 };
    },
    learning: async (site: string, revision: number, learning: boolean) => {
      calls.push(`learning ${site} ${revision} ${learning}`);
    },
    build: async (site: string, note: string) => {
      calls.push(`build ${site} ${note}`);
      return { id: "v9" };
    },
    test: async (site: string, version: string) => {
      calls.push(`test ${site} ${version}`);
    },
    rollout: async (site: string, version: string, step: "full") => {
      calls.push(`rollout ${site} ${version} ${step}`);
    },
  };
  assert.deepEqual(await switchLearning(steps, "s1", true, "learning on"), {
    saved: true,
    published: true,
    problem: undefined,
  });
  assert.deepEqual(calls, [
    "draft s1",
    "learning s1 4 true",
    "build s1 learning on",
    "test s1 v9",
    "rollout s1 v9 full",
  ]);
  const approval = new Error("APPROVAL_REQUIRED");
  const waiting = await switchLearning(
    { ...steps, rollout: async () => Promise.reject(approval) },
    "s1",
    false,
    "learning off",
  );
  assert.deepEqual(waiting, { saved: true, published: false, problem: approval });
  const refused = new Error("PERMISSION_DENIED");
  const denied = await switchLearning(
    { ...steps, learning: async () => Promise.reject(refused) },
    "s1",
    true,
    "learning on",
  );
  assert.deepEqual(denied, { saved: false, published: false, problem: refused });
});

test("a typed name becomes the identifier the control plane accepts", () => {
  assert.equal(identifier("Shop"), "shop");
  assert.equal(identifier("  My Shop  "), "my-shop");
  assert.equal(identifier("Acme_Billing API v2"), "acme-billing-api-v2");
  assert.equal(identifier("billing"), "billing");
  assert.equal(identifier("--Edge--"), "edge");
  assert.equal(identifier("Caf\u00e9 \u00dcr\u00fcn"), "cafe-urun");
  assert.equal(identifier("!!!"), "");
  assert.equal(identifier(""), "");
  const long = identifier("a".repeat(30) + " " + "b".repeat(30));
  assert.equal(long.length, 39);
  assert.match(long, /^[a-z0-9][a-z0-9-]{0,38}$/);
  assert.doesNotMatch(identifier("a".repeat(38) + " b"), /-$/);
});

test("an origin on the loopback address is recognised before it is sent", () => {
  for (const origin of [
    "http://localhost:3000",
    "https://localhost",
    "http://LOCALHOST:8080",
    "http://127.0.0.1:8080",
    "http://127.10.0.9",
    "http://[::1]:8080",
    "http://app.localhost:3000",
  ]) {
    assert.equal(loopbackOrigin(origin), true, origin);
  }
  for (const origin of [
    "http://host.docker.internal:3000",
    "http://10.0.0.5:8080",
    "https://billing.internal:8443",
    "http://localhost.example.org",
    "http://1270.0.0.1",
    "",
    "localhost",
  ]) {
    assert.equal(loopbackOrigin(origin), false, origin);
  }
});

test("the published mode comes from the active version, never from the draft", () => {
  assert.equal(publishedMode(undefined), "none");
  assert.equal(publishedMode([]), "none");
  assert.equal(publishedMode([{ state: "tested", learning: true }]), "none");
  assert.equal(
    publishedMode([
      { state: "built", learning: false },
      { state: "active", learning: true },
      { state: "superseded", learning: false },
    ]),
    "learning",
  );
  assert.equal(publishedMode([{ state: "active", learning: false }]), "protect");
  assert.equal(publishedMode([{ state: "active" }]), "protect");
});

test("a real installation routes traffic before it asks for the connection proof", () => {
  assert.deepEqual(onboardingSteps(false), ["site", "agent", "connection", "endpoint", "sample"]);
  assert.deepEqual(onboardingSteps(true), ["site", "agent", "endpoint", "sample", "connection"]);
});

test("the firewall step of a real installation is done when a request has passed", () => {
  const agent = { connected: true };
  assert.equal(placed(false, [agent], 0), true);
  assert.equal(placed(false, [], 9), false);
  assert.equal(placed(true, [agent], 0), false);
  assert.equal(placed(true, [{ connected: false }], 5), false);
  assert.equal(placed(true, [agent, { connected: false }], 1), true);
  assert.equal(placed(true, undefined, 3), false);
});

test("publishing the first endpoint saves its sample, builds, tests and rolls out in that order", async () => {
  const calls: string[] = [];
  const request = {
    name: "search-get-v1",
    method: "GET",
    path: "/search",
    query: [{ name: "q", value: "example" }],
  };
  const result = await publishFirst(
    {
      putTest: async (site, name, sent, expected) => {
        calls.push(`test ${site} ${name} ${sent.method} ${sent.path} ${expected}`);
      },
      build: async (site, note) => {
        calls.push(`build ${site} ${note}`);
        return { id: "v7" };
      },
      test: async (site, version) => {
        calls.push(`check ${site} ${version}`);
      },
      rollout: async (site, version, step) => {
        calls.push(`rollout ${site} ${version} ${step}`);
      },
    },
    "site-1",
    "search-get-v1",
    request,
    "First endpoint",
  );
  assert.deepEqual(result, { published: true, problem: undefined });
  assert.deepEqual(calls, [
    "test site-1 search-get-v1 GET /search allow",
    "build site-1 First endpoint",
    "check site-1 v7",
    "rollout site-1 v7 full",
  ]);
});

test("a refused step stops the publication and is reported", async () => {
  const calls: string[] = [];
  const refusal = new Error("APPROVAL_REQUIRED");
  const result = await publishFirst(
    {
      putTest: async () => {
        calls.push("test");
      },
      build: async () => {
        calls.push("build");
        return { id: "v1" };
      },
      test: async () => {
        calls.push("check");
      },
      rollout: async () => {
        calls.push("rollout");
        throw refusal;
      },
    },
    "site-1",
    "a",
    { method: "GET", path: "/", query: [] },
    "note",
  );
  assert.equal(result.published, false);
  assert.equal(result.problem, refusal);
  assert.deepEqual(calls, ["test", "build", "check", "rollout"]);
});

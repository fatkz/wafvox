import { expectNoSecrets, runIntegrationFlow } from "../flow";
import { EMAIL, PASSWORD, SITE } from "./backend";
import { expect, test } from "./fixtures";

test("the real-stack flow runs end to end against the mocked backend with role and label selectors", async ({
  page,
  backend,
}) => {
  backend.missingOnce = false;
  backend.liveScopeOk = true;
  backend.allApplicable = true;
  let hooked = 0;
  await runIntegrationFlow(page, {
    email: EMAIL,
    password: PASSWORD,
    siteId: SITE,
    address: "203.0.113.7",
    routeId: "login",
    method: "POST",
    path: "/api/login",
    environment: "",
    connectors: [
      {
        provider: "cloudflare",
        slug: "cf-e2e",
        name: "E2E Cloudflare",
        settings: {
          account_id: "acc-42",
          zone_id: "zone-7",
          list_id: "list-9",
          rule_id: "rule-3",
          token_ref: "agent://secret/cf-token",
        },
      },
      {
        provider: "aws_waf",
        slug: "aws-e2e",
        name: "E2E AWS",
        settings: {
          scope: "REGIONAL",
          region: "eu-central-1",
          ip_set_name: "blocked",
          ip_set_id: "set-1",
          web_acl_id: "acl-1",
          rule_id: "rule-9",
          role_ref: "agent://secret/aws-role",
        },
      },
    ],
    failingSlug: "aws-e2e",
    forbidden: ["cf_live_9f8e7d6c5b4a"],
    waitMs: 20_000,
    beforeApprove: async () => {
      hooked += 1;
      backend.failSlug = "aws-e2e";
    },
  });
  expect(hooked).toBe(1);
  const created = backend.find("POST", /\/management\/v1\/connectors$/).map((call) => call.body);
  expect(created.map((body) => [body?.slug, body?.provider, body?.mode])).toEqual([
    ["cf-e2e", "cloudflare", "live"],
    ["aws-e2e", "aws_waf", "live"],
  ]);
  expect((created[1]?.settings as Record<string, string>).role_ref).toBe("agent://secret/aws-role");
  expect(backend.find("POST", /\/activate$/).map((call) => call.body)).toEqual([
    { version: 1 },
    { version: 1 },
    { version: 1 },
  ]);
  expect(backend.find("POST", /\/restrictions\/preview$/)[0]?.body?.connector_ids).toHaveLength(2);
  expect(backend.find("POST", /\/revoke$/)).toHaveLength(1);
});

test("the flow check catches an unexpected vault reference, a credential shape and an unmasked header", async ({
  page,
  backend,
}) => {
  await backend.signIn();
  backend.seedRestriction("partial");
  await page.goto("/panel/restrictions");
  await expect(page.getByRole("link", { name: "203.0.113.7" })).toBeVisible();
  const options = { password: PASSWORD, forbidden: ["cf_live_9f8e7d6c5b4a"] };
  const allowed = new Set(["agent://secret/cf-token"]);
  await expectNoSecrets(page, options, allowed, "clean page");
  const inject = (html: string) =>
    page.evaluate((markup) => {
      document.querySelector("[data-probe]")?.remove();
      const holder = document.createElement("div");
      holder.setAttribute("data-probe", "");
      holder.innerHTML = markup;
      document.querySelector("main")?.append(holder);
    }, html);
  for (const markup of [
    "<p>agent://secret/another-entry</p>",
    "<p>Bearer abcdefghijklmnop</p>",
    "<p>cf_live_9f8e7d6c5b4a</p>",
    `<p>${PASSWORD}</p>`,
    "<dl><dt>Authorization</dt><dd>opaque-value</dd></dl>",
    `<p>${["AKIA", "ABCDEFGHIJKLMNOP"].join("")}</p>`,
  ]) {
    await inject(markup);
    await expect(expectNoSecrets(page, options, allowed, "probe"), markup).rejects.toThrow();
  }
  await inject("<p>agent://secret/cf-token</p><dl><dt>Authorization</dt><dd>Bearer [REDACTED]</dd></dl>");
  await expectNoSecrets(page, options, allowed, "allowed reference and masked header");
});

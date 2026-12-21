import { readFileSync } from "node:fs";
import { PASSWORD } from "./backend";
import { expect, expectAccessible, test as base } from "./fixtures";
import { SCORE_NOTE, THEMES, Workspace, overflow, settled, useTheme } from "./sample";

const turkish = JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;

const test = base.extend<{ workspace: Workspace }>({
  workspace: [
    async ({ context, backend }, provide) => {
      const workspace = new Workspace();
      await workspace.install(context);
      await backend.signIn();
      await provide(workspace);
    },
    { auto: true },
  ],
});

test("the first-install state is obvious: local provider, external calls off, cap 0, nothing leaves", async ({
  page,
}) => {
  await page.goto("/app/ai");
  await settled(page);
  await expect(page.getByTestId("page-title")).toHaveText("AI review");
  const first = page.getByTestId("ai-first-install");
  await expect(first).toContainText("Nothing leaves this installation");
  await expect(first).toContainText("local provider, external calls off, monthly cap 0");
  await expect(page.getByTestId("ai-provider")).toHaveValue("local");
  await expect(page.getByTestId("ai-external-calls")).toHaveAttribute("aria-checked", "false");
  await expect(page.getByTestId("ai-monthly-cap")).toHaveValue("0.00");
  await expect(page.getByTestId("ai-boundary")).toContainText("its retention is your declaration");
  await expect(page.getByTestId("ai-boundary")).toContainText("unverified");
  await expect(page.getByTestId("ai-privacy-note")).toContainText("Not declared yet.");
  const links = {
    "ai-link-console": "https://console.celeris.ai/",
    "ai-link-billing": "https://console.celeris.ai/settings/billing",
    "ai-link-quickstart": "https://docs.celeris.ai/quickstart",
    "ai-link-privacy": "https://celeris.ai/privacy",
  };
  for (const [testId, href] of Object.entries(links)) {
    await expect(page.getByTestId(testId)).toHaveAttribute("href", href);
    await expect(page.getByTestId(testId)).toHaveAttribute("rel", "noopener noreferrer");
  }
  await expectAccessible(page);
});

test("the status never presents an estimate as spending and never shows a key", async ({ page }) => {
  await page.goto("/app/ai");
  await settled(page);
  await expect(page.getByTestId("ai-connection")).toHaveText("Local");
  await expect(page.getByTestId("ai-key")).toHaveText("No");
  await expect(page.getByTestId("ai-spent")).toContainText("Ledger total");
  for (const estimate of ["ai-unreconciled", "ai-reserved"]) {
    await expect(page.getByTestId(estimate)).toContainText("Estimate, not measured spending");
  }
  await expect(page.getByTestId("ai-cap")).toContainText("0.00");
  await expect(page.getByRole("main").locator("input[type='password']")).toHaveCount(0);
  await expect(page.getByRole("table", { name: "Review queue" })).toContainText("[EMAIL]");
  await expect(page.locator("[data-testid^='no-source-']")).toHaveCount(0);
  await expect(page.getByTestId("quality-note")).toBeVisible();
});

test("turning external calls on needs the acknowledgement and refusals are shown inline", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/ai");
  await settled(page);
  await expect(page.getByTestId("ai-acknowledge")).toHaveCount(0);
  await page.getByTestId("ai-external-calls").click();
  await expect(page.getByTestId("ai-acknowledge")).toBeVisible();
  await expect(page.getByTestId("ai-save")).toBeDisabled();
  await page.getByTestId("ai-acknowledge").check();
  await page.getByTestId("ai-provider").selectOption("celeris");
  await page.getByTestId("ai-monthly-cap").fill("25.00");

  for (const [code, message] of [
    ["PROVIDER_KEY_MISSING", "No provider key installed or stored"],
    ["PRIVACY_CONFIRMATION_REQUIRED", "Declare the provider's retention setting"],
    ["MONTHLY_CAP_REQUIRED", "Set a monthly cap above 0"],
  ] as const) {
    workspace.settingsRefusal = code;
    await page.getByTestId("ai-save").click();
    await expect(page.getByTestId("ai-settings-error")).toHaveAttribute("data-code", code);
    await expect(page.getByTestId("ai-settings-error")).toContainText(message);
  }

  workspace.settingsRefusal = "";
  await page.getByTestId("ai-save").click();
  await expect(page.getByTestId("toast")).toContainText("Settings saved.");
  const saved = workspace.find("PUT", /^ai\/settings$/).at(-1)?.body;
  expect(saved?.provider).toBe("celeris");
  expect(saved?.external_calls).toBe(true);
  expect(saved?.acknowledgement).toBe("external-calls-accepted");
  expect(saved?.monthly_cap).toBe("25.00");
  expect(saved?.limits).toEqual({
    timeout_seconds: 10,
    calls_per_minute: 30,
    intake_per_minute: 120,
    queue: 1000,
  });
  await expect(page.getByTestId("ai-first-install")).toHaveCount(0);
  await expect(page.getByTestId("ai-external-calls")).toHaveAttribute("aria-checked", "true");
});

test("the provider test sends the synthetic sample and shows its outcome", async ({ page, workspace }) => {
  await page.goto("/app/ai");
  await settled(page);
  await page.getByTestId("ai-test").click();
  await expect(page.getByTestId("ai-test-outcome")).toHaveText("reviewed");
  expect(workspace.find("POST", /^ai\/test$/)).toHaveLength(1);
});

test("a role without the right sees the settings read only and a refused read as not allowed", async ({
  page,
  backend,
  workspace,
}) => {
  const membership = backend.memberships[0];
  if (membership) {
    membership.role = "security_analyst";
  }
  await page.goto("/app/ai");
  await settled(page);
  await expect(page.getByTestId("ai-read-only")).toBeVisible();
  await expect(page.getByTestId("ai-provider")).toBeDisabled();
  await expect(page.getByTestId("ai-save")).toHaveCount(0);
  await expect(page.getByTestId("ai-test")).toHaveCount(0);

  workspace.forbidden = /^ai[/]/;
  await page.goto("/app/ai/recommendations");
  await settled(page);
  await expect(page.getByTestId("forbidden")).toContainText("Not allowed for your role");
  await expectAccessible(page);
});

test("the recommendation list filters by state in the URL and has an empty state", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/ai/recommendations");
  await settled(page);
  await expect(page.getByTestId("recs-score-note")).toContainText("not an attack probability");
  await expect(page.getByTestId("rec-open")).toHaveText([
    "Overly strict rule?",
    "Contradicting field values",
  ]);
  await page.getByTestId("recs-state").selectOption("approved");
  await expect(page).toHaveURL(/state=approved$/);
  await expect(page.getByTestId("recs-empty")).toContainText("No recommendation");
  expect(workspace.find("GET", /^ai\/recommendations$/).at(-1)?.query).toContain("state=approved");
});

for (const theme of THEMES) {
  test(`the recommendation detail in the ${theme} theme shows evaluation, examples and the policy difference`, async ({
    page,
    context,
    baseURL,
  }) => {
    await useTheme(context, baseURL, theme);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/app/ai/recommendations");
    await settled(page);
    await page.getByTestId("rec-open").first().click();
    const drawer = page.getByRole("dialog", { name: "Overly strict rule?" });
    await expect(drawer).toBeVisible();
    await expect(page).toHaveURL(/rec=rec_sample_1$/);
    const note = drawer.getByTestId("rec-score-note");
    await expect(note).toContainText(
      "It is not an attack probability and it is not a calibrated confidence.",
    );
    await expect(note).toContainText(`Review service note: ${SCORE_NOTE}`);
    await expect(drawer.getByTestId("rec-model")).toHaveText("sample-model 2026-12");
    await expect(drawer.getByTestId("rec-reviews")).toHaveText("36 of 40 agree");
    await expect(drawer.getByTestId("rec-examples").getByRole("listitem")).toHaveCount(1);
    await expect(drawer.getByTestId("rec-examples")).toContainText("[EMAIL]");
    await expect(drawer.getByTestId("rec-before")).toHaveText("max_length: 100");
    await expect(drawer.getByTestId("rec-after")).toHaveText("max_length: 160");
    await expect(drawer.getByTestId("rec-draft-only")).toContainText("Approving only edits the draft");
    await expect(drawer.getByTestId("rec-draft-only")).toContainText(
      "publishing a version stay separate steps",
    );
    expect(await overflow(page)).toBeLessThanOrEqual(1);
    await expectAccessible(page);
  });
}

test("approving asks for confirmation, edits the draft only and points to the separate publishing step", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/ai/recommendations?rec=rec_sample_1");
  await settled(page);
  const drawer = page.getByRole("dialog", { name: "Overly strict rule?" });
  await drawer.getByTestId("rec-approve").click();
  const confirm = page.getByRole("dialog", { name: "Apply change to the draft?" });
  await expect(confirm).toContainText("Nothing is published");
  expect(workspace.find("POST", /\/approve$/)).toHaveLength(0);
  await confirm.getByRole("button", { name: "Cancel" }).click();
  await expect(confirm).toBeHidden();
  expect(workspace.find("POST", /\/approve$/)).toHaveLength(0);

  await drawer.getByTestId("rec-approve").click();
  await confirm.getByTestId("rec-approve-confirm").click();
  await expect(confirm).toBeHidden();
  await expect(drawer.getByTestId("rec-state")).toHaveText("Approved");
  expect(workspace.find("POST", /^ai\/recommendations\/rec_sample_1\/approve$/)).toHaveLength(1);
  expect(workspace.find("POST", /policy\/versions/)).toHaveLength(0);
  await expect(drawer.getByTestId("rec-approve")).toHaveCount(0);
  await drawer.getByTestId("rec-open-versions").click();
  await expect(page).toHaveURL(/\/app\/endpoints\?view=versions$/);
});

test("feedback and dismissal are recorded, and a recommendation without a proposal offers no approval", async ({
  page,
  workspace,
}) => {
  await page.goto("/app/ai/recommendations?rec=rec_sample_2");
  await settled(page);
  const drawer = page.getByRole("dialog", { name: "Contradicting field values" });
  await expect(drawer.getByTestId("rec-no-proposal")).toContainText("No safe automatic change exists");
  await expect(drawer.getByTestId("rec-approve")).toHaveCount(0);
  await drawer.getByTestId("rec-verdict-not_useful").check();
  await drawer.getByTestId("rec-feedback-note").fill("Expected for this route");
  await drawer.getByTestId("rec-feedback-submit").click();
  await expect(drawer.getByTestId("rec-feedback-current")).toContainText("Not useful");
  expect(workspace.find("POST", /\/feedback$/)[0]?.body).toEqual({
    verdict: "not_useful",
    note: "Expected for this route",
  });
  await drawer.getByTestId("rec-dismiss").click();
  const confirm = page.getByRole("dialog", { name: "Dismiss recommendation?" });
  await confirm.getByTestId("rec-dismiss-note").fill("Handled by the team");
  await confirm.getByTestId("rec-dismiss-confirm").click();
  await expect(drawer.getByTestId("rec-state")).toHaveText("Dismissed");
  await expect(drawer.getByTestId("rec-decision")).toContainText("Handled by the team");
  expect(workspace.find("POST", /\/dismiss$/)[0]?.body).toEqual({ note: "Handled by the team" });
});

test("the provider connection is set in the panel and its key is write-only", async ({ page, workspace }) => {
  const first = `sk-${"a".repeat(30)}`;
  const second = `sk-${"b".repeat(30)}`;
  await page.goto("/app/ai");
  await settled(page);
  await expect(page.getByTestId("ai-connection-card")).toContainText("Provider connection");
  await expect(page.getByTestId("ai-connection-source-openai_compatible")).toHaveText("Not set up");
  await expect(page.getByTestId("ai-connection-address-celeris")).toHaveText("https://inference.celeris.ai");
  await expect(page.getByTestId("ai-key-edit-openai_compatible")).toHaveCount(0);

  await page.getByTestId("ai-endpoint-edit").click();
  await expect(page.getByTestId("ai-endpoint-address")).toBeFocused();
  await page.getByTestId("ai-endpoint-address").fill("https://models.example.com/v1");
  await page.getByTestId("ai-endpoint-decision-model").fill("judge-small");
  await page.getByTestId("ai-endpoint-key").fill(first);
  await expect(page.getByTestId("ai-endpoint-key")).toHaveAttribute("type", "password");
  await expect(page.getByTestId("ai-endpoint-key")).toHaveAttribute("autocomplete", "new-password");
  await expect(page.getByTestId("ai-endpoint-key")).toHaveAttribute("data-1p-ignore", "true");
  await expect(page.getByTestId("ai-endpoint-key")).toHaveAttribute("data-lpignore", "true");
  await expect(page.getByTestId("ai-endpoint-key")).toHaveAttribute("data-bwignore", "true");

  workspace.connectionRefusal = { code: "ENDPOINT_TARGET_FORBIDDEN", refusal: "forbidden" };
  await page.getByTestId("ai-endpoint-save").click();
  await expect(page.getByTestId("ai-endpoint-error")).toHaveAttribute(
    "data-code",
    "ENDPOINT_TARGET_FORBIDDEN",
  );
  await expect(page.getByTestId("ai-connection-refusal")).toContainText(
    "Private, internal or unresolvable address refused.",
  );

  workspace.connectionRefusal = null;
  workspace.connectionReauth = true;
  await page.getByTestId("ai-endpoint-save").click();
  await expect(page.getByTestId("reauth-dialog")).toBeVisible();
  await page.getByTestId("reauth-password").fill(PASSWORD);
  await page.getByTestId("reauth-submit").click();
  await expect(page.getByTestId("toast").last()).toContainText("Provider connection saved.");
  await expect(page.getByTestId("ai-connection-dialog")).toBeHidden();
  await expect(page.getByTestId("ai-connection-address-openai_compatible")).toHaveText(
    "https://models.example.com/v1",
  );
  await expect(page.getByTestId("ai-connection-source-openai_compatible")).toHaveText("Set in panel");
  await expect(page.getByTestId("ai-connection-key-openai_compatible")).toContainText("Key stored");
  await expect(page.getByTestId("ai-connection-key-openai_compatible")).toContainText("Last changed");
  const stored = workspace.find("PUT", /^ai\/connections\/openai_compatible$/).at(-1)?.body;
  expect(stored).toEqual({
    address: "https://models.example.com/v1",
    decision_model: "judge-small",
    draft_model: "",
    input_price: "0",
    output_price: "0",
    api_key: first,
  });

  await page.getByTestId("ai-key-edit-openai_compatible").click();
  await expect(page.getByTestId("ai-key-input")).toHaveValue("");
  await expect(page.getByTestId("ai-key-save")).toBeDisabled();
  await page.getByTestId("ai-key-input").fill(second);
  await page.getByTestId("ai-key-save").click();
  await expect(page.getByTestId("ai-connection-dialog")).toBeHidden();
  expect(workspace.find("PUT", /^ai\/connections\/openai_compatible$/).at(-1)?.body).toEqual({
    api_key: second,
  });

  await page.getByTestId("ai-endpoint-edit").click();
  await expect(page.getByTestId("ai-endpoint-address")).toHaveValue("https://models.example.com/v1");
  await expect(page.getByTestId("ai-endpoint-key")).toHaveValue("");
  await page.getByRole("button", { name: "Cancel" }).click();

  const content = await page.content();
  expect(content.includes(first) || content.includes(second)).toBe(false);
  await expect(page.getByRole("main").locator("input[type='password']")).toHaveCount(0);

  await page.getByTestId("ai-key-remove-openai_compatible").click();
  await expect(page.getByTestId("ai-connection-key-openai_compatible")).toHaveText("No key stored");
  expect(workspace.find("DELETE", /^ai\/connections\/openai_compatible\/key$/)).toHaveLength(1);
  await page.getByTestId("ai-endpoint-remove").click();
  await expect(page.getByTestId("ai-connection-source-openai_compatible")).toHaveText("Not set up");
  expect(workspace.find("DELETE", /^ai\/connections\/openai_compatible$/)).toHaveLength(1);

  await expect(page.getByTestId("ai-provider").locator("option")).toHaveText([
    "Local (no external call)",
    "Celeris (external)",
    "OpenAI-compatible endpoint (external)",
  ]);
  await expectAccessible(page);
});

test("a key for the built-in service is entered in the panel and a reader sees the state only", async ({
  page,
  backend,
  workspace,
}) => {
  const key = `ck_${"c".repeat(24)}`;
  await page.goto("/app/ai");
  await settled(page);
  await expect(page.getByTestId("ai-connection-key-celeris")).toHaveText("No key stored");
  await page.getByTestId("ai-key-edit-celeris").click();
  await page.getByTestId("ai-key-input").fill(key);
  await page.getByTestId("ai-key-save").click();
  await expect(page.getByTestId("ai-connection-key-celeris")).toContainText("Key stored");
  expect(workspace.find("PUT", /^ai\/connections\/celeris$/).at(-1)?.body).toEqual({ api_key: key });
  expect((await page.content()).includes(key)).toBe(false);

  const membership = backend.memberships[0];
  if (membership) {
    membership.role = "security_analyst";
  }
  workspace.connections.editable = false;
  await page.goto("/app/ai");
  await settled(page);
  await expect(page.getByTestId("ai-connections-read-only")).toBeVisible();
  await expect(page.getByTestId("ai-connection-key-celeris")).toContainText("Key stored");
  for (const control of ["ai-key-edit-celeris", "ai-key-remove-celeris", "ai-endpoint-edit"]) {
    await expect(page.getByTestId(control)).toHaveCount(0);
  }
  await expectAccessible(page);
});

test("a stored key is put to use in one step after both consents and a cap", async ({ page, workspace }) => {
  await page.goto("/app/ai");
  await settled(page);
  await expect(page.getByTestId("ai-start")).toHaveCount(0);
  await page.getByTestId("ai-key-edit-celeris").click();
  await page.getByTestId("ai-key-input").fill(`ck_${"d".repeat(24)}`);
  await page.getByTestId("ai-key-save").click();
  await expect(page.getByTestId("ai-start")).toBeVisible();
  await expect(page.getByTestId("ai-start-cap")).toHaveValue("1.00");
  await expect(page.getByTestId("ai-start-run")).toBeDisabled();
  await page.getByTestId("ai-start-accept").check();
  await expect(page.getByTestId("ai-start-run")).toBeDisabled();
  await page.getByTestId("ai-start-declare").check();
  await expect(page.getByTestId("ai-start-run")).toBeEnabled();
  await page.getByTestId("ai-start-cap").fill("0");
  await expect(page.getByTestId("ai-start-run")).toBeDisabled();
  await page.getByTestId("ai-start-cap").fill("2.50");
  await expectAccessible(page);
  await page.getByTestId("ai-start-run").click();
  await expect(page.getByTestId("ai-start-result")).toBeVisible();
  expect(workspace.find("PUT", /^ai\/settings$/).at(-1)?.body).toEqual({
    provider: "celeris",
    external_calls: true,
    acknowledgement: "external-calls-accepted",
    privacy_confirmed: true,
    draft_assist: true,
    traffic_review: true,
    monthly_cap: "2.50",
    sampling: {
      enabled: true,
      random_per_million: 10000,
      uncertain_per_million: 1000000,
      per_minute: 30,
      queue: 256,
    },
    limits: { timeout_seconds: 10, calls_per_minute: 30, intake_per_minute: 120, queue: 1000 },
  });
  expect(workspace.find("POST", /^ai\/test$/)).toHaveLength(1);
  await expect(page.getByTestId("ai-provider")).toHaveValue("celeris");
  await expect(page.getByTestId("ai-start")).toHaveCount(0);
});

test("an installation that forbids panel connections says so and offers no way to enter a key", async ({
  page,
  workspace,
}) => {
  workspace.connections.allowed = false;
  workspace.connections.editable = false;
  await page.goto("/app/ai");
  await settled(page);
  await expect(page.getByTestId("ai-connections-forbidden")).toContainText(
    "The operator disabled panel-set provider connections",
  );
  await expect(page.getByTestId("ai-connections-read-only")).toHaveCount(0);
  for (const control of ["ai-key-edit-celeris", "ai-key-remove-celeris", "ai-endpoint-edit"]) {
    await expect(page.getByTestId(control)).toHaveCount(0);
  }
});

test("the AI screens use the Turkish locale file", async ({ page, context, baseURL }) => {
  await context.addCookies([{ name: "waf_lang", value: "tr", url: baseURL ?? "" }]);
  await page.goto("/app/ai");
  await settled(page);
  await expect(page.getByTestId("page-title")).toHaveText(turkish["ai.title"] ?? "");
  await expect(page.getByTestId("ai-first-install")).toContainText(turkish["ai.firstTitle"] ?? "");
  await page.goto("/app/ai/recommendations?rec=rec_sample_1");
  await settled(page);
  await expect(page.getByTestId("rec-score-note")).toContainText(turkish["recs.scoreTitle"] ?? "");
  await expect(page.getByTestId("rec-draft-only")).toContainText(turkish["recs.draftOnlyTitle"] ?? "");
  await expectAccessible(page);
});

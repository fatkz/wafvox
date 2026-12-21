import { readFileSync } from "node:fs";
import type { Page } from "@playwright/test";
import { SETUP_CODE } from "./backend";
import { expect, expectAccessible, test } from "./fixtures";

const turkish = JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;
const ADMIN = { organization: "Northwind Security", name: "Ada Admin", email: "ada@example.com" };
const SECRET = ["first", "administrator", "2026"].join("-");
const EXPIRED = ["set_expired", "first", "administrator", "code"].join("-");

async function current(page: Page, step: string): Promise<void> {
  await expect(page.getByTestId(`setup-step-${step}`)).toHaveAttribute("aria-current", "step");
  await expect(page.getByTestId(`setup-${step}`)).toBeVisible();
}

async function fillAll(page: Page, code: string | null): Promise<void> {
  await current(page, "welcome");
  if (code !== null) {
    await page.getByTestId("setup-code").fill(code);
  }
  await page.getByTestId("setup-next").click();
  await current(page, "organization");
  await page.getByTestId("setup-organization-name").fill(ADMIN.organization);
  await page.getByTestId("setup-next").click();
  await current(page, "admin");
  await page.getByTestId("setup-name").fill(ADMIN.name);
  await page.getByTestId("setup-email").fill(ADMIN.email);
  await page.getByTestId("setup-password").fill(SECRET);
  await page.getByTestId("setup-confirm").fill(SECRET);
  await page.getByTestId("setup-next").click();
  await current(page, "review");
}

test("the sign-in page offers only the setup while no administrator exists", async ({ page, backend }) => {
  backend.setupNeeded = true;
  await page.goto("/login");
  await expect(page.getByTestId("page-title")).toHaveText("Finish setup");
  await expect(page.getByTestId("signin-setup")).toBeVisible();
  for (const id of ["signin-email", "signin-password", "signin-forgot", "signin-signup"]) {
    await expect(page.getByTestId(id)).toHaveCount(0);
  }
  await expectAccessible(page);
  await page.getByTestId("signin-setup").click();
  await expect(page).toHaveURL(/\/setup$/);
  await current(page, "welcome");
});

test("the sign-in page keeps the forgotten password and sign-up links once set up", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByTestId("signin-email")).toBeVisible();
  await expect(page.getByTestId("signin-forgot")).toBeVisible();
  await expect(page.getByTestId("signin-signup")).toBeVisible();
  await expect(page.getByTestId("signin-setup")).toHaveCount(0);
  await expect(page.getByTestId("back-link")).toHaveAttribute("href", "/");
});

test("with sign-up closed no page offers registration and /signup says so", async ({ page, backend }) => {
  backend.signupOpen = false;
  await page.goto("/login");
  await expect(page.getByTestId("signin-email")).toBeVisible();
  await expect(page.getByTestId("signin-forgot")).toBeVisible();
  await expect(page.getByTestId("signin-signup")).toHaveCount(0);
  await expect(page.locator('a[href="/signup"]')).toHaveCount(0);
  for (const path of ["/", "/docs", "/open-source"]) {
    await page.goto(path);
    await expect(page.locator('a[href="/signup"]')).toHaveCount(0);
  }
  await page.goto("/signup");
  await expect(page.getByTestId("page-title")).toHaveText("Sign-up closed");
  await expect(page.getByText("Ask an administrator for an invitation.")).toBeVisible();
  await expect(page.getByTestId("signup-form")).toHaveCount(0);
  await expectAccessible(page);
  await page.getByTestId("signup-login").click();
  await expect(page).toHaveURL(/\/login$/);
  expect(backend.calls.filter((call) => call.path === "/api/v1/auth/signup")).toHaveLength(0);
});

test("the setup steps go back and forth without losing what was entered", async ({ page, backend }) => {
  backend.setupNeeded = true;
  await page.goto("/setup");
  await current(page, "welcome");
  await expect(page.getByTestId("setup-back")).toHaveCount(0);
  await expect(page.getByTestId("setup-code")).toBeVisible();
  await expect(page.getByTestId("setup-welcome")).toContainText("make admin");
  await page.getByTestId("setup-next").click();
  await current(page, "welcome");
  await expect(page.getByTestId("setup-code")).toHaveAttribute("aria-invalid", "true");
  await page.getByTestId("setup-code").fill(SETUP_CODE);
  await page.getByTestId("setup-next").click();
  await current(page, "organization");
  await page.getByTestId("setup-organization-name").fill(ADMIN.organization);
  await page.getByTestId("setup-next").click();
  await current(page, "admin");
  await page.getByTestId("setup-name").fill(ADMIN.name);
  await page.getByTestId("setup-email").fill(ADMIN.email);
  await page.getByTestId("setup-password").fill(SECRET);
  await page.getByTestId("setup-confirm").fill(`${SECRET}x`);
  await page.getByTestId("setup-next").click();
  await current(page, "admin");
  await expect(page.getByTestId("setup-admin")).toContainText("Passwords do not match.");
  await page.getByTestId("setup-back").click();
  await current(page, "organization");
  await expect(page.getByTestId("setup-organization-name")).toHaveValue(ADMIN.organization);
  await page.getByTestId("setup-back").click();
  await current(page, "welcome");
  await expect(page.getByTestId("setup-code")).toHaveValue(SETUP_CODE);
  await page.getByTestId("setup-welcome").getByTestId("lang-tr").click();
  await expect(page.getByTestId("page-title")).toHaveText(turkish["setup.title"] ?? "");
  await page.getByTestId("setup-welcome").getByTestId("lang-en").click();
  await page.getByTestId("setup-next").click();
  await page.getByTestId("setup-next").click();
  await current(page, "admin");
  await expect(page.getByTestId("setup-name")).toHaveValue(ADMIN.name);
  await expect(page.getByTestId("setup-email")).toHaveValue(ADMIN.email);
  await expect(page.getByTestId("setup-password")).toHaveValue(SECRET);
  await expectAccessible(page);
  expect(backend.find("POST", /\/api\/v1\/setup$/)).toHaveLength(0);
});

test("the review shows the general information and nothing about sites or agents", async ({
  page,
  backend,
}) => {
  backend.setupNeeded = true;
  await page.goto("/setup");
  await page.getByTestId("setup-welcome").getByTestId("theme-dark").click();
  await fillAll(page, SETUP_CODE);
  const review = page.getByTestId("setup-review");
  await expect(page.getByTestId("setup-review-organization")).toContainText(ADMIN.organization);
  await expect(page.getByTestId("setup-review-name")).toContainText(ADMIN.name);
  await expect(page.getByTestId("setup-review-email")).toContainText(ADMIN.email);
  await expect(page.getByTestId("setup-review-language")).toContainText("English");
  await expect(page.getByTestId("setup-review-theme")).toContainText("Dark");
  await expect(review).not.toContainText(SECRET);
  await expect(review).not.toContainText(SETUP_CODE);
  await expect(review).not.toContainText(/site|agent|environment|host/i);
  await expect(page.getByTestId("setup-submit")).toHaveText("Complete setup");
  await expectAccessible(page);
});

test("a rejected setup code returns to the first step with a way to get a new one", async ({
  page,
  backend,
}) => {
  backend.setupNeeded = true;
  await page.goto(`/setup?token=${EXPIRED}`);
  await expect(page).toHaveURL(/\/setup$/);
  await current(page, "welcome");
  await expect(page.getByTestId("setup-code")).toHaveCount(0);
  await expect(page.getByTestId("setup-code-link")).toBeVisible();
  await fillAll(page, null);
  await page.getByTestId("setup-submit").click();
  await current(page, "welcome");
  await expect(page.getByTestId("setup-code-invalid")).toContainText("make admin");
  await expect(page.getByTestId("setup-code")).toHaveValue("");
  await page.getByTestId("setup-code").fill(SETUP_CODE);
  await page.getByTestId("setup-next").click();
  await current(page, "organization");
  await expect(page.getByTestId("setup-organization-name")).toHaveValue(ADMIN.organization);
  await page.getByTestId("setup-next").click();
  await page.getByTestId("setup-next").click();
  await current(page, "review");
  await page.getByTestId("setup-submit").click();
  await expect(page).toHaveURL(/\/app\/overview$/);
  const sent = backend.find("POST", /\/api\/v1\/setup$/).map((call) => call.body?.setup_token);
  expect(sent).toEqual([EXPIRED, SETUP_CODE]);
  expect(backend.calls.filter((call) => call.path.includes("set_"))).toEqual([]);
});

test("a completed setup signs the administrator in and opens the overview", async ({ page, backend }) => {
  backend.setupNeeded = true;
  await page.goto(`/setup?token=${SETUP_CODE}`);
  await expect(page).toHaveURL(/\/setup$/);
  await fillAll(page, null);
  await page.getByTestId("setup-submit").click();
  await expect(page).toHaveURL(/\/app\/overview$/);
  expect(await page.evaluate(() => window.sessionStorage.getItem("waf.csrf"))).toBe("csrf_setup");
  const request = backend.find("POST", /\/api\/v1\/setup$/)[0];
  expect(request?.body).toEqual({
    setup_token: SETUP_CODE,
    email: ADMIN.email,
    name: ADMIN.name,
    password: SECRET,
    organization_name: ADMIN.organization,
  });
  await expect(page.getByTestId("user-email")).toBeVisible();
  expect(backend.setupNeeded).toBe(false);
});

test("an installation that is already set up says so and leads to sign-in", async ({ page }) => {
  await page.goto(`/setup?token=${SETUP_CODE}`);
  await expect(page.getByTestId("page-title")).toHaveText("Installation already set up");
  await expect(page.getByTestId("setup-steps")).toHaveCount(0);
  await page.getByTestId("setup-signin").click();
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByTestId("signin-email")).toBeVisible();
});

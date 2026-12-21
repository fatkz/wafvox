import { readFileSync } from "node:fs";
import { EMAIL, PASSWORD, TOTP } from "./backend";
import { FIREWALLS, expect, expectAccessible, test } from "./fixtures";

const turkish = JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;

test("a panel request without a session is redirected to the sign-in page", async ({ page }) => {
  const response = await page.request.get("/panel/restrictions", { maxRedirects: 0 });
  expect(response.status()).toBe(307);
  expect(response.headers().location).toMatch(
    /^(https:\/\/127\.0\.0\.1:\d+)?\/login\?next=%2Fpanel%2Frestrictions$/,
  );
  await page.goto("/panel/restrictions");
  await expect(page).toHaveURL(/\/login\?next=%2Fpanel%2Frestrictions$/);
  await expect(page.getByTestId("page-title")).toHaveText("Sign in");
});

test("the sign-in document carries strict security headers", async ({ page }) => {
  const response = await page.goto("/login");
  const headers = response?.headers() ?? {};
  const csp = headers["content-security-policy"] ?? "";
  const script = csp.split(";").find((part) => part.trim().startsWith("script-src")) ?? "";
  expect(script).toMatch(/'nonce-[A-Za-z0-9+/=]+'/);
  expect(script).not.toContain("unsafe-inline");
  expect(script).not.toContain("unsafe-eval");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(csp).toContain("object-src 'none'");
  expect(csp).toContain("connect-src 'self'");
  expect(headers["x-content-type-options"]).toBe("nosniff");
  expect(headers["referrer-policy"]).toBe("same-origin");
  expect(headers["x-frame-options"]).toBe("DENY");
  expect(headers["strict-transport-security"]).toContain("max-age=");
  expect(headers["x-powered-by"]).toBeUndefined();
  await expect(page.getByTestId("product-name")).toHaveText("Test Shield");
  await expect(page).toHaveTitle("Test Shield");
});

test("a wrong password shows a clear error, a correct sign-in opens the panel, sign-out returns", async ({
  page,
  backend,
}) => {
  await page.goto("/login?next=%2Fpanel%2Frestrictions");
  await expectAccessible(page);
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Password").fill("wrong-password");
  await page.getByTestId("signin-submit").click();
  await expect(page.getByTestId("signin-error")).toContainText("Wrong email or password.");
  await expect(page.getByTestId("signin-error")).toHaveAttribute("data-code", "CREDENTIALS_INVALID");
  await expect(page.getByTestId("signin-error")).toContainText("req-mock-1");

  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByTestId("signin-submit").click();
  await expect(page).toHaveURL(/\/panel\/restrictions$/);
  await expect(page.getByTestId("user-email")).toHaveText(EMAIL);
  await expect(page.getByTestId("user-role")).toHaveText("Owner");
  await expect(page.getByTestId("org-switcher")).toHaveValue(backend.memberships[0]?.organization_id ?? "");
  const login = backend.find("POST", /auth\/login$/)[0];
  expect(login?.headers["x-csrf-token"]).toBeUndefined();

  await page.getByTestId("sign-out").click();
  await expect(page).toHaveURL(/\/login$/);
  const logout = backend.find("POST", /auth\/logout$/)[0];
  expect(logout?.headers["x-csrf-token"]).toBe("csrf_login");
  expect(await page.evaluate(() => window.sessionStorage.getItem("waf.csrf"))).toBeNull();
  await page.goto(FIREWALLS);
  await expect(page).toHaveURL(/\/login\?next=/);
});

test("a second tab of the signed-in browser changes things with the token of the session", async ({
  page,
  context,
  backend,
}) => {
  await page.goto("/login?next=%2Fpanel%2Frestrictions");
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByTestId("signin-submit").click();
  await expect(page).toHaveURL(/\/panel\/restrictions$/);

  const second = await context.newPage();
  await second.goto(FIREWALLS);
  await expect(second.getByTestId("user-email")).toHaveText(EMAIL);
  expect(await second.evaluate(() => window.sessionStorage.getItem("waf.csrf"))).toBeNull();
  await second.getByTestId("sign-out").click();
  await expect(second).toHaveURL(/\/login$/);
  expect(backend.find("POST", /auth\/logout$/).at(-1)?.headers["x-csrf-token"]).toBe("csrf_login");
  expect(await second.evaluate(() => window.localStorage.getItem("waf.csrf"))).toBeNull();
});

test("multi-factor sign-in asks for the second step and uses the new CSRF token", async ({
  page,
  backend,
}) => {
  backend.mfaEnabled = true;
  await page.goto("/login");
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByTestId("signin-submit").click();
  await expect(page.getByTestId("page-title")).toHaveText("Second step");
  await expect(page.getByTestId("signin-code")).toBeFocused();
  await page.getByTestId("signin-code").fill("000000");
  await page.getByTestId("signin-code-submit").click();
  await expect(page.getByTestId("signin-error")).toContainText("Verification code wrong");
  await page.getByTestId("signin-code").fill(TOTP);
  await page.getByTestId("signin-code-submit").click();
  await expect(page).toHaveURL(new RegExp(`${FIREWALLS}$`));
  const verify = backend.find("POST", /mfa\/verify$/);
  expect(verify[0]?.headers["x-csrf-token"]).toBe("csrf_pending");
  expect(await page.evaluate(() => window.sessionStorage.getItem("waf.csrf"))).toBe("csrf_verified");
});

test("the language choice is saved in a cookie and Turkish labels come from the locale file", async ({
  page,
  context,
}) => {
  await page.goto("/login");
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await expect(page.getByTestId("page-title")).toHaveText("Sign in");
  expect((await context.cookies()).find((item) => item.name === "waf_lang")).toBeUndefined();
  await expect(page.getByTestId("lang-en")).toHaveText("English");
  await expect(page.getByTestId("lang-tr")).toHaveText(turkish["prefs.language.tr"] ?? "");
  await expect(page.getByTestId("lang-en")).toHaveAttribute("aria-pressed", "true");

  await page.getByTestId("lang-tr").click();
  await expect(page.getByTestId("page-title")).toHaveText(turkish["signin.title"] ?? "");
  await expect(page.getByTestId("page-title")).not.toHaveText("Sign in");
  await expect(page.locator("html")).toHaveAttribute("lang", "tr");
  await expect(page.getByTestId("lang-tr")).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByLabel(turkish["signin.password"] ?? "", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: turkish["signin.submit"] ?? "", exact: true })).toBeVisible();
  expect((await context.cookies()).find((item) => item.name === "waf_lang")?.value).toBe("tr");

  await page.reload();
  await expect(page.getByTestId("page-title")).toHaveText(turkish["signin.title"] ?? "");
  await expect(page.locator("html")).toHaveAttribute("lang", "tr");
  await page.getByLabel(turkish["signin.email"] ?? "", { exact: true }).fill(EMAIL);
  await page.getByLabel(turkish["signin.password"] ?? "", { exact: true }).fill("x");
  await page.getByTestId("signin-submit").click();
  await expect(page.getByTestId("signin-error")).toContainText(turkish["error.CREDENTIALS_INVALID"] ?? "");
  await expectAccessible(page);

  await page.getByTestId("lang-en").click();
  await expect(page.getByTestId("page-title")).toHaveText("Sign in");
  await expect(page.getByTestId("signin-error")).toContainText("Wrong email or password.");
  expect((await context.cookies()).find((item) => item.name === "waf_lang")?.value).toBe("en");
});

test("the dark theme is selected, persists and can return to the system preference", async ({
  page,
  context,
}) => {
  await page.goto("/login");
  const background = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  expect(await background()).toBe("rgb(244, 246, 247)");
  await page.getByTestId("theme-dark").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect(await background()).toBe("rgb(11, 16, 21)");
  await expectAccessible(page);
  expect((await context.cookies()).find((item) => item.name === "waf_theme")?.value).toBe("dark");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect(await background()).toBe("rgb(11, 16, 21)");
  await page.getByTestId("theme-system").click();
  await expect(page.locator("html")).not.toHaveAttribute("data-theme", /.+/);
  expect(await background()).toBe("rgb(244, 246, 247)");
  await page.emulateMedia({ colorScheme: "dark" });
  expect(await background()).toBe("rgb(11, 16, 21)");
  await page.getByTestId("theme-light").click();
  expect(await background()).toBe("rgb(244, 246, 247)");
});

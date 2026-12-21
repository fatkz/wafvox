import { readFileSync } from "node:fs";
import { expect, expectAccessible, tabTo, test } from "./fixtures";
import { THEMES, WIDTHS, clipped, overflow, useTheme } from "./sample";

const turkish = JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;
const PAGES = ["/", "/docs", "/docs/integrations/nginx", "/docs/integrations/apache", "/open-source"];

for (const theme of THEMES) {
  for (const width of WIDTHS) {
    test(`public pages at ${width} pixels in the ${theme} theme have no overflow, clipping or accessibility finding`, async ({
      page,
      context,
      baseURL,
    }) => {
      await useTheme(context, baseURL, theme);
      await page.setViewportSize({ width, height: 900 });
      for (const path of PAGES) {
        await page.goto(path);
        await expect(page.getByTestId("page-title")).toBeVisible();
        await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
        expect(await overflow(page), `${path} horizontal overflow`).toBeLessThanOrEqual(1);
        expect(await clipped(page), `${path} clipped content`).toEqual([]);
        await expectAccessible(page);
      }
    });
  }
}

test("the first screen carries the brand, the headline, both actions and working links", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByTestId("wordmark").first()).toHaveText("Test Shield");
  await expect(page.getByTestId("page-title")).toHaveText("Every endpoint protected by its rules.");
  await expect(page.getByTestId("hero-demo")).toHaveText("Try the demo");
  await expect(page.getByTestId("hero-install")).toHaveText("Review the installation");
  const navigation = page.getByRole("navigation", { name: "Site navigation" });
  for (const name of ["How it works", "Integrations", "Docs", "Open source"]) {
    await expect(navigation.getByRole("link", { name, exact: true })).toBeVisible();
  }
  await expect(page.getByTestId("site-sign-in")).toHaveAttribute("href", "/login");
  const targets = await page
    .locator("a[href^='/']")
    .evaluateAll((nodes) => [...new Set(nodes.map((node) => (node as HTMLAnchorElement).pathname))]);
  expect(targets.length).toBeGreaterThan(4);
  for (const target of targets) {
    const response = await page.request.get(target);
    expect(response.status(), target).toBe(200);
  }
  for (const anchor of ["#demo", "#how", "#integrations"]) {
    await expect(page.locator(anchor)).toHaveCount(1);
  }
  await page.getByTestId("hero-demo").click();
  await expect(page.getByTestId("demo")).toBeInViewport();
});

test("the example shows the endpoint rule on the left and the decision on the right for three fixed requests", async ({
  page,
}) => {
  const requests: string[] = [];
  await page.goto("/");
  await expect(page.getByTestId("demo-example-label")).toHaveText("Example, no traffic");
  await expect(page.getByTestId("demo-note")).toContainText("sends no request");
  await expect(page.getByTestId("demo").locator("input, textarea")).toHaveCount(0);
  page.on("request", (request) => requests.push(request.url()));

  await expect(page.getByTestId("demo-endpoint")).toHaveText("GET /search");
  await expect(page.getByTestId("demo-decision")).toHaveText("Allowed");
  await expect(page.getByTestId("demo-status")).toHaveText("HTTP 200");
  await expect(page.getByTestId("demo-policy")).toHaveText("search-v1 · rev-7");

  await page.getByTestId("demo-scenario-invalid-page").click();
  await expect(page.getByTestId("demo-scenario-invalid-page")).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByTestId("demo-decision")).toHaveText("Blocked");
  await expect(page.getByTestId("demo-decision")).toHaveAttribute("data-state", "block");
  await expect(page.getByTestId("demo-status")).toHaveText("HTTP 400");
  await expect(page.getByTestId("demo-reason-code")).toHaveText("PAGE_RANGE");
  await expect(page.getByTestId("demo-reason")).toContainText("outside 1 to 100");

  await page.getByTestId("demo-scenario-observe-mode").click();
  await expect(page.getByTestId("demo-decision")).toHaveText("Allowed, would be blocked");
  await expect(page.getByTestId("demo-status")).toHaveText("HTTP 200");
  await expect(page.getByTestId("demo-reason-code")).toHaveText("SECURITY_XSS");

  await expect(page.getByTestId("demo-run")).toHaveText("Run 1");
  await page.getByTestId("demo-retry").click();
  await expect(page.getByTestId("demo-run")).toHaveText("Run 2");
  await expect(page.getByTestId("demo-result")).toHaveAttribute("data-run", "2");
  await expect(page.getByTestId("demo-decision")).toHaveText("Allowed, would be blocked");
  expect(requests, "the example must not send any request").toEqual([]);
});

test("on a phone the example and the flow stack vertically, on a desktop they sit side by side", async ({
  page,
}) => {
  const boxes = async () => {
    const left = await page.getByTestId("demo-endpoint").boundingBox();
    const right = await page.getByTestId("demo-result").boundingBox();
    const steps = await page
      .getByTestId("flow-steps")
      .locator("li")
      .evaluateAll((nodes) => nodes.map((node) => Math.round(node.getBoundingClientRect().top)));
    return { left, right, steps };
  };
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  const phone = await boxes();
  expect(phone.right?.y ?? 0).toBeGreaterThan((phone.left?.y ?? 0) + 40);
  expect(new Set(phone.steps).size).toBe(3);
  await page.setViewportSize({ width: 1440, height: 900 });
  const desktop = await boxes();
  expect(desktop.right?.x ?? 0).toBeGreaterThan((desktop.left?.x ?? 0) + 200);
  expect(new Set(desktop.steps).size).toBe(1);
});

test("working integrations are separated from planned ones and nothing claims live verification", async ({
  page,
}) => {
  await page.goto("/");
  const working = page.getByTestId("integrations-working");
  await expect(working).toContainText("Acceptance tested");
  await expect(working).toContainText("NGINX entry before the agent pool");
  await expect(working).toContainText("Local tests only");
  await expect(working).toContainText("not live provider accounts");
  await expect(page.getByTestId("connector-profiles").getByRole("listitem")).toHaveCount(13);
  const planned = page.getByTestId("integrations-planned");
  await expect(planned).toContainText("Planned");
  await expect(planned.getByRole("listitem")).toHaveCount(1);
  await expect(page.getByTestId("integrations-helm")).toContainText("deploy/helm/wafvox");
  await expect(working).toContainText("Provided, not cluster-verified");
  await expect(page.locator("main")).not.toContainText(/customers|certified|uptime|requests per second/i);
});

test("the installation page shows the real commands and the entry guides are reachable from it", async ({
  page,
}) => {
  await page.goto("/docs");
  await expect(page.getByTestId("page-title")).toHaveText("Installation");
  const main = page.getByRole("main");
  const quick = main.locator("pre").first();
  await expect(quick).toContainText("make install");
  await expect(quick).not.toContainText("make demo");
  await expect(main.getByTestId("docs-quick-steps").getByRole("listitem")).toHaveCount(3);
  await expect(main.getByTestId("docs-quick-steps")).toContainText("setup link");
  await expect(main.getByTestId("docs-quick-steps")).toContainText("Connect a site");
  await expect(main).toContainText("Docker Engine 28.0 or later");
  await expect(main).toContainText("make install-agent");
  await expect(main).toContainText("make install-admin");
  await expect(main).toContainText("docs/getting-started.md");
  const addresses = page.getByRole("table", { name: "Local addresses" });
  await expect(addresses).toContainText("https://localhost:7442");
  await expect(addresses).toContainText("https://localhost:7443");
  await expect(addresses).not.toContainText("9443");
  const demo = main.getByTestId("docs-demo");
  await expect(demo).toContainText("make demo");
  await expect(demo).toContainText("make smoke");
  await expect(main).not.toContainText(/register|sign up|create an account/i);
  await expect(main.getByRole("link", { name: /register|sign up/i })).toHaveCount(0);
  await page
    .getByRole("navigation", { name: "Documentation pages" })
    .getByRole("link", { name: "NGINX entry" })
    .click();
  await expect(page.getByTestId("page-title")).toHaveText("NGINX entry");
  await expect(page.getByRole("main")).toContainText("nginx -t && nginx -s reload");
  await page.goto("/docs/integrations/apache");
  await expect(page.getByRole("main")).toContainText("httpd -t && httpd -k graceful");
  await expect(page.getByRole("main")).toContainText("LimitRequestBody 17825792");
});

test("there is no pricing page and the open source page states no paid plans and no usage limits", async ({
  page,
}) => {
  const response = await page.request.get("/pricing", { maxRedirects: 0 });
  expect(response.status()).toBe(404);
  await page.goto("/open-source");
  await expect(page.getByTestId("page-title")).toHaveText("Open source");
  await expect(page.getByRole("main")).toContainText("Apache License 2.0");
  await expect(page.getByRole("main")).toContainText("No paid plans");
  await expect(page.getByRole("main")).toContainText("payments or usage limits");
  await expect(page.getByRole("navigation").first()).not.toContainText(/pricing|billing|quota|limits|plans/i);
  await expect(page.getByRole("main")).not.toContainText(/[$€£]\s?\d|per month|subscribe|upgrade|checkout/i);
  await expect(page.getByRole("main").locator("form, input, select")).toHaveCount(0);
});

test("the keyboard reaches every header control with a visible focus ring", async ({ page }) => {
  await page.goto("/");
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  for (const testId of [
    "site-nav-how",
    "site-nav-integrations",
    "site-nav-docs",
    "lang-tr",
    "theme-toggle",
    "site-sign-in",
  ]) {
    await tabTo(page, page.getByTestId(testId));
    const outline = await page.evaluate(
      () => getComputedStyle(document.activeElement ?? document.body).outlineStyle,
    );
    expect(outline, testId).toBe("solid");
  }
  await tabTo(page, page.getByTestId("demo-scenario-invalid-page"));
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("demo-decision")).toHaveText("Blocked");
});

test("the theme toggle cycles, persists and the Turkish text comes from the locale file", async ({
  page,
  context,
}) => {
  await page.goto("/");
  await page.getByTestId("theme-toggle").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.getByTestId("theme-toggle").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect((await context.cookies()).find((item) => item.name === "waf_theme")?.value).toBe("dark");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe("rgb(11, 16, 21)");
  await page.getByTestId("theme-toggle").click();
  await expect(page.locator("html")).not.toHaveAttribute("data-theme", /.+/);

  await page.getByTestId("lang-tr").click();
  await expect(page.locator("html")).toHaveAttribute("lang", "tr");
  await expect(page.getByTestId("page-title")).toHaveText(turkish["site.hero.title"] ?? "");
  await expect(page.getByTestId("hero-demo")).toHaveText(turkish["site.hero.demo"] ?? "");
  await expect(page.getByTestId("demo-example-label")).toHaveText(turkish["demo.exampleLabel"] ?? "");
  await expectAccessible(page);
});

test("motion collapses under the reduced-motion preference and fonts are served locally", async ({
  page,
}) => {
  const fonts: string[] = [];
  page.on("response", (response) => {
    if (response.url().endsWith(".woff2")) {
      fonts.push(new URL(response.url()).origin);
    }
  });
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("/");
  await page.getByTestId("demo-retry").click();
  const result = page.getByTestId("demo-result");
  expect(
    Number.parseFloat(await result.evaluate((node) => getComputedStyle(node).animationDuration)),
  ).toBeLessThan(0.001);
  const button = page.getByTestId("hero-demo");
  expect(
    Number.parseFloat(await button.evaluate((node) => getComputedStyle(node).transitionDuration)),
  ).toBeLessThan(0.001);
  await expect(page.getByTestId("page-title")).toHaveCSS("font-family", /Inter Variable/);
  await expect(page.getByTestId("demo-endpoint")).toHaveCSS("font-family", /JetBrains Mono Variable/);
  expect(fonts.length).toBeGreaterThan(0);
  expect(new Set(fonts)).toEqual(new Set([new URL(page.url()).origin]));
});

test("on a phone the header folds into a menu that opens and closes from the keyboard", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  const toggle = page.getByTestId("site-menu");
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await expect(page.getByTestId("site-nav-how")).toBeHidden();
  await tabTo(page, toggle);
  await page.keyboard.press("Enter");
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  const navigation = page.getByRole("navigation", { name: "Site navigation" });
  for (const name of ["How it works", "Integrations", "Docs", "Open source"]) {
    await expect(navigation.getByRole("link", { name, exact: true })).toBeVisible();
  }
  await expect(page.getByTestId("site-nav-how")).toBeFocused();
  await expect(page.getByTestId("lang-tr")).toBeVisible();
  await expect(page.getByTestId("theme-toggle")).toBeVisible();
  await expect(page.getByTestId("site-sign-in")).toBeVisible();
  await expectAccessible(page);
  await page.keyboard.press("Escape");
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await expect(page.getByTestId("site-nav-how")).toBeHidden();
  await expect(toggle).toBeFocused();
  await page.keyboard.press("Space");
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await page.getByTestId("site-nav-docs").click();
  await expect(page).toHaveURL(/\/docs$/);
  await expect(page.getByTestId("page-title")).toHaveText("Installation");
  await expect(page.getByTestId("site-menu")).toHaveAttribute("aria-expanded", "false");
});

for (const lang of ["en", "tr"]) {
  for (const width of WIDTHS) {
    test(`the header stays one row in ${lang} at ${width} pixels`, async ({ page, context, baseURL }) => {
      await context.addCookies([{ name: "waf_lang", value: lang, url: baseURL ?? "" }]);
      await page.setViewportSize({ width, height: 900 });
      for (const path of PAGES) {
        await page.goto(path);
        await expect(page.locator("html")).toHaveAttribute("lang", lang);
        expect(await overflow(page), `${lang} ${path} at ${width}`).toBeLessThanOrEqual(1);
        expect(await clipped(page), `${lang} ${path} at ${width}`).toEqual([]);
        const header = await page.locator("header").first().boundingBox();
        expect(header?.height ?? 0, `${lang} ${path} at ${width} header height`).toBeLessThanOrEqual(65);
      }
    });
  }
}

test("the header stays pinned at the top while the page scrolls", async ({ page }) => {
  await page.goto("/");
  await page.mouse.wheel(0, 2400);
  await expect.poll(() => page.evaluate(() => window.scrollY)).toBeGreaterThan(1000);
  expect((await page.locator("header").first().boundingBox())?.y).toBe(0);
});

test("each integration guide leads back to the documentation index", async ({ page }) => {
  for (const path of ["/docs/integrations/nginx", "/docs/integrations/apache"]) {
    await page.goto(path);
    const back = page.getByTestId("docs-back");
    await expect(back).toHaveAttribute("href", "/docs");
    await back.click();
    await expect(page).toHaveURL(/\/docs$/);
    await expect(page.getByTestId("page-title")).toHaveText("Installation");
  }
});

import { createHmac } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect } from "@playwright/test";
import type { BrowserContext, Locator, Page } from "@playwright/test";
import { expectAccessible, tabTo } from "../mocked/fixtures";
import { THEMES, WIDTHS, overflow, settled } from "../mocked/sample";

export const env = (name: string, fallback = ""): string => process.env[name] ?? fallback;

export function need(name: string): string {
  const value = env(name);
  if (value === "") {
    throw new Error(`${name} must be set for this phase`);
  }
  return value;
}

export const STATE_DIR = env("E2E_STATE_DIR", "test-results/stage14");
export const SHOTS_DIR = env("E2E_SHOTS_DIR", join(STATE_DIR, "screenshots"));
export const WAIT_MS = Number(env("E2E_WAIT_MS", "120000"));
export const HOSTNAME = env("E2E_SITE_HOSTNAME", "lab.example.com");
export const ORIGIN_URL = env("E2E_ORIGIN_URL", "https://shop:8443");
export const ADDRESS = env("E2E_ADDRESS", "203.0.113.77");
export const WEBHOOK_URL = env("E2E_WEBHOOK_URL", "https://hooksim:8443/hook");
export const ROUTE_ID = "search-v1";

export function organizationName(email: string): string {
  return `Stage Fourteen ${email.split("@")[0] ?? ""}`.trim();
}
export const RULE_TEXT =
  "Product search. q is required and single-valued. Accept 1–100 characters. Reject HTML tags. page is an optional integer between 1 and 100.";

const STATE_FILE = join(STATE_DIR, "state.json");

export function readState(): Record<string, string> {
  try {
    return JSON.parse(readFileSync(STATE_FILE, "utf8")) as Record<string, string>;
  } catch {
    return {};
  }
}

export function saveState(patch: Record<string, string>): void {
  mkdirSync(STATE_DIR, { recursive: true });
  writeFileSync(STATE_FILE, JSON.stringify({ ...readState(), ...patch }, null, 2));
}

export function secondStepCode(secret: string, at = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const letter of secret.replaceAll("=", "").toUpperCase()) {
    const value = alphabet.indexOf(letter);
    if (value < 0) {
      throw new Error("the second-step secret is not base32");
    }
    bits += value.toString(2).padStart(5, "0");
  }
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => Number.parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const sum = createHmac("sha1", key).update(counter).digest();
  const offset = (sum.at(-1) ?? 0) & 0x0f;
  return String((sum.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

export function turkish(): Record<string, string> {
  return JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;
}

export interface Watch {
  problems: string[];
  expected: RegExp[];
}

export function watch(page: Page): Watch {
  const state: Watch = { problems: [], expected: [] };
  page.on("pageerror", (error) => state.problems.push(`page error: ${error.message}`));
  page.on("console", (message) => {
    if (message.type() !== "error") {
      return;
    }
    const where = message.location().url;
    if (state.expected.some((pattern) => pattern.test(where))) {
      return;
    }
    state.problems.push(`console error: ${message.text()} (${where})`);
  });
  return state;
}

export async function prefer(
  context: BrowserContext,
  baseURL: string | undefined,
  prefs: { theme?: string; lang?: string },
): Promise<void> {
  const url = baseURL ?? "";
  const cookies = [
    ...(prefs.theme ? [{ name: "waf_theme", value: prefs.theme, url }] : []),
    ...(prefs.lang ? [{ name: "waf_lang", value: prefs.lang, url }] : []),
  ];
  await context.addCookies(cookies);
}

export async function signIn(page: Page, email: string, password: string, next = "/app"): Promise<void> {
  await page.goto(`/login?next=${encodeURIComponent(next)}`);
  await page.getByTestId("signin-email").fill(email);
  await page.getByTestId("signin-password").fill(password);
  await page.getByTestId("signin-submit").click();
  await page.waitForURL((url) =>
    ["/app", "/panel", "/platform"].some((area) => url.pathname.startsWith(area)),
  );
}

export async function stepUp(page: Page, password: string, done: Locator, wait = 60_000): Promise<void> {
  const again = page.getByRole("dialog", { name: "Confirm identity again" });
  await expect(done.or(again).first()).toBeVisible({ timeout: wait });
  if (await again.isVisible()) {
    await again.getByLabel("Password", { exact: true }).fill(password);
    await again.getByRole("button", { name: "Verify and continue" }).click();
    await expect(again).toBeHidden();
  }
  await expect(done).toBeVisible({ timeout: wait });
}

export async function shot(page: Page, name: string): Promise<void> {
  mkdirSync(SHOTS_DIR, { recursive: true });
  const width = page.viewportSize()?.width ?? 0;
  const theme = (await page.locator("html").getAttribute("data-theme")) ?? "light";
  const lang = (await page.locator("html").getAttribute("lang")) ?? "en";
  await page.screenshot({ path: join(SHOTS_DIR, `${name}-${width}-${theme}-${lang}.png`), fullPage: true });
}

export async function expectFocusRing(page: Page): Promise<void> {
  const ring = await page.evaluate(() => {
    const node = document.activeElement;
    if (node === null || node === document.body) {
      return "nothing is focused";
    }
    const style = getComputedStyle(node);
    const outlined = style.outlineStyle !== "none" && Number.parseFloat(style.outlineWidth) > 0;
    return node.matches(":focus-visible") && (outlined || style.boxShadow !== "none")
      ? ""
      : `no visible focus on ${node.tagName.toLowerCase()}`;
  });
  expect(ring, "keyboard focus must be visible").toBe("");
}

export async function keyboardTo(page: Page, target: Locator): Promise<void> {
  await tabTo(page, target, 120);
  await expectFocusRing(page);
}

export async function expectTrapped(page: Page, dialog: Locator, presses = 12): Promise<void> {
  for (let count = 0; count < presses; count += 1) {
    await page.keyboard.press("Tab");
    const inside = await dialog.evaluate((node) => node.contains(document.activeElement));
    expect(inside, "focus must stay inside the open dialog").toBe(true);
  }
}

export interface SweepScreen {
  name: string;
  path: string;
  title?: string;
}

export async function check(page: Page, name: string): Promise<void> {
  await settled(page);
  expect(await overflow(page), `${name} horizontal overflow`).toBeLessThanOrEqual(1);
  await expectAccessible(page);
  await shot(page, name);
}

export async function sweep(
  page: Page,
  context: BrowserContext,
  baseURL: string | undefined,
  screens: readonly SweepScreen[],
): Promise<void> {
  const words = turkish();
  for (const theme of THEMES) {
    await prefer(context, baseURL, { theme, lang: "en" });
    for (const width of WIDTHS) {
      await page.setViewportSize({ width, height: 900 });
      for (const screen of screens) {
        await page.goto(screen.path);
        await check(page, screen.name);
        await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
      }
    }
  }
  await prefer(context, baseURL, { theme: "light", lang: "tr" });
  for (const width of [WIDTHS[0], WIDTHS[3]]) {
    await page.setViewportSize({ width, height: 900 });
    for (const screen of screens) {
      await page.goto(screen.path);
      await check(page, screen.name);
      await expect(page.locator("html")).toHaveAttribute("lang", "tr");
      if (screen.title) {
        await expect(page.getByTestId("page-title")).toHaveText(words[screen.title] ?? "");
      }
    }
  }
  await prefer(context, baseURL, { theme: "light", lang: "en" });
  await page.setViewportSize({ width: 1440, height: 900 });
}

export async function eventually(page: Page, target: Locator, what: string): Promise<void> {
  const deadline = Date.now() + WAIT_MS;
  for (;;) {
    if ((await target.count()) > 0 && (await target.first().isVisible())) {
      return;
    }
    if (Date.now() > deadline) {
      throw new Error(`${what} did not appear within ${WAIT_MS} ms`);
    }
    await page.waitForTimeout(3000);
    await page.reload();
    await settled(page);
  }
}

import assert from "node:assert/strict";
import { test } from "node:test";
import { THEMES, nextTheme, parseCollapsed, parseLang, parseTheme, prefCookie } from "./prefs.ts";
import { resolveTheme, safeNext, themeAttribute, themeCookieValue } from "./prefs.ts";

test("language defaults to English, theme defaults to system", () => {
  assert.equal(parseLang(undefined), "en");
  assert.equal(parseLang("tr"), "tr");
  assert.equal(parseLang("de"), "en");
  assert.equal(parseTheme(undefined), "system");
  assert.equal(parseTheme("dark"), "dark");
  assert.equal(parseTheme("neon"), "system");
});

test("preference cookie is persistent, empty value deletes it", () => {
  assert.equal(
    prefCookie("waf_lang", "en", true),
    "waf_lang=en; Path=/; SameSite=Lax; Max-Age=31536000; Secure",
  );
  assert.equal(prefCookie("waf_theme", "", false), "waf_theme=; Path=/; SameSite=Lax; Max-Age=0");
});

test("the theme follows the system until a manual choice is made", () => {
  assert.equal(resolveTheme("system", true), "dark");
  assert.equal(resolveTheme("system", false), "light");
  assert.equal(resolveTheme("light", true), "light");
  assert.equal(resolveTheme("dark", false), "dark");
  assert.equal(themeAttribute("system"), undefined);
  assert.equal(themeAttribute("dark"), "dark");
});

test("a manual theme choice persists in the cookie and the system choice clears it", () => {
  assert.equal(
    prefCookie("waf_theme", themeCookieValue("dark"), true),
    "waf_theme=dark; Path=/; SameSite=Lax; Max-Age=31536000; Secure",
  );
  assert.equal(parseTheme(themeCookieValue("dark")), "dark");
  assert.equal(prefCookie("waf_theme", themeCookieValue("system"), false).endsWith("Max-Age=0"), true);
  assert.equal(parseTheme(themeCookieValue("system")), "system");
});

test("the toggle cycles through every theme and returns to the start", () => {
  const visited = [];
  let theme = parseTheme(undefined);
  for (let step = 0; step < THEMES.length; step += 1) {
    visited.push(theme);
    theme = nextTheme(theme);
  }
  assert.deepEqual([...visited].sort(), [...THEMES].sort());
  assert.equal(theme, "system");
});

test("the navigation is expanded unless the collapsed choice was saved", () => {
  assert.equal(parseCollapsed(undefined), false);
  assert.equal(parseCollapsed("collapsed"), true);
  assert.equal(parseCollapsed("yes"), false);
});

test("post sign-in target may also be a path inside the workspace", () => {
  assert.equal(safeNext("/app"), "/app");
  assert.equal(safeNext("/app/events?action=block"), "/app/events?action=block");
  for (const raw of ["/apple", "/app//evil", "/application/x", "/docs", "/"]) {
    assert.equal(safeNext(raw), "/panel", raw);
  }
});

test("post sign-in target may be the staff area or an invitation link, and nothing that only looks like them", () => {
  assert.equal(safeNext("/platform"), "/platform");
  assert.equal(safeNext("/platform/organizations/0b8f5a52"), "/platform/organizations/0b8f5a52");
  assert.equal(safeNext("/accept-invitation?token=inv_abc"), "/accept-invitation?token=inv_abc");
  for (const raw of ["/platforms", "/platform//evil", "/accept-invitation-x", "/accept-invitation/evil"]) {
    assert.equal(safeNext(raw), "/panel", raw);
  }
});

test("post sign-in target can only be a path inside the panel", () => {
  assert.equal(safeNext("/panel/restrictions?x=1"), "/panel/restrictions?x=1");
  for (const raw of [
    null,
    "",
    "https://evil.example",
    "//evil.example",
    "/login",
    "/panel//evil",
    "/panel\\evil",
    `/panel/${"a".repeat(600)}`,
  ]) {
    assert.equal(safeNext(raw), "/panel", String(raw));
  }
});

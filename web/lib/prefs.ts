export const LANG_COOKIE = "waf_lang";
export const THEME_COOKIE = "waf_theme";
export const NAV_COOKIE = "waf_nav";
export const SESSION_COOKIE = "__Host-waf_admin";

export type Lang = "en" | "tr";
export type Theme = "system" | "light" | "dark";

export const LANGS: readonly Lang[] = ["en", "tr"];
export const THEMES: readonly Theme[] = ["system", "light", "dark"];

export function parseLang(raw: string | undefined | null): Lang {
  return raw === "tr" ? "tr" : "en";
}

export function parseTheme(raw: string | undefined | null): Theme {
  return raw === "light" || raw === "dark" ? raw : "system";
}

export function themeCookieValue(theme: Theme): string {
  return theme === "system" ? "" : theme;
}

export function themeAttribute(theme: Theme): "light" | "dark" | undefined {
  return theme === "system" ? undefined : theme;
}

export function resolveTheme(theme: Theme, systemPrefersDark: boolean): "light" | "dark" {
  if (theme === "system") {
    return systemPrefersDark ? "dark" : "light";
  }
  return theme;
}

export function nextTheme(theme: Theme): Theme {
  return THEMES[(THEMES.indexOf(theme) + 1) % THEMES.length] ?? "system";
}

export function parseCollapsed(raw: string | undefined | null): boolean {
  return raw === "collapsed";
}

export function prefCookie(name: string, value: string, secure: boolean): string {
  const base = `${name}=${value}; Path=/; SameSite=Lax`;
  const life = value === "" ? "; Max-Age=0" : "; Max-Age=31536000";
  return base + life + (secure ? "; Secure" : "");
}

export function safeNext(raw: string | null | undefined): string {
  if (typeof raw !== "string" || raw.includes("//") || raw.includes("\\") || raw.length > 512) {
    return "/panel";
  }
  const inside = (area: string) => raw === area || raw.startsWith(`${area}/`) || raw.startsWith(`${area}?`);
  const invitation = raw.startsWith("/accept-invitation?");
  return raw.startsWith("/panel") || inside("/app") || inside("/platform") || invitation ? raw : "/panel";
}

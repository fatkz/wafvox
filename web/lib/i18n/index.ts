import en from "../../locales/en.json" with { type: "json" };
import tr from "../../locales/tr.json" with { type: "json" };
import type { Lang } from "../prefs.ts";

export type Key = keyof typeof en;
export type Vars = Record<string, string | number>;

export const dictionaries: Record<Lang, Record<Key, string>> = { en, tr };

const LOCALES: Record<Lang, string> = { en: "en-GB", tr: "tr-TR" };

export function hasKey(key: string): key is Key {
  return Object.hasOwn(en, key);
}

export function translate(lang: Lang, key: Key, vars?: Vars): string {
  const template = dictionaries[lang][key];
  if (!vars) {
    return template;
  }
  return template.replace(/\{([a-z]+)\}/g, (whole, name: string) =>
    Object.hasOwn(vars, name) ? String(vars[name]) : whole,
  );
}

export function translateDynamic(lang: Lang, prefix: string, value: string, fallback?: Key): string {
  const key = `${prefix}.${value}`;
  if (hasKey(key)) {
    return translate(lang, key);
  }
  return fallback ? translate(lang, fallback, { value }) : value;
}

export function formatFixed(lang: Lang, value: number, digits: number): string {
  return new Intl.NumberFormat(LOCALES[lang], {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  }).format(value);
}

export function placeholders(template: string): string[] {
  return [...template.matchAll(/\{([a-z]+)\}/g)].map((match) => match[1] ?? "").sort();
}

export function formatTime(lang: Lang, iso: string | null | undefined): string {
  if (!iso) {
    return translate(lang, "common.none");
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return translate(lang, "common.none");
  }
  return new Intl.DateTimeFormat(LOCALES[lang], { dateStyle: "medium", timeStyle: "medium" }).format(date);
}

export function formatNumber(lang: Lang, value: number): string {
  return new Intl.NumberFormat(LOCALES[lang]).format(value);
}

export function formatClock(lang: Lang, iso: string | null | undefined): string {
  const date = new Date(iso ?? "");
  if (!iso || Number.isNaN(date.getTime())) {
    return translate(lang, "common.none");
  }
  return new Intl.DateTimeFormat(LOCALES[lang], { timeStyle: "medium" }).format(date);
}

export function formatDuration(lang: Lang, seconds: number): string {
  const total = Math.max(0, Math.round(seconds));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const rest = total % 60;
  const parts: string[] = [];
  if (hours > 0) {
    parts.push(translate(lang, "unit.hours", { n: hours }));
  }
  if (minutes > 0) {
    parts.push(translate(lang, "unit.minutes", { n: minutes }));
  }
  if (rest > 0 || parts.length === 0) {
    parts.push(translate(lang, "unit.seconds", { n: rest }));
  }
  return parts.join(" ");
}

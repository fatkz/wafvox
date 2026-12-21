"use client";

import { createContext, useCallback, useContext, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { formatClock, formatDuration, formatNumber, formatTime, hasKey } from "@/lib/i18n/index";
import { translate, translateDynamic } from "@/lib/i18n/index";
import type { Key, Vars } from "@/lib/i18n/index";
import { ApiError } from "@/lib/api/client";
import { LANG_COOKIE, THEME_COOKIE, prefCookie, themeAttribute, themeCookieValue } from "@/lib/prefs";
import type { Lang, Theme } from "@/lib/prefs";

export type Translate = (key: Key, vars?: Vars) => string;

interface AppValue {
  lang: Lang;
  theme: Theme;
  product: string;
  t: Translate;
  label: (prefix: string, value: string, fallback?: Key) => string;
  time: (iso: string | null | undefined) => string;
  duration: (seconds: number) => string;
  clock: (iso: string | null | undefined) => string;
  number: (value: number) => string;
  problem: (error: unknown) => { message: string; code: string; requestId: string; detail: string };
  setLang: (lang: Lang) => void;
  setTheme: (theme: Theme) => void;
}

const AppContext = createContext<AppValue | null>(null);

function secure(): boolean {
  return window.location.protocol === "https:";
}

export function AppProvider(props: { lang: Lang; theme: Theme; product: string; children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(props.lang);
  const [theme, setThemeState] = useState<Theme>(props.theme);

  const setLang = useCallback((next: Lang) => {
    document.cookie = prefCookie(LANG_COOKIE, next, secure());
    document.documentElement.lang = next;
    setLangState(next);
  }, []);

  const setTheme = useCallback((next: Theme) => {
    document.cookie = prefCookie(THEME_COOKIE, themeCookieValue(next), secure());
    const attribute = themeAttribute(next);
    if (attribute === undefined) {
      delete document.documentElement.dataset.theme;
    } else {
      document.documentElement.dataset.theme = attribute;
    }
    setThemeState(next);
  }, []);

  const value = useMemo<AppValue>(() => {
    const t: Translate = (key, vars) => translate(lang, key, vars);
    return {
      lang,
      theme,
      product: props.product,
      t,
      label: (prefix, raw, fallback) => translateDynamic(lang, prefix, raw, fallback),
      time: (iso) => formatTime(lang, iso),
      duration: (seconds) => formatDuration(lang, seconds),
      clock: (iso) => formatClock(lang, iso),
      number: (value) => formatNumber(lang, value),
      problem: (error) => {
        if (error instanceof ApiError) {
          const key = `error.${error.code}`;
          return {
            message: hasKey(key) ? t(key) : t("error.generic", { code: error.code }),
            code: error.code,
            requestId: error.requestId,
            detail: error.detail,
          };
        }
        return { message: t("error.unexpected"), code: "", requestId: "", detail: "" };
      },
      setLang,
      setTheme,
    };
  }, [lang, theme, props.product, setLang, setTheme]);

  return <AppContext.Provider value={value}>{props.children}</AppContext.Provider>;
}

export function useApp(): AppValue {
  const value = useContext(AppContext);
  if (value === null) {
    throw new Error("AppProvider missing");
  }
  return value;
}

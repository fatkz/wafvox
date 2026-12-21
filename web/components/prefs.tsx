"use client";

import { useApp } from "@/components/app";
import { IconButton } from "@/components/kit";
import { cx } from "@/components/ui";
import { translate } from "@/lib/i18n/index";
import { LANGS, THEMES, nextTheme } from "@/lib/prefs";

const THEME_ICONS = { system: "monitor", light: "sun", dark: "moon" } as const;

export function ThemeToggle() {
  const { t, theme, setTheme } = useApp();
  const next = nextTheme(theme);
  return (
    <IconButton
      icon={THEME_ICONS[theme]}
      label={t("prefs.themeToggle", {
        current: t(`prefs.theme.${theme}`),
        next: t(`prefs.theme.${next}`),
      })}
      onClick={() => setTheme(next)}
      testId="theme-toggle"
    />
  );
}

const GROUP = "inline-flex gap-0.5 rounded-md border border-line bg-raised p-0.5";
const SEGMENT = "min-h-7 flex-1 rounded-[6px] px-2.5 text-xs font-medium whitespace-nowrap transition-colors";
const ON = "bg-surface text-fg shadow-sm";
const OFF = "text-muted hover:text-fg";

export function LanguageSwitch() {
  const { t, lang, setLang } = useApp();
  return (
    <div role="group" aria-label={t("prefs.language")} className={GROUP}>
      {LANGS.map((item) => (
        <button
          key={item}
          type="button"
          lang={item}
          aria-pressed={lang === item}
          onClick={() => setLang(item)}
          className={cx(SEGMENT, lang === item ? ON : OFF)}
          data-testid={`lang-${item}`}
        >
          {translate(item, `prefs.language.${item}`)}
        </button>
      ))}
    </div>
  );
}

export function ThemeSwitch() {
  const { t, theme, setTheme } = useApp();
  return (
    <div role="group" aria-label={t("prefs.theme")} className={GROUP}>
      {THEMES.map((item) => (
        <button
          key={item}
          type="button"
          aria-pressed={theme === item}
          onClick={() => setTheme(item)}
          className={cx(SEGMENT, theme === item ? ON : OFF)}
          data-testid={`theme-${item}`}
        >
          {t(`prefs.theme.${item}`)}
        </button>
      ))}
    </div>
  );
}

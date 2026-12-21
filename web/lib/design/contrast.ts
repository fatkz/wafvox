export type Rgb = readonly [number, number, number];

export interface TokenValue {
  light: string;
  dark: string;
}

export type Tokens = Record<string, TokenValue>;

export interface PairFailure {
  theme: "light" | "dark";
  foreground: string;
  background: string;
  ratio: number;
  required: number;
}

export const TEXT_MINIMUM = 4.5;
export const UI_MINIMUM = 3;

export const TEXT_PAIRS: readonly (readonly [string, string])[] = [
  ["fg", "bg"],
  ["fg", "surface"],
  ["fg", "raised"],
  ["fg", "accent-soft"],
  ["fg", "sidebar"],
  ["fg", "neutral-bg"],
  ["fg", "ok-bg"],
  ["fg", "warn-bg"],
  ["fg", "bad-bg"],
  ["fg", "info-bg"],
  ["muted", "bg"],
  ["muted", "sidebar"],
  ["muted", "accent-soft"],
  ["muted", "neutral-bg"],
  ["muted", "ok-bg"],
  ["muted", "warn-bg"],
  ["muted", "bad-bg"],
  ["muted", "info-bg"],
  ["muted", "surface"],
  ["muted", "raised"],
  ["link", "bg"],
  ["link", "surface"],
  ["link", "raised"],
  ["link", "ok-bg"],
  ["link", "warn-bg"],
  ["link", "bad-bg"],
  ["link", "info-bg"],
  ["accent-fg", "accent"],
  ["accent-fg", "accent-strong"],
  ["danger-fg", "danger"],
  ["danger-fg", "danger-strong"],
  ["neutral-fg", "neutral-bg"],
  ["ok-fg", "ok-bg"],
  ["warn-fg", "warn-bg"],
  ["bad-fg", "bad-bg"],
  ["info-fg", "info-bg"],
  ["ok-fg", "surface"],
  ["warn-fg", "surface"],
  ["bad-fg", "surface"],
  ["info-fg", "surface"],
  ["ok-fg", "bg"],
  ["warn-fg", "bg"],
  ["bad-fg", "bg"],
  ["info-fg", "bg"],
];

export const UI_PAIRS: readonly (readonly [string, string])[] = [
  ["line-strong", "surface"],
  ["line-strong", "bg"],
  ["line-strong", "raised"],
  ["line-strong", "sidebar"],
  ["focus", "bg"],
  ["focus", "surface"],
  ["focus", "raised"],
  ["focus", "sidebar"],
  ["accent", "surface"],
  ["accent", "raised"],
  ["accent", "sidebar"],
  ["chart-allow", "surface"],
  ["chart-block", "surface"],
  ["chart-review", "surface"],
  ["chart-observe", "surface"],
  ["chart-neutral", "surface"],
];

export function parseHex(value: string): Rgb {
  const hex = value.trim().replace(/^#/, "");
  if (!/^(?:[0-9a-f]{3}|[0-9a-f]{6}|[0-9a-f]{8})$/i.test(hex)) {
    throw new Error(`not a hex colour: ${value}`);
  }
  const full = hex.length === 3 ? [...hex].map((digit) => digit + digit).join("") : hex;
  return [0, 2, 4].map((start) => Number.parseInt(full.slice(start, start + 2), 16)) as unknown as Rgb;
}

export function luminance(colour: Rgb): number {
  const channel = (value: number) => {
    const unit = value / 255;
    return unit <= 0.03928 ? unit / 12.92 : ((unit + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(colour[0]) + 0.7152 * channel(colour[1]) + 0.0722 * channel(colour[2]);
}

export function contrastRatio(first: string, second: string): number {
  const a = luminance(parseHex(first));
  const b = luminance(parseHex(second));
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

export function parseTokens(css: string): Tokens {
  const tokens: Tokens = {};
  const pattern = /--([a-z0-9-]+):\s*light-dark\(\s*(#[0-9a-f]{3,8})\s*,\s*(#[0-9a-f]{3,8})\s*\)/gi;
  for (const match of css.matchAll(pattern)) {
    const [, name, light, dark] = match;
    if (name && light && dark) {
      tokens[name] = { light, dark };
    }
  }
  return tokens;
}

export function checkPairs(
  tokens: Tokens,
  pairs: readonly (readonly [string, string])[],
  required: number,
): PairFailure[] {
  const failures: PairFailure[] = [];
  for (const [foreground, background] of pairs) {
    const front = tokens[foreground];
    const back = tokens[background];
    if (!front || !back) {
      throw new Error(`unknown token in pair ${foreground} on ${background}`);
    }
    for (const theme of ["light", "dark"] as const) {
      const ratio = contrastRatio(front[theme], back[theme]);
      if (ratio < required) {
        failures.push({ theme, foreground, background, ratio: Math.round(ratio * 100) / 100, required });
      }
    }
  }
  return failures;
}

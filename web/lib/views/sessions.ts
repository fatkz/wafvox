const ALIAS = /^[0-9a-f]{64}$/;
const ACTIONS = ["allow", "block", "rate_limit"] as const;

export function isAlias(raw: string): boolean {
  return ALIAS.test(raw);
}

export function shortAlias(raw: string): string {
  return raw.length > 12 ? `${raw.slice(0, 12)}…` : raw;
}

export function actionRows(counts: Record<string, number> | null): { id: string; value: number }[] {
  return ACTIONS.map((id) => ({ id, value: counts?.[id] ?? 0 }));
}

export function restrictionTone(state: string): "block" | "allow" | "neutral" {
  if (state === "active") {
    return "block";
  }
  return state === "none" ? "allow" : "neutral";
}

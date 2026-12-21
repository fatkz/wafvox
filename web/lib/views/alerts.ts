export const MAX_MUTE_MINUTES = 43200;
export const MAX_MUTE_REASON = 250;

export function alertState(alert: {
  state: string;
  severity: string;
}): "allow" | "neutral" | "block" | "review" | "info" {
  if (alert.state === "recovered") {
    return "allow";
  }
  if (alert.state === "muted") {
    return "neutral";
  }
  if (alert.severity === "critical") {
    return "block";
  }
  return alert.severity === "warning" ? "review" : "info";
}

export type MuteRequest =
  { ok: true; body: { minutes: number; reason: string } } | { ok: false; problem: "minutes" | "reason" };

export function muteRequest(minutes: string, reason: string): MuteRequest {
  const value = /^[1-9][0-9]{0,5}$/.test(minutes.trim()) ? Number(minutes.trim()) : 0;
  if (value < 1 || value > MAX_MUTE_MINUTES) {
    return { ok: false, problem: "minutes" };
  }
  const text = reason.trim();
  if ([...text].length > MAX_MUTE_REASON || /\p{Cc}/u.test(text)) {
    return { ok: false, problem: "reason" };
  }
  return { ok: true, body: { minutes: value, reason: text } };
}

export function nextAfter(items: readonly { id: string }[], limit: number): string | null {
  return items.length > 0 && items.length >= limit ? (items.at(-1)?.id ?? null) : null;
}

export function thresholdRows(rule: { thresholds: Record<string, number> | null }): [string, number][] {
  return Object.entries(rule.thresholds ?? {}).sort(([left], [right]) => left.localeCompare(right));
}

export function webhookProblem(raw: string): "" | "scheme" | "shape" {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return "shape";
  }
  if (parsed.protocol === "http:") {
    return "scheme";
  }
  return parsed.protocol === "https:" &&
    parsed.username === "" &&
    parsed.password === "" &&
    parsed.hostname !== ""
    ? ""
    : "shape";
}

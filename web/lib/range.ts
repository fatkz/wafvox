import { normalizeTime } from "./filters.ts";

export const RANGE_PRESETS = ["15m", "1h", "24h", "7d"] as const;
export type RangePreset = (typeof RANGE_PRESETS)[number];

export interface RangeValue {
  preset: RangePreset | "custom";
  from: string;
  to: string;
}

export const DEFAULT_RANGE: RangeValue = { preset: "1h", from: "", to: "" };

const SECONDS: Record<RangePreset, number> = { "15m": 900, "1h": 3600, "24h": 86400, "7d": 604800 };
const SUMMARY_WINDOWS: readonly string[] = ["15m", "1h", "24h"];

export function parseRange(params: { get(name: string): string | null }): RangeValue {
  const from = normalizeTime(params.get("from") ?? "");
  const to = normalizeTime(params.get("to") ?? "");
  if (from !== "" && to !== "" && from < to) {
    return { preset: "custom", from, to };
  }
  const raw = params.get("range") ?? "";
  const preset = RANGE_PRESETS.find((item) => item === raw);
  return preset ? { preset, from: "", to: "" } : DEFAULT_RANGE;
}

export function writeRange(current: string, range: RangeValue): string {
  const params = new URLSearchParams(current);
  for (const key of ["range", "from", "to", "before"]) {
    params.delete(key);
  }
  if (range.preset === "custom") {
    const from = normalizeTime(range.from);
    const to = normalizeTime(range.to);
    if (from !== "" && to !== "" && from < to) {
      params.set("from", from);
      params.set("to", to);
    }
  } else if (range.preset !== DEFAULT_RANGE.preset) {
    params.set("range", range.preset);
  }
  return params.toString();
}

export function rangeBounds(range: RangeValue, now: Date): { from: string; to: string } {
  if (range.preset === "custom") {
    return { from: range.from, to: range.to };
  }
  const end = new Date(Math.floor(now.getTime() / 1000) * 1000);
  const start = new Date(end.getTime() - SECONDS[range.preset] * 1000);
  const stamp = (date: Date) => date.toISOString().replace(/\.\d{3}Z$/, "Z");
  return { from: stamp(start), to: stamp(end) };
}

export function summaryWindow(range: RangeValue): "15m" | "1h" | "24h" | null {
  return SUMMARY_WINDOWS.includes(range.preset) ? (range.preset as "15m" | "1h" | "24h") : null;
}

export function toLocalInput(iso: string): string {
  const date = new Date(iso);
  if (iso === "" || Number.isNaN(date.getTime())) {
    return "";
  }
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export function fromLocalInput(local: string): string {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(local)) {
    return "";
  }
  const date = new Date(local);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

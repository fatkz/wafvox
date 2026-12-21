import { OUTCOMES } from "../api/analytics.ts";
import type {
  AnalyticsState,
  Delta,
  EventFilters,
  Outcome,
  OutcomeSeries,
  SeriesPoint,
} from "../api/analytics.ts";
import type { Step } from "../api/usage.ts";

export const STEP_CHOICES = ["auto", "minute", "hour", "day"] as const;
export type StepChoice = (typeof STEP_CHOICES)[number];

const STEP_LIMITS: Record<Step, number> = { minute: 86_400, hour: 31 * 86_400, day: 400 * 86_400 };

export function stepAllowed(step: StepChoice, spanSeconds: number): boolean {
  return step === "auto" || spanSeconds <= STEP_LIMITS[step];
}

export function spanSeconds(from: string, to: string): number {
  const span = (new Date(to).getTime() - new Date(from).getTime()) / 1000;
  return Number.isFinite(span) && span > 0 ? span : 0;
}

export interface StackedChart {
  times: string[];
  layers: { id: Outcome; values: number[] }[];
  totals: number[];
  max: number;
  total: number;
}

export function stackOutcomes(points: readonly SeriesPoint[] | null | undefined): StackedChart {
  const list = points ?? [];
  const layers = OUTCOMES.map((id) => ({ id, values: list.map((point) => point[id]) }));
  const totals = list.map((point) => OUTCOMES.reduce((sum, id) => sum + point[id], 0));
  return {
    times: list.map((point) => point.at),
    layers,
    totals,
    max: Math.max(0, ...totals),
    total: totals.reduce((sum, value) => sum + value, 0),
  };
}

export function stackOffsets(
  chart: StackedChart,
  index: number,
): { id: Outcome; start: number; end: number }[] {
  let start = 0;
  return chart.layers.map((layer) => {
    const value = layer.values[index] ?? 0;
    const part = { id: layer.id, start, end: start + value };
    start += value;
    return part;
  });
}

export function rateValues(points: readonly SeriesPoint[] | null | undefined): number[] {
  return (points ?? []).map((point) => Math.round(point.refusal_rate * 10_000) / 100);
}

export interface LatencyLines {
  p50: number[];
  p95: number[];
  p99: number[];
  measured: boolean;
}

export function latencyLines(points: readonly SeriesPoint[] | null | undefined): LatencyLines {
  const list = points ?? [];
  return {
    p50: list.map((point) => point.latency_ms.p50),
    p95: list.map((point) => point.latency_ms.p95),
    p99: list.map((point) => point.latency_ms.p99),
    measured: list.some((point) => point.latency_samples > 0),
  };
}

export type SortDirection = "ascending" | "descending";

export interface SortState {
  column: string;
  direction: SortDirection;
}

export function nextSort(current: SortState, column: string, textual: boolean): SortState {
  if (current.column === column) {
    return { column, direction: current.direction === "ascending" ? "descending" : "ascending" };
  }
  return { column, direction: textual ? "ascending" : "descending" };
}

export function sortRows<T>(
  rows: readonly T[],
  value: (row: T) => number | string,
  direction: SortDirection,
): T[] {
  const sign = direction === "ascending" ? 1 : -1;
  return rows
    .map((row, index) => ({ row, index, key: value(row) }))
    .sort((left, right) => {
      const order =
        typeof left.key === "number" && typeof right.key === "number"
          ? left.key - right.key
          : String(left.key).localeCompare(String(right.key));
      return order === 0 ? left.index - right.index : order * sign;
    })
    .map((item) => item.row);
}

export const EVENT_FILTERS = [
  "from",
  "to",
  "site",
  "route_id",
  "reason",
  "origin",
  "action",
  "client_address",
] as const;

export function eventsHref(filters: EventFilters | null | undefined): string | null {
  if (!filters) {
    return null;
  }
  const search = new URLSearchParams();
  for (const key of EVENT_FILTERS) {
    const value = filters[key];
    if (value) {
      search.set(key, value);
    }
  }
  const query = search.toString();
  return query === "" ? null : `/app/events?${query}`;
}

export type Trend = "up" | "down" | "flat";

export interface DeltaView {
  trend: Trend;
  ratio: number | null;
  change: number;
  favourable: boolean | null;
}

export function deltaView(delta: Delta | undefined, lowerIsBetter: boolean): DeltaView | null {
  if (!delta) {
    return null;
  }
  const trend: Trend = delta.change > 0 ? "up" : delta.change < 0 ? "down" : "flat";
  return {
    trend,
    ratio: delta.ratio,
    change: delta.change,
    favourable: trend === "flat" ? null : (trend === "down") === lowerIsBetter,
  };
}

export type Provisional = "complete" | "settling" | "gaps" | "partial";

export function provisional(state: AnalyticsState | undefined): Provisional {
  if (!state || state.complete) {
    return "complete";
  }
  if (state.open_gaps > 0) {
    return "gaps";
  }
  return state.partial ? "partial" : "settling";
}

export function seriesEmpty(series: OutcomeSeries): boolean {
  return series.current.totals.requests === 0 && (series.previous?.totals.requests ?? 0) === 0;
}

export interface Debounce<T> {
  push: (value: T) => void;
  flush: () => void;
  cancel: () => void;
}

export interface Timers {
  set: (run: () => void, delay: number) => unknown;
  clear: (handle: unknown) => void;
}

export function createDebounce<T>(
  delay: number,
  emit: (value: T) => void,
  timers: Timers,
  initial?: T,
): Debounce<T> {
  let handle: unknown = null;
  let pending: { value: T } | null = null;
  let last: { value: T } | null = initial === undefined ? null : { value: initial };
  const fire = () => {
    handle = null;
    const next = pending;
    pending = null;
    if (next !== null && (last === null || last.value !== next.value)) {
      last = next;
      emit(next.value);
    }
  };
  return {
    push(value) {
      pending = { value };
      if (handle !== null) {
        timers.clear(handle);
      }
      handle = timers.set(fire, delay);
    },
    flush() {
      if (handle !== null) {
        timers.clear(handle);
      }
      fire();
    },
    cancel() {
      if (handle !== null) {
        timers.clear(handle);
      }
      handle = null;
      pending = null;
    },
  };
}

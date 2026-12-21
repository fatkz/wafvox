import type { LatencyStage, TrafficSeries, TrafficSummary } from "../api/usage.ts";

export type Completeness = "complete" | "settling" | "gaps";

export function completeness(view: { complete: boolean; open_gaps: number }): Completeness {
  if (view.open_gaps > 0) {
    return "gaps";
  }
  return view.complete ? "complete" : "settling";
}

export const OUTCOMES = ["allowed", "blocked", "restriction_rejected", "would_block", "unavailable"] as const;
export type Outcome = (typeof OUTCOMES)[number];

export interface TrafficChart {
  times: string[];
  series: { id: Outcome; values: number[] }[];
  total: number;
}

export function trafficChart(view: TrafficSeries): TrafficChart {
  const points = view.points ?? [];
  const series = OUTCOMES.map((id) => ({ id, values: points.map((point) => point[id]) }));
  return {
    times: points.map((point) => point.at),
    series,
    total: points.reduce(
      (sum, point) => sum + point.allowed + point.blocked + point.would_block + point.unavailable,
      0,
    ),
  };
}

export const REJECTIONS = ["validation", "security", "policy", "restriction", "unavailable"] as const;
export type Rejection = (typeof REJECTIONS)[number];

export function rejectionBreakdown<
  T extends Pick<
    TrafficSummary,
    "validation_rejected" | "security_rejected" | "policy_rejected" | "restriction_rejected" | "unavailable"
  >,
>(summary: T): { id: Rejection; value: number }[] {
  return [
    { id: "validation", value: summary.validation_rejected },
    { id: "security", value: summary.security_rejected },
    { id: "policy", value: summary.policy_rejected },
    { id: "restriction", value: summary.restriction_rejected },
    { id: "unavailable", value: summary.unavailable },
  ];
}

export interface LatencyRow {
  stage: string;
  measured: boolean;
  p50: number;
  p95: number;
  p99: number;
  samples: number;
  trend: number[];
}

export function latencyRows(stages: readonly LatencyStage[]): LatencyRow[] {
  return stages.map((stage) => ({
    stage: stage.stage,
    measured: stage.samples > 0,
    p50: stage.p50,
    p95: stage.p95,
    p99: stage.p99,
    samples: stage.samples,
    trend: (stage.points ?? []).map((point) => point.p95),
  }));
}

const VERDICTS: Record<string, "allow" | "info" | "block"> = {
  match: "allow",
  explained: "info",
  mismatch: "block",
};

export function verdictState(verdict: string): "allow" | "info" | "block" | "review" {
  return VERDICTS[verdict] ?? "review";
}

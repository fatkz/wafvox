import type { ImpactReport, ImpactRouteRow } from "@/lib/api/types";

export type ImpactState = "ready" | "no_baseline" | "no_candidate" | "loading" | "error";

export interface ImpactSummary {
  state: ImpactState;
  changed: number;
  allowedToRefused: number;
  refusedToAllowed: number;
  observedOnly: number;
  evaluated: number;
  reliable: number;
  masked: number;
  sessionsAffected: number;
  newlyRefused: number;
  newlyAllowed: number;
  temporaryTasks: number;
  eligibleRefusals: number;
  thresholdLabel: string;
  routes: ImpactRouteRow[];
  routesOmitted: number;
  maskedReasons: Record<string, number>;
  partial: boolean;
  partialReasons: string[];
  candidateLabel: string;
  baselineLabel: string;
}

export function impactSummary(report: ImpactReport | undefined): ImpactSummary {
  const empty: ImpactSummary = {
    state: report === undefined ? "loading" : (report.state as ImpactState),
    changed: 0,
    allowedToRefused: 0,
    refusedToAllowed: 0,
    observedOnly: 0,
    evaluated: 0,
    reliable: 0,
    masked: 0,
    sessionsAffected: 0,
    newlyRefused: 0,
    newlyAllowed: 0,
    temporaryTasks: 0,
    eligibleRefusals: 0,
    thresholdLabel: "",
    routes: [],
    routesOmitted: 0,
    maskedReasons: {},
    partial: false,
    partialReasons: [],
    candidateLabel: "",
    baselineLabel: "",
  };
  if (report === undefined) return empty;
  if (report.state !== "ready") return { ...empty, state: report.state as ImpactState };
  return {
    state: "ready",
    changed: report.decisions.changed,
    allowedToRefused: report.decisions.allowed_to_refused,
    refusedToAllowed: report.decisions.refused_to_allowed,
    observedOnly: report.decisions.observed_only,
    evaluated: report.samples.evaluated,
    reliable: report.samples.reliable,
    masked: report.samples.masked,
    sessionsAffected: report.sessions.affected,
    newlyRefused: report.sessions.newly_refused,
    newlyAllowed: report.sessions.newly_allowed,
    temporaryTasks: report.tasks.temporary_tasks,
    eligibleRefusals: report.tasks.eligible_refusals,
    thresholdLabel: `${report.tasks.thresholds.count}× in ${report.tasks.thresholds.window_seconds}s → ${report.tasks.thresholds.duration_seconds}s`,
    routes: report.decisions.routes,
    routesOmitted: report.decisions.routes_omitted,
    maskedReasons: report.samples.masked_reasons,
    partial:
      report.partial.events_capped || report.partial.samples_capped || report.partial.time_limit_reached,
    partialReasons: [
      ...(report.partial.events_capped ? ["events_capped"] : []),
      ...(report.partial.samples_capped ? ["samples_capped"] : []),
      ...(report.partial.time_limit_reached ? ["time_limit_reached"] : []),
    ],
    candidateLabel: report.candidate.label ?? (report.candidate.kind === "draft" ? "draft" : ""),
    baselineLabel: report.baseline?.label ?? "",
  };
}

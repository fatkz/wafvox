import type { Retention, RetentionPatch } from "../api/usage.ts";

export const RETENTION_FIELDS = ["event_days", "minute_days", "summary_days"] as const;
export type RetentionField = (typeof RETENTION_FIELDS)[number];
export type RetentionProblem = "number" | "range" | "order";
export type RetentionForm = Record<RetentionField, string>;
type RetentionValues = Pick<Retention, RetentionField | "bounds">;

export function retentionForm(current: RetentionValues): RetentionForm {
  return {
    event_days: String(current.event_days),
    minute_days: String(current.minute_days),
    summary_days: String(current.summary_days),
  };
}

export function retentionChange(
  current: RetentionValues,
  form: RetentionForm,
): { patch: RetentionPatch; problems: Partial<Record<RetentionField, RetentionProblem>> } {
  const patch: RetentionPatch = {};
  const problems: Partial<Record<RetentionField, RetentionProblem>> = {};
  const next: Record<RetentionField, number> = {
    event_days: current.event_days,
    minute_days: current.minute_days,
    summary_days: current.summary_days,
  };
  for (const field of RETENTION_FIELDS) {
    const raw = form[field].trim();
    if (!/^[1-9][0-9]{0,4}$/.test(raw)) {
      problems[field] = "number";
      continue;
    }
    const value = Number(raw);
    const bound = current.bounds[field];
    if (value < bound.min || value > bound.max) {
      problems[field] = "range";
    }
    next[field] = value;
    if (value !== current[field]) {
      patch[field] = value;
    }
  }
  if (
    problems.summary_days === undefined &&
    problems.minute_days === undefined &&
    next.summary_days < next.minute_days
  ) {
    problems.summary_days = "order";
  }
  return { patch: Object.keys(problems).length === 0 ? patch : {}, problems };
}

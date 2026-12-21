import type { PolicyContext } from "../api/insight.ts";

export type RouteState = "present" | "removed" | "unknown";

export function routeState(policy: Pick<PolicyContext, "running" | "route_exists"> | null): RouteState {
  if (policy === null || policy.running === null) {
    return "unknown";
  }
  return policy.route_exists ? "present" : "removed";
}

export function versionDrift(
  policy: Pick<PolicyContext, "decided" | "running"> | null,
): { decided: string; running: string } | null {
  if (policy === null || policy.decided === null || policy.running === null) {
    return null;
  }
  return policy.decided.label === policy.running.label
    ? null
    : { decided: policy.decided.label, running: policy.running.label };
}

export function withheldNote(context: { withheld: readonly string[] | null }, section: string): boolean {
  return (context.withheld ?? []).includes(section);
}

export function sessionHistory<
  T extends { id: number },
  S extends { before: readonly T[] | null; after: readonly T[] | null },
>(session: S | null, current: T): { event: T; current: boolean }[] {
  if (session === null) {
    return [];
  }
  return [
    ...[...(session.before ?? [])].reverse().map((event) => ({ event, current: false })),
    { event: current, current: true },
    ...(session.after ?? []).map((event) => ({ event, current: false })),
  ];
}

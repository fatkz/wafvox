import type { AssistResult, ParamPlace, ParamRef, PolicyParam, PolicyRoute } from "../api/types.ts";
import { MAX_HAND_PARAMS, rowFromParam, sameName } from "./route-group.ts";
import type { ParamRow, TextDraft } from "./route-group.ts";

export interface PlacedParam {
  in: ParamPlace;
  param: PolicyParam;
}

export type ChangedField = "type" | "required" | "multi" | "limits" | "values" | "checks";

export interface FieldChange {
  field: ChangedField;
  before: string;
  after: string;
}

export type Difference =
  | { kind: "method" | "path"; before: string; after: string }
  | { kind: "added" | "missing"; in: ParamPlace; param: PolicyParam }
  | { kind: "changed"; in: ParamPlace; name: string; changes: FieldChange[] };

export type ModelReason = "off" | "setup" | "cap" | "unsupported" | "failed";

export type ModelState =
  | { kind: "none" }
  | { kind: "reason"; reason: ModelReason; code: string }
  | { kind: "refused"; detail: string }
  | { kind: "suggestion"; route: PolicyRoute; differences: Difference[] };

export interface RouteBase {
  method: string;
  path: string;
  params: readonly PlacedParam[];
}

const REASONS: Record<string, ModelReason> = {
  DRAFT_ASSIST_DISABLED: "off",
  LOCAL_PROVIDER: "off",
  EXTERNAL_CALLS_DISABLED: "off",
  PRIVACY_CONFIRMATION_REQUIRED: "setup",
  MONTHLY_CAP_REQUIRED: "setup",
  PROVIDER_KEY_MISSING: "setup",
  PROVIDER_CONNECTION_MISSING: "setup",
  PROVIDER_KEY_UNREADABLE: "setup",
  BUDGET_EXCEEDED: "cap",
  REQUEST_NOT_SUPPORTED: "unsupported",
};

export function routeParams(route: PolicyRoute): PlacedParam[] {
  const from = (place: ParamPlace, params: readonly PolicyParam[] | null | undefined): PlacedParam[] =>
    (params ?? []).map((param) => ({ in: place, param }));
  return [
    ...from("path", route.path_params),
    ...from("query", route.query),
    ...from("header", route.headers),
    ...from("body", route.body?.fields),
  ];
}

export function limitText(param: PolicyParam): string {
  const text = param.type === "string";
  const low = text ? param.min_length : param.minimum;
  const high = text ? param.max_length : param.maximum;
  if (low !== undefined && high !== undefined) {
    return `${low}–${high}`;
  }
  if (low !== undefined) {
    return `≥ ${low}`;
  }
  return high === undefined ? "" : `≤ ${high}`;
}

function fieldChanges(before: PolicyParam, after: PolicyParam): FieldChange[] {
  const pairs: [ChangedField, string, string][] = [
    ["type", before.type, after.type],
    ["required", String(before.required), String(after.required)],
    ["multi", String(before.multi), String(after.multi)],
    ["limits", limitText(before), limitText(after)],
    ["values", (before.enum ?? []).join(", "), (after.enum ?? []).join(", ")],
    ["checks", (before.deny ?? []).join(", "), (after.deny ?? []).join(", ")],
  ];
  return pairs
    .filter(([, left, right]) => left !== right)
    .map(([field, left, right]) => ({ field, before: left, after: right }));
}

function matches(left: PlacedParam, right: PlacedParam): boolean {
  return left.in === right.in && sameName(left.in, left.param.name, right.param.name);
}

export function routeDifferences(base: RouteBase, route: PolicyRoute): Difference[] {
  const out: Difference[] = [];
  if (base.method !== "" && base.method !== route.method) {
    out.push({ kind: "method", before: base.method, after: route.method });
  }
  if (base.path !== route.path) {
    out.push({ kind: "path", before: base.path, after: route.path });
  }
  const suggested = routeParams(route);
  for (const item of suggested) {
    const known = base.params.find((other) => matches(other, item));
    if (!known) {
      out.push({ kind: "added", in: item.in, param: item.param });
      continue;
    }
    const changes = fieldChanges(known.param, item.param);
    if (changes.length > 0) {
      out.push({ kind: "changed", in: item.in, name: item.param.name, changes });
    }
  }
  for (const item of base.params) {
    if (!suggested.some((other) => matches(other, item))) {
      out.push({ kind: "missing", in: item.in, param: item.param });
    }
  }
  return out;
}

export function modelState(result: AssistResult | null, path: string): ModelState {
  const view = result?.assist;
  if (!result || !view) {
    return { kind: "none" };
  }
  if (!view.used) {
    const code = view.reason ?? "";
    return { kind: "reason", reason: REASONS[code] ?? "failed", code };
  }
  if (!view.route) {
    return { kind: "refused", detail: view.route_detail ?? "" };
  }
  const base: RouteBase = {
    method: result.routes?.[0]?.method ?? result.route?.method ?? "",
    path: result.route?.path ?? path,
    params: result.params ?? (result.route ? routeParams(result.route) : []),
  };
  return { kind: "suggestion", route: view.route, differences: routeDifferences(base, view.route) };
}

export function adoptSuggestion(
  route: PolicyRoute,
  draft: TextDraft | null,
): { rows: ParamRow[]; removed: ParamRef[]; path: string; method: string } {
  const removed: ParamRef[] = [
    ...(draft?.path_params ?? []).map((param) => ({ in: "path" as const, name: param.name })),
    ...(draft?.query ?? []).map((param) => ({ in: "query" as const, name: param.name })),
    ...(draft?.body ?? []).map((param) => ({ in: "body" as const, name: param.name })),
  ];
  const taken = new Set<ParamRef>();
  const rows = routeParams(route)
    .slice(0, MAX_HAND_PARAMS)
    .map((item, index) => {
      const origin =
        removed.find((ref) => !taken.has(ref) && ref.in === item.in && ref.name === item.param.name) ?? null;
      if (origin) {
        taken.add(origin);
      }
      return { ...rowFromParam(item.in, item.param, `model:${index + 1}`, origin), model: true };
    });
  return { rows, removed, path: route.path, method: route.method };
}

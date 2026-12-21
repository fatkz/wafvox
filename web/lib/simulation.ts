export interface ExampleField {
  name: string;
  type: "string" | "integer";
  required: boolean;
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  deny?: readonly "html_tag"[];
}

export interface ExampleRoute {
  id: string;
  method: "GET";
  path: "/search";
  version: string;
  fields: readonly ExampleField[];
}

export type ScenarioId = "product-search" | "invalid-page" | "observe-mode";

export interface Scenario {
  id: ScenarioId;
  mode: "enforce" | "observe";
  query: readonly (readonly [string, string])[];
}

export type ExampleReason = "NONE" | "PAGE_RANGE" | "PAGE_TYPE" | "Q_REQUIRED" | "Q_LENGTH" | "SECURITY_XSS";

export interface ExampleVerdict {
  action: "allow" | "block";
  wouldAction: "allow" | "block";
  status: 200 | 400 | 403;
  reason: ExampleReason;
  ruleId: string;
  field: string;
  origin: "none" | "contract" | "security";
  mode: "enforce" | "observe";
  policy: string;
  reachedOrigin: boolean;
}

export const EXAMPLE_ROUTE: ExampleRoute = Object.freeze({
  id: "search-v1",
  method: "GET",
  path: "/search",
  version: "rev-7",
  fields: Object.freeze([
    Object.freeze({
      name: "q",
      type: "string",
      required: true,
      minLength: 1,
      maxLength: 100,
      deny: Object.freeze(["html_tag"] as const),
    }),
    Object.freeze({ name: "page", type: "integer", required: false, minimum: 1, maximum: 100 }),
  ] as const),
});

export const SCENARIOS: readonly Scenario[] = Object.freeze([
  Object.freeze({
    id: "product-search",
    mode: "enforce",
    query: Object.freeze([Object.freeze(["q", "C++ book"] as const), Object.freeze(["page", "2"] as const)]),
  }),
  Object.freeze({
    id: "invalid-page",
    mode: "enforce",
    query: Object.freeze([Object.freeze(["q", "keyboard"] as const), Object.freeze(["page", "0"] as const)]),
  }),
  Object.freeze({
    id: "observe-mode",
    mode: "observe",
    query: Object.freeze([Object.freeze(["q", "<b>sale</b>"] as const)]),
  }),
] as const);

interface Violation {
  reason: Exclude<ExampleReason, "NONE">;
  rule: string;
  field: string;
  origin: "contract" | "security";
  status: 400 | 403;
}

const HTML_TAG = /<[A-Za-z/!?]/;
const INTEGER = /^(?:0|[1-9][0-9]*)$/;

function violation(route: ExampleRoute, query: Scenario["query"]): Violation | null {
  for (const field of route.fields) {
    const value = query.find(([name]) => name === field.name)?.[1];
    const upper = field.name.toUpperCase();
    const location = `query.${field.name}`;
    const contract = (kind: string, reason: Violation["reason"]): Violation => ({
      reason,
      rule: `${field.name}-${kind}-v1`,
      field: location,
      origin: "contract",
      status: 400,
    });
    if (value === undefined) {
      if (field.required && upper === "Q") {
        return contract("required", "Q_REQUIRED");
      }
      continue;
    }
    if (field.type === "integer") {
      if (!INTEGER.test(value)) {
        return contract("type", "PAGE_TYPE");
      }
      const number = Number(value);
      if (
        (field.minimum !== undefined && number < field.minimum) ||
        (field.maximum !== undefined && number > field.maximum)
      ) {
        return contract("range", "PAGE_RANGE");
      }
      continue;
    }
    const length = [...value].length;
    if (
      (field.minLength !== undefined && length < field.minLength) ||
      (field.maxLength !== undefined && length > field.maxLength)
    ) {
      return contract("length", "Q_LENGTH");
    }
    if (field.deny?.includes("html_tag") && HTML_TAG.test(value)) {
      return {
        reason: "SECURITY_XSS",
        rule: `${field.name}-html-v1`,
        field: location,
        origin: "security",
        status: 403,
      };
    }
  }
  return null;
}

export function evaluate(route: ExampleRoute, scenario: Scenario): ExampleVerdict {
  const found = violation(route, scenario.query);
  const policy = `${route.id} · ${route.version}`;
  if (found === null) {
    return {
      action: "allow",
      wouldAction: "allow",
      status: 200,
      reason: "NONE",
      ruleId: "",
      field: "",
      origin: "none",
      mode: scenario.mode,
      policy,
      reachedOrigin: true,
    };
  }
  const observed = scenario.mode === "observe";
  return {
    action: observed ? "allow" : "block",
    wouldAction: "block",
    status: observed ? 200 : found.status,
    reason: found.reason,
    ruleId: found.rule,
    field: found.field,
    origin: found.origin,
    mode: scenario.mode,
    policy,
    reachedOrigin: observed,
  };
}

export function requestLine(route: ExampleRoute, scenario: Scenario): string {
  const query = scenario.query
    .map(([name, value]) => `${encodeURIComponent(name)}=${encodeURIComponent(value)}`)
    .join("&");
  return `${route.method} ${route.path}${query === "" ? "" : `?${query}`}`;
}

export function scenarioById(id: string): Scenario {
  return SCENARIOS.find((item) => item.id === id) ?? (SCENARIOS[0] as Scenario);
}

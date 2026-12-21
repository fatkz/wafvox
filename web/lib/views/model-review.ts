import type { PolicyParam, PolicyRoute } from "../api/types.ts";

export const PURPOSE_LIMIT = 300;
export const REVIEW_NAME_LENGTH = 64;
export const REVIEW_METHODS: readonly string[] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

export type ReviewPlace = "path_params" | "query" | "headers" | "body";
export type ReviewReason = "header" | "type" | "multi" | "name" | "method";
export type PurposeProblem = "empty" | "invalid";

export interface ReviewField {
  key: string;
  place: ReviewPlace;
  index: number;
  param: PolicyParam;
  reason: ReviewReason | null;
}

const PREFIX: Record<ReviewPlace, string> = {
  path_params: "path",
  query: "query",
  headers: "header",
  body: "body",
};

function reason(route: PolicyRoute, place: ReviewPlace, param: PolicyParam): ReviewReason | null {
  if (place === "headers") return "header";
  if (param.type !== "string") return "type";
  if (param.multi) return "multi";
  if (param.name.length > REVIEW_NAME_LENGTH) return "name";
  if (place !== "body" && !REVIEW_METHODS.includes(route.method)) return "method";
  return null;
}

export function reviewFields(route: PolicyRoute): ReviewField[] {
  const places: [ReviewPlace, PolicyParam[] | null | undefined][] = [
    ["path_params", route.path_params],
    ["query", route.query],
    ["headers", route.headers],
    ["body", route.body?.fields],
  ];
  return places.flatMap(([place, params]) =>
    (params ?? []).map((param, index) => ({
      key: `${PREFIX[place]}.${param.name}`,
      place,
      index,
      param,
      reason: reason(route, place, param),
    })),
  );
}

export function purposeProblem(text: string): PurposeProblem | null {
  const trimmed = text.trim();
  if (trimmed === "") return "empty";
  if (/[\r\n]/.test(trimmed) || trimmed.includes("\0") || [...trimmed].length > PURPOSE_LIMIT)
    return "invalid";
  return null;
}

export function offerReview(
  route: PolicyRoute,
  field: Pick<ReviewField, "place" | "index">,
  purpose: string | null,
): { route: PolicyRoute } | { problem: PurposeProblem } {
  const problem = purpose === null ? null : purposeProblem(purpose);
  if (problem) return { problem };
  const update = (params: PolicyParam[] | null | undefined) =>
    (params ?? []).map((param, index) => {
      if (index !== field.index) return param;
      if (purpose !== null) return { ...param, review: true, purpose: purpose.trim() };
      const rest = { ...param };
      delete rest.review;
      delete rest.purpose;
      return rest;
    });
  switch (field.place) {
    case "path_params":
      return { route: { ...route, path_params: update(route.path_params) } };
    case "query":
      return { route: { ...route, query: update(route.query) } };
    case "headers":
      return { route: { ...route, headers: update(route.headers) } };
    case "body":
      return {
        route: route.body ? { ...route, body: { ...route.body, fields: update(route.body.fields) } } : route,
      };
  }
}

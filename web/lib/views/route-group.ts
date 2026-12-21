import type {
  AssistRequest,
  GroupParam,
  HandParam,
  ParamPlace,
  ParamRef,
  PolicyParam,
} from "../api/types.ts";

export const ROUTE_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] as const;
export const PARAM_PLACES = ["path", "query", "header", "body"] as const;
export const PARAM_TYPES = ["string", "integer", "number", "boolean"] as const;
export const MAX_HAND_PARAMS = 128;

const ROUTE_ID = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const ROUTE_PATH = /^(\/([A-Za-z0-9._~-]+|\{[a-z][a-z0-9_]{0,31}\}))+$|^\/$/;
const PLACEHOLDER = /\{([a-z][a-z0-9_]{0,31})\}/g;
const VERSION_TAIL = /^(.+)-v([0-9]+)$/;
const PARAM_NAME = /^[A-Za-z0-9_.\-[\]]{1,128}$/;
const HEADER_NAME = /^[A-Za-z0-9-]{1,64}$/;
const WHOLE = /^-?[0-9]{1,15}$/;
const MAX_LENGTH = 2048;
const MAX_VALUES = 64;
const MAX_VALUE_LENGTH = 256;

export interface ParamRow {
  key: string;
  in: ParamPlace;
  name: string;
  type: string;
  required: boolean;
  min: string;
  max: string;
  values: string;
  base: PolicyParam | null;
  origin: ParamRef | null;
  model?: boolean;
}

export function editedRow(row: ParamRow, patch: Partial<ParamRow>): ParamRow {
  const next = { ...row, ...patch };
  delete next.model;
  return next;
}

export type RowIssues = Partial<Record<"name" | "min" | "max" | "values", string>>;

export interface TextDraft {
  query?: PolicyParam[] | null;
  path_params?: PolicyParam[] | null;
  body?: PolicyParam[] | null;
}

export function emptyRow(key: string): ParamRow {
  return {
    key,
    in: "query",
    name: "",
    type: "string",
    required: false,
    min: "",
    max: "",
    values: "",
    base: null,
    origin: null,
  };
}

export function toggleMethod(chosen: readonly string[], method: string, on: boolean): string[] {
  return ROUTE_METHODS.filter((item) => (item === method ? on : chosen.includes(item)));
}

export function groupRouteId(base: string, method: string, several: boolean): string {
  if (!several) {
    return base;
  }
  const lower = method.toLowerCase();
  const parts = VERSION_TAIL.exec(base);
  return parts ? `${parts[1]}-${lower}-v${parts[2]}` : `${base}-${lower}`;
}

export function sameName(place: ParamPlace, left: string, right: string): boolean {
  return place === "header" ? left.toLowerCase() === right.toLowerCase() : left === right;
}

export function rowFromParam(
  place: ParamPlace,
  param: PolicyParam,
  key: string,
  origin: ParamRef | null,
): ParamRow {
  const text = param.type === "string";
  return {
    key,
    in: place,
    name: param.name,
    type: param.type,
    required: param.required,
    min: (text ? param.min_length : param.minimum)?.toString() ?? "",
    max: (text ? param.max_length : param.maximum)?.toString() ?? "",
    values: (param.enum ?? []).join(", "),
    base: param,
    origin,
  };
}

function listed(values: string): string[] {
  return values
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item !== "");
}

export function rowParam(row: ParamRow): PolicyParam {
  const kept = row.base !== null && row.base.type === row.type ? row.base : null;
  const out: PolicyParam = {
    ...kept,
    name: row.name.trim(),
    type: row.type,
    required: row.required,
    multi: row.in === "path" ? false : (kept?.multi ?? false),
  };
  delete out.min_length;
  delete out.max_length;
  delete out.minimum;
  delete out.maximum;
  delete out.enum;
  if (row.type === "boolean") {
    return out;
  }
  const min = row.min.trim();
  const max = row.max.trim();
  if (row.type === "string") {
    if (WHOLE.test(min)) out.min_length = Number(min);
    if (WHOLE.test(max)) out.max_length = Number(max);
  } else {
    if (WHOLE.test(min)) out.minimum = Number(min);
    if (WHOLE.test(max)) out.maximum = Number(max);
  }
  const values = listed(row.values);
  if (values.length > 0) {
    out.enum = values;
  }
  return out;
}

function boundIssue(value: string, type: string): string {
  if (value === "") {
    return "";
  }
  if (!WHOLE.test(value)) {
    return "whole";
  }
  if (type === "string" && (Number(value) < 0 || Number(value) > MAX_LENGTH)) {
    return "length";
  }
  return "";
}

export function rowIssues(row: ParamRow, rows: readonly ParamRow[]): RowIssues {
  const out: RowIssues = {};
  const name = row.name.trim();
  if (name === "") {
    out.name = "nameRequired";
  } else if (!(row.in === "header" ? HEADER_NAME : PARAM_NAME).test(name)) {
    out.name = "nameInvalid";
  } else if (
    rows.some(
      (other) => other.key !== row.key && other.in === row.in && sameName(row.in, other.name.trim(), name),
    )
  ) {
    out.name = "duplicate";
  }
  if (row.type === "boolean") {
    return out;
  }
  const min = row.min.trim();
  const max = row.max.trim();
  const low = boundIssue(min, row.type);
  const high = boundIssue(max, row.type);
  if (low !== "") {
    out.min = low;
  }
  if (high !== "") {
    out.max = high;
  } else if (low === "" && min !== "" && max !== "" && Number(min) > Number(max)) {
    out.max = "range";
  }
  const values = listed(row.values);
  if (values.length > MAX_VALUES || values.some((item) => item.length > MAX_VALUE_LENGTH)) {
    out.values = "values";
  }
  return out;
}

export function rowsValid(rows: readonly ParamRow[]): boolean {
  return rows.every((row) => Object.keys(rowIssues(row, rows)).length === 0);
}

function stated(draft: TextDraft | null): GroupParam[] {
  const from = (place: ParamPlace, params: PolicyParam[] | null | undefined): GroupParam[] =>
    (params ?? []).map((param) => ({ in: place, source: "text" as const, param }));
  return draft === null
    ? []
    : [...from("path", draft.path_params), ...from("query", draft.query), ...from("body", draft.body)];
}

function refers(ref: ParamRef | null, item: GroupParam): boolean {
  return ref !== null && ref.in === item.in && sameName(item.in, ref.name, item.param.name);
}

export function textParams(
  draft: TextDraft | null,
  removed: readonly ParamRef[],
  rows: readonly ParamRow[],
): GroupParam[] {
  return stated(draft).filter((item) => kept(item, removed, rows));
}

function kept(item: GroupParam, removed: readonly ParamRef[], rows: readonly ParamRow[]): boolean {
  return (
    !removed.some((ref) => refers(ref, item)) &&
    !rows.some((row) => refers({ in: row.in, name: row.name.trim() }, item))
  );
}

export type ParamSource = "text" | "hand" | "model";

export interface ListedParam {
  source: ParamSource;
  row: ParamRow;
}

export interface PreviewParam {
  in: ParamPlace;
  source: ParamSource;
  param: PolicyParam;
}

function rowSource(row: ParamRow): ParamSource {
  return row.model === true ? "model" : "hand";
}

export function paramList(
  draft: TextDraft | null,
  removed: readonly ParamRef[],
  rows: readonly ParamRow[],
): ListedParam[] {
  const placed = new Set<string>();
  const out: ListedParam[] = [];
  for (const item of stated(draft)) {
    const adopted = rows.find((row) => !placed.has(row.key) && refers(row.origin, item));
    if (adopted) {
      placed.add(adopted.key);
      out.push({ source: rowSource(adopted), row: adopted });
    } else if (kept(item, removed, rows)) {
      const origin = { in: item.in, name: item.param.name };
      out.push({
        source: "text",
        row: rowFromParam(item.in, item.param, `text:${item.in}:${item.param.name}`, origin),
      });
    }
  }
  return [
    ...out,
    ...rows.filter((row) => !placed.has(row.key)).map((row) => ({ source: rowSource(row), row })),
  ];
}

export function leftOut(
  draft: TextDraft | null,
  removed: readonly ParamRef[],
  rows: readonly ParamRow[],
): ParamRef[] {
  return stated(draft)
    .filter(
      (item) => removed.some((ref) => refers(ref, item)) && !rows.some((row) => refers(row.origin, item)),
    )
    .map((item) => ({ in: item.in, name: item.param.name }));
}

export function mergedParams(
  draft: TextDraft | null,
  removed: readonly ParamRef[],
  rows: readonly ParamRow[],
): PreviewParam[] {
  const all: PreviewParam[] = [
    ...textParams(draft, removed, rows),
    ...rows.map((row) => ({ in: row.in, source: rowSource(row), param: rowParam(row) })),
  ];
  return PARAM_PLACES.flatMap((place) => all.filter((item) => item.in === place));
}

export function missingPlaceholders(path: string, params: readonly PreviewParam[]): string[] {
  const names = [...path.matchAll(PLACEHOLDER)].map((match) => match[1] ?? "");
  return [...new Set(names)].filter(
    (name) => !params.some((item) => item.in === "path" && item.param.name === name),
  );
}

export function pathProblem(path: string): string {
  const value = path.trim();
  if (value === "") {
    return "pathRequired";
  }
  return value.length <= 512 && ROUTE_PATH.test(value) ? "" : "pathInvalid";
}

export function idProblem(id: string, methods: readonly string[]): string {
  const value = id.trim();
  if (value === "") {
    return "idRequired";
  }
  const ids =
    methods.length === 0 ? [value] : methods.map((method) => groupRouteId(value, method, methods.length > 1));
  return ids.every((item) => ROUTE_ID.test(item)) ? "" : "idInvalid";
}

export function assistRequest(state: {
  text: string;
  id: string;
  path: string;
  methods: readonly string[];
  rows: readonly ParamRow[];
  removed: readonly ParamRef[];
}): AssistRequest {
  const params: HandParam[] = state.rows.map((row) => ({ in: row.in, param: rowParam(row) }));
  return {
    text: state.text.trim(),
    id: state.id.trim(),
    path: state.path.trim(),
    methods: [...state.methods],
    params,
    remove: state.removed.map((ref) => ({ in: ref.in, name: ref.name })),
  };
}

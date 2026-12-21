export type FilterSpec =
  | { kind: "enum"; values: readonly string[] }
  | { kind: "text"; pattern: RegExp; max: number }
  | { kind: "time" }
  | { kind: "cursor" };

export type FilterSchema = Record<string, FilterSpec>;
export type FilterValues<S extends FilterSchema> = { [K in keyof S]: string };

const CURSOR = /^[1-9][0-9]{0,17}$/;
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2})$/;

export function normalizeTime(raw: string): string {
  if (!TIME.test(raw)) {
    return "";
  }
  const date = new Date(raw);
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function cleanFilter(spec: FilterSpec, raw: string | null | undefined): string {
  if (typeof raw !== "string" || raw === "") {
    return "";
  }
  if (spec.kind === "enum") {
    return spec.values.includes(raw) ? raw : "";
  }
  if (spec.kind === "text") {
    return [...raw].length <= spec.max && spec.pattern.test(raw) ? raw : "";
  }
  if (spec.kind === "time") {
    return normalizeTime(raw);
  }
  return CURSOR.test(raw) ? raw : "";
}

export function decodeFilters<S extends FilterSchema>(
  schema: S,
  params: { get(name: string): string | null },
): FilterValues<S> {
  const values = {} as FilterValues<S>;
  for (const key of Object.keys(schema) as (keyof S & string)[]) {
    values[key] = cleanFilter(schema[key] as FilterSpec, params.get(key));
  }
  return values;
}

export function encodeFilters<S extends FilterSchema>(schema: S, values: Partial<FilterValues<S>>): string {
  const params = new URLSearchParams();
  for (const key of Object.keys(schema) as (keyof S & string)[]) {
    const cleaned = cleanFilter(schema[key] as FilterSpec, values[key]);
    if (cleaned !== "") {
      params.set(key, cleaned);
    }
  }
  return params.toString();
}

export function mergeQuery<S extends FilterSchema>(
  current: string,
  schema: S,
  values: Partial<FilterValues<S>>,
): string {
  const params = new URLSearchParams(current);
  for (const key of Object.keys(schema)) {
    params.delete(key);
  }
  for (const [key, value] of new URLSearchParams(encodeFilters(schema, values))) {
    params.set(key, value);
  }
  return params.toString();
}

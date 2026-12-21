export const DEFAULT_PRODUCT_NAME = "WAF Console";

const MAX_LENGTH = 48;
const ALLOWED = /^[\p{L}\p{N} .-]+$/u;

export function normalizeProductName(raw: string | undefined | null): string {
  const name = (raw ?? "").trim();
  if (name === "" || [...name].length > MAX_LENGTH || !ALLOWED.test(name)) {
    return DEFAULT_PRODUCT_NAME;
  }
  return name;
}

export function productName(): string {
  return normalizeProductName(process.env.PRODUCT_NAME);
}

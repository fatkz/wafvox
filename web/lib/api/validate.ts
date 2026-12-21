const SECRET_REF = /^agent:\/\/secret\/[a-z0-9_-]{1,64}$/;
const SLUG = /^[a-z][a-z0-9_-]{2,63}$/;
const SETTING_KEY = /^[a-z][a-z0-9_]{1,40}$/;
const SCOPE_PATH = /^\/[A-Za-z0-9/_.{}~-]{0,255}$/;
const ROUTE_ID = /^\S{1,100}$/;
const SECRET_WORDS = ["token", "secret", "password", "key", "credential"];

export const SECRET_REF_PREFIX = "agent://secret/";
export const SCOPE_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] as const;
export const TTL_MIN = 60;
export const TTL_MAX = 3600;
export const REASON_MIN = 5;
export const REASON_MAX = 250;

function hasControl(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code < 32 || code === 127) {
      return true;
    }
  }
  return false;
}

export function isSecretRef(value: string): boolean {
  return SECRET_REF.test(value);
}

export function isRefKey(key: string): boolean {
  return key.endsWith("_ref");
}

export function isSecretLikeKey(key: string): boolean {
  if (isRefKey(key)) {
    return false;
  }
  const lower = key.toLowerCase();
  return SECRET_WORDS.some((word) => lower.includes(word));
}

export function isSecretLikeValue(value: string): boolean {
  const trimmed = value.trim();
  return /^(bearer|basic|token) /i.test(trimmed) || trimmed.includes("-----BEGIN");
}

export function isSettingKey(key: string): boolean {
  return SETTING_KEY.test(key);
}

export function isSettingValue(value: string): boolean {
  return value.length > 0 && value.length <= 512 && !hasControl(value);
}

export function isSlug(value: string): boolean {
  return SLUG.test(value);
}

export function isScopePath(value: string): boolean {
  return SCOPE_PATH.test(value);
}

export function isRouteId(value: string): boolean {
  return ROUTE_ID.test(value);
}

export function isReason(value: string): boolean {
  const trimmed = value.trim();
  return trimmed.length >= REASON_MIN && trimmed.length <= REASON_MAX && !hasControl(trimmed);
}

export function isTtl(value: number): boolean {
  return Number.isInteger(value) && value >= TTL_MIN && value <= TTL_MAX;
}

export function slugFromName(name: string): string {
  const folded = name
    .toLowerCase()
    .replace(/\u0131/g, "i")
    .normalize("NFKD")
    .replace(/\p{M}+/gu, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^[^a-z]+/, "")
    .replace(/-+$/, "")
    .slice(0, 64);
  return folded.length >= 3 ? folded : "";
}

function parseIPv4(value: string): number[] | null {
  const parts = value.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const out: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) {
      return null;
    }
    const octet = Number(part);
    if (octet > 255) {
      return null;
    }
    out.push(octet);
  }
  return out;
}

function publicIPv4(octets: number[]): boolean {
  const [a = 0, b = 0] = octets;
  if (a === 0 || a === 10 || a === 127 || a >= 224) {
    return false;
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return false;
  }
  if (a === 169 && b === 254) {
    return false;
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return false;
  }
  if (a === 192 && b === 168) {
    return false;
  }
  return true;
}

function parseIPv6(value: string): number[] | null {
  if (!/^[0-9a-f:]+$/.test(value) || value.includes(":::")) {
    return null;
  }
  const halves = value.split("::");
  if (halves.length > 2) {
    return null;
  }
  const read = (part: string): number[] | null => {
    if (part === "") {
      return [];
    }
    const groups: number[] = [];
    for (const group of part.split(":")) {
      if (!/^(0|[1-9a-f][0-9a-f]{0,3})$/.test(group)) {
        return null;
      }
      groups.push(parseInt(group, 16));
    }
    return groups;
  };
  const head = read(halves[0] ?? "");
  const tail = halves.length === 2 ? read(halves[1] ?? "") : [];
  if (head === null || tail === null) {
    return null;
  }
  if (halves.length === 1) {
    return head.length === 8 ? head : null;
  }
  const missing = 8 - head.length - tail.length;
  if (missing < 1) {
    return null;
  }
  return [...head, ...new Array<number>(missing).fill(0), ...tail];
}

function publicIPv6(groups: number[]): boolean {
  const first = groups[0] ?? 0;
  if (groups.every((group) => group === 0)) {
    return false;
  }
  if (groups.slice(0, 7).every((group) => group === 0) && groups[7] === 1) {
    return false;
  }
  if ((first & 0xffc0) === 0xfe80 || (first & 0xfe00) === 0xfc00 || (first & 0xff00) === 0xff00) {
    return false;
  }
  return true;
}

export type AddressProblem = "shape" | "range" | null;

export function addressProblem(value: string): AddressProblem {
  const v4 = parseIPv4(value);
  if (v4 !== null) {
    return publicIPv4(v4) ? null : "range";
  }
  const v6 = parseIPv6(value);
  if (v6 !== null) {
    return publicIPv6(v6) ? null : "range";
  }
  return "shape";
}

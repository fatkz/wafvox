import { CANARY_PREFIX, CANARY_TOKEN_LENGTH } from "./catalogue.ts";

const ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";
const SHAPE = new RegExp(`^${CANARY_PREFIX}[a-z2-7]{${CANARY_TOKEN_LENGTH}}$`);

export function createCanary(
  random: (bytes: Uint8Array) => Uint8Array = (bytes) => crypto.getRandomValues(bytes),
): string {
  const bytes = random(new Uint8Array(CANARY_TOKEN_LENGTH));
  let token = CANARY_PREFIX;
  for (const byte of bytes) {
    token += ALPHABET[byte & 31];
  }
  return token;
}

export function isCanary(token: string): boolean {
  return SHAPE.test(token.toLowerCase());
}

export async function canaryDigest(token: string): Promise<string> {
  const data = new TextEncoder().encode(token.toLowerCase());
  const sum = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return `sha256:${Array.from(sum, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

const SENSITIVE = new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "fastly-key",
  "x-auth-token",
  "cookie",
  "set-cookie",
  "x-amz-security-token",
  "x-signature",
  "signature",
]);

const MASKED = /\[[^\][\s]{2,24}\]$/;

export function isMasked(value: string): boolean {
  return MASKED.test(value.trim());
}

export interface HeaderLine {
  name: string;
  value: string;
  forced: boolean;
}

export function headerLines(headers: Record<string, string> | null | undefined): HeaderLine[] {
  return Object.entries(headers ?? {})
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([name, value]) => {
      const text = String(value);
      if (SENSITIVE.has(name.toLowerCase()) && !isMasked(text)) {
        return { name, value: "", forced: true };
      }
      return { name, value: text, forced: false };
    });
}

export function bodyText(body: unknown): string {
  if (body === undefined || body === null) {
    return "";
  }
  if (typeof body === "string") {
    return body;
  }
  return JSON.stringify(body, null, 2);
}

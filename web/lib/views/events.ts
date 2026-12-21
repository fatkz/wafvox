import type { EventDispute } from "../api/types.ts";
import { can } from "../permissions.ts";
import type { PermissionSubject } from "../permissions.ts";

export const MAX_DISPUTE_NOTE = 500;
export const REASON_CODE = /^[A-Z][A-Z0-9_]{0,63}$/;

export const CLIENT_ADDRESS = /^[0-9A-Fa-f:.]{2,45}$/;

export function isClientAddress(value: string): boolean {
  if (!CLIENT_ADDRESS.test(value)) {
    return false;
  }
  if (value.includes(":")) {
    return value.split(":").length >= 3 && value.split(":").length <= 8;
  }
  const parts = value.split(".");
  return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

export function isReasonCode(value: string): boolean {
  return REASON_CODE.test(value);
}

export function isRefusal(event: { action: string; would_action: string }): boolean {
  return event.action !== "allow" || event.would_action !== "allow";
}

export function canDispute(
  event: { action: string; would_action: string },
  dispute: EventDispute | null,
  role: string | PermissionSubject | null | undefined,
): boolean {
  return dispute === null && isRefusal(event) && can(role, "audit.read");
}

export function disputeProblem(note: string): boolean {
  return [...note.trim()].length > MAX_DISPUTE_NOTE || note.includes("\u0000");
}

import type { Member, TeamCustomRole, TeamInvite, TeamMemberChange, TeamRoleInput } from "../api/types.ts";
import {
  OWNER_ONLY,
  PERMISSIONS,
  ROLES,
  can,
  isPermission,
  permissionsOf,
  rolePermissions,
} from "../permissions.ts";
import type { Permission, PermissionSubject } from "../permissions.ts";

export const ROLE_NAME_LIMIT = 60;
export const ROLE_DESCRIPTION_LIMIT = 200;

const CUSTOM = "custom:";

export interface RoleChoice {
  value: string;
  builtIn: boolean;
  name: string;
  permissions: string[];
  allowed: boolean;
}

export interface RoleDraft {
  name: string;
  description: string;
  permissions: string[];
}

export type RoleProblem = "name" | "description" | "permissions";

export function roleLabel(
  label: (prefix: string, value: string) => string,
  subject: { role: string; role_name?: string | null; custom_role_name?: string | null },
): string {
  if (subject.role !== "custom") {
    return label("role", subject.role);
  }
  return subject.custom_role_name ?? subject.role_name ?? subject.role;
}

export function roleValue(role: string, customId?: string | null): string {
  return role === "custom" && customId ? CUSTOM + customId : role;
}

function decode(value: string): { role?: string; role_id?: string } {
  return value.startsWith(CUSTOM) ? { role_id: value.slice(CUSTOM.length) } : { role: value };
}

function effective(permissions: readonly string[]): string[] {
  return ["org.read", ...permissions];
}

function holdsAll(actor: PermissionSubject | null | undefined, permissions: readonly string[]): boolean {
  const held = new Set<string>(permissionsOf(actor));
  return permissions.every((permission) => held.has(permission));
}

function grantOf(
  role: string,
  customId: string | null | undefined,
  custom: readonly TeamCustomRole[],
): string[] | null {
  if (role !== "custom") {
    return rolePermissions(role);
  }
  const found = custom.find((item) => item.id === customId);
  return found ? effective(found.permissions) : null;
}

export function roleChoices(
  actor: PermissionSubject | null | undefined,
  custom: readonly TeamCustomRole[],
): RoleChoice[] {
  const owner = actor?.role === "owner";
  const builtIn = ROLES.filter((role) => owner || role !== "owner").map((role) => {
    const permissions = rolePermissions(role);
    return { value: role, builtIn: true, name: role, permissions, allowed: holdsAll(actor, permissions) };
  });
  const own = custom.map((item) => ({
    value: CUSTOM + item.id,
    builtIn: false,
    name: item.name,
    permissions: item.permissions,
    allowed: holdsAll(actor, effective(item.permissions)),
  }));
  return [...builtIn, ...own];
}

export function inviteBody(email: string, role: string, environment: string): TeamInvite {
  return { email: email.trim(), ...decode(role), ...(environment ? { environment_id: environment } : {}) };
}

export function memberChange(member: Member, role: string, environment: string): TeamMemberChange | null {
  const out: TeamMemberChange = {};
  if (role !== roleValue(member.role, member.custom_role_id)) {
    Object.assign(out, decode(role));
  }
  if (environment !== (member.environment_id ?? "")) {
    out.environment_id = environment === "" ? null : environment;
  }
  return Object.keys(out).length === 0 ? null : out;
}

export function manageable(
  actor: PermissionSubject | null | undefined,
  self: string,
  member: Member,
  custom: readonly TeamCustomRole[],
): boolean {
  if (!can(actor, "member.update") || member.user_id === self) {
    return false;
  }
  if (member.role === "owner" && actor?.role !== "owner") {
    return false;
  }
  const granted = grantOf(member.role, member.custom_role_id, custom);
  return granted !== null && holdsAll(actor, granted);
}

export function grantable(actor: PermissionSubject | null | undefined, permission: string): boolean {
  if (!isPermission(permission) || !can(actor, permission)) {
    return false;
  }
  return !OWNER_ONLY.includes(permission) || actor?.role === "owner";
}

export function roleProblems(draft: RoleDraft): RoleProblem[] {
  const problems: RoleProblem[] = [];
  const name = draft.name.trim();
  if (name.length < 1 || [...name].length > ROLE_NAME_LIMIT) {
    problems.push("name");
  }
  if ([...draft.description.trim()].length > ROLE_DESCRIPTION_LIMIT) {
    problems.push("description");
  }
  if (draft.permissions.filter(isPermission).length === 0) {
    problems.push("permissions");
  }
  return problems;
}

function ordered(permissions: readonly string[]): Permission[] {
  const set = new Set(permissions);
  return PERMISSIONS.filter((item) => set.has(item));
}

export function rolePayload(draft: RoleDraft, original?: TeamCustomRole): TeamRoleInput | null {
  const name = draft.name.trim();
  const description = draft.description.trim();
  const permissions = ordered(draft.permissions);
  if (!original) {
    return { name, description, permissions };
  }
  const out: TeamRoleInput = {};
  if (name !== original.name) {
    out.name = name;
  }
  if (description !== original.description) {
    out.description = description;
  }
  if (permissions.join(",") !== ordered(original.permissions).join(",")) {
    out.permissions = permissions;
  }
  return Object.keys(out).length === 0 ? null : out;
}

export const PERMISSIONS = [
  "org.read",
  "org.update",
  "org.delete",
  "member.read",
  "member.invite",
  "member.update",
  "member.remove",
  "member.roles",
  "project.read",
  "project.write",
  "site.verify",
  "agent.read",
  "agent.enroll",
  "agent.revoke",
  "event.read",
  "event.export",
  "audit.read",
  "apikey.read",
  "apikey.write",
  "policy.read",
  "policy.write",
  "policy.publish",
  "policy.approve",
  "support.grant",
  "connector.read",
  "connector.write",
  "restriction.read",
  "restriction.approve",
  "enforcement.halt",
  "restriction.network_wide",
] as const;

export type Permission = (typeof PERMISSIONS)[number];

export const ROLES = ["owner", "admin", "security_analyst", "developer", "publisher", "read_only"] as const;

export type Role = (typeof ROLES)[number];

export const AREAS = [
  { area: "organization", permissions: ["org.read", "org.update", "org.delete"] },
  {
    area: "members",
    permissions: ["member.read", "member.invite", "member.update", "member.remove", "member.roles"],
  },
  { area: "projects_sites", permissions: ["project.read", "project.write", "site.verify"] },
  { area: "agents", permissions: ["agent.read", "agent.enroll", "agent.revoke"] },
  { area: "events_audit", permissions: ["event.read", "event.export", "audit.read", "support.grant"] },
  { area: "policies", permissions: ["policy.read", "policy.write", "policy.publish", "policy.approve"] },
  {
    area: "connectors_restrictions",
    permissions: [
      "connector.read",
      "connector.write",
      "restriction.read",
      "restriction.approve",
      "enforcement.halt",
      "restriction.network_wide",
    ],
  },
  { area: "keys", permissions: ["apikey.read", "apikey.write"] },
] as const satisfies readonly { area: string; permissions: readonly Permission[] }[];

export const OWNER_ONLY: readonly Permission[] = ["org.delete", "restriction.network_wide"];

export const ORGANIZATION_WIDE: readonly Permission[] = [
  "org.update",
  "org.delete",
  "member.invite",
  "member.update",
  "member.remove",
  "member.roles",
  "apikey.read",
  "apikey.write",
  "support.grant",
  "restriction.network_wide",
];

const READ: Permission[] = [
  "org.read",
  "member.read",
  "project.read",
  "agent.read",
  "event.read",
  "policy.read",
  "connector.read",
  "restriction.read",
];

const MATRIX: Record<Role, ReadonlySet<Permission>> = {
  owner: new Set(PERMISSIONS),
  admin: new Set(PERMISSIONS.filter((item) => item !== "org.delete" && item !== "restriction.network_wide")),
  security_analyst: new Set<Permission>([...READ, "event.export", "audit.read"]),
  developer: new Set<Permission>([
    ...READ,
    "project.write",
    "agent.enroll",
    "policy.write",
    "connector.write",
  ]),
  publisher: new Set<Permission>([...READ, "policy.write", "policy.publish", "restriction.approve"]),
  read_only: new Set<Permission>(READ),
};

export interface PermissionSubject {
  role: string;
  permissions?: readonly string[] | null;
}

export function isRole(value: string): value is Role {
  return (ROLES as readonly string[]).includes(value);
}

export function isPermission(value: string): value is Permission {
  return (PERMISSIONS as readonly string[]).includes(value);
}

export function rolePermissions(role: string): Permission[] {
  return isRole(role) ? PERMISSIONS.filter((item) => MATRIX[role].has(item)) : [];
}

export function permissionsOf(subject: string | PermissionSubject | null | undefined): Permission[] {
  if (subject === null || subject === undefined) {
    return [];
  }
  if (typeof subject === "string") {
    return rolePermissions(subject);
  }
  if (Array.isArray(subject.permissions)) {
    const held = new Set(subject.permissions);
    return PERMISSIONS.filter((item) => held.has(item));
  }
  return rolePermissions(subject.role);
}

export function can(subject: string | PermissionSubject | null | undefined, permission: Permission): boolean {
  if (subject === null || subject === undefined) {
    return false;
  }
  if (typeof subject !== "string" && Array.isArray(subject.permissions)) {
    return subject.permissions.includes(permission);
  }
  const role = typeof subject === "string" ? subject : subject.role;
  return isRole(role) && MATRIX[role].has(permission);
}

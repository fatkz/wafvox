import type { BrowserContext, Route } from "@playwright/test";
import { ORG } from "./backend";
import { AREAS, ROLES, rolePermissions } from "../../lib/permissions";

type Json = Record<string, unknown>;

const NOW = "2026-12-18T09:00:00Z";
export const TEAM_ENVIRONMENT = "e1";

export interface TeamCall {
  method: string;
  path: string;
  body: Json | null;
}

export interface TeamRole {
  id: string;
  name: string;
  description: string;
  permissions: string[];
  members: number;
  invitations: number;
  created_at: string;
  updated_at: string;
}

export interface TeamPerson {
  user_id: string;
  email: string;
  name: string;
  role: string;
  custom_role_id: string | null;
  custom_role_name: string | null;
  environment_id: string | null;
  environment_name: string | null;
  joined_at: string;
  mfa_enabled: boolean;
  last_sign_in_at: string | null;
}

function person(user: string, email: string, name: string, role: string): TeamPerson {
  return {
    user_id: user,
    email,
    name,
    role,
    custom_role_id: null,
    custom_role_name: null,
    environment_id: null,
    environment_name: null,
    joined_at: NOW,
    mfa_enabled: role === "owner",
    last_sign_in_at: role === "owner" ? NOW : null,
  };
}

export class TeamMock {
  calls: TeamCall[] = [];
  forbidden = false;
  refusal: { pattern: RegExp; status: number; code: string } | null = null;
  roles: TeamRole[] = [];
  members: TeamPerson[] = [
    person("u1", "operator@example.com", "Dana Operator", "owner"),
    person("u2", "analyst@example.com", "Sam Analyst", "security_analyst"),
  ];
  invitations: Json[] = [];
  private sequence = 0;

  find(method: string, pattern: RegExp): TeamCall[] {
    return this.calls.filter((call) => call.method === method && pattern.test(call.path));
  }

  role(name: string, permissions: string[], description = ""): TeamRole {
    this.sequence += 1;
    const role: TeamRole = {
      id: `role-${this.sequence}`,
      name,
      description,
      permissions,
      members: 0,
      invitations: 0,
      created_at: NOW,
      updated_at: NOW,
    };
    this.roles.push(role);
    return role;
  }

  async install(context: BrowserContext): Promise<void> {
    await context.route(/\/api\/v1\/orgs\/[^/]+\/(members|invitations|roles)(\/|$|\?)/, (route) =>
      this.handle(route),
    );
  }

  private answer(route: Route, body: unknown, status = 200) {
    return route.fulfill({
      status,
      contentType: "application/json; charset=utf-8",
      body: JSON.stringify(body),
    });
  }

  private refuse(route: Route, status: number, code: string) {
    return this.answer(route, { error: "error", code, request_id: "req-team-1" }, status);
  }

  private count() {
    for (const role of this.roles) {
      role.members = this.members.filter((item) => item.custom_role_id === role.id).length;
      role.invitations = this.invitations.filter((item) => item.custom_role_id === role.id).length;
    }
  }

  private assign(
    target: { role: string; custom_role_id: string | null; custom_role_name: string | null },
    body: Json,
  ) {
    if (typeof body.role === "string") {
      target.role = body.role;
      target.custom_role_id = null;
      target.custom_role_name = null;
    }
    if (typeof body.role_id === "string") {
      const role = this.roles.find((item) => item.id === body.role_id);
      target.role = "custom";
      target.custom_role_id = role?.id ?? null;
      target.custom_role_name = role?.name ?? null;
    }
  }

  private async handle(route: Route): Promise<void> {
    const request = route.request();
    const url = new URL(request.url());
    const method = request.method();
    const path = url.pathname.split("/").slice(5).join("/");
    let body: Json | null = null;
    try {
      body = request.postData() ? (JSON.parse(request.postData() ?? "") as Json) : null;
    } catch {
      body = null;
    }
    this.calls.push({ method, path, body });
    if (!url.pathname.includes(ORG)) {
      return this.answer(route, path === "roles" ? { areas: AREAS, built_in: [], custom: [] } : []);
    }
    if (this.forbidden) {
      return this.refuse(route, 403, "PERMISSION_DENIED");
    }
    if (this.refusal?.pattern.test(`${method} ${path}`)) {
      return this.refuse(route, this.refusal.status, this.refusal.code);
    }
    this.count();
    if (path === "roles" && method === "GET") {
      return this.answer(route, {
        areas: AREAS,
        built_in: ROLES.map((id) => ({ id, permissions: rolePermissions(id) })),
        custom: this.roles,
      });
    }
    if (path === "roles" && method === "POST") {
      const name = String(body?.name ?? "").trim();
      if (this.roles.some((item) => item.name.toLowerCase() === name.toLowerCase())) {
        return this.refuse(route, 409, "ROLE_NAME_TAKEN");
      }
      const role = this.role(name, (body?.permissions as string[]) ?? [], String(body?.description ?? ""));
      return this.answer(route, role, 201);
    }
    const roleMatch = path.match(/^roles\/([^/]+)$/);
    if (roleMatch) {
      const role = this.roles.find((item) => item.id === roleMatch[1]);
      if (!role) {
        return this.refuse(route, 404, "ROLE_UNKNOWN");
      }
      if (method === "DELETE") {
        if (role.members > 0 || role.invitations > 0) {
          return this.refuse(route, 409, "ROLE_IN_USE");
        }
        this.roles = this.roles.filter((item) => item !== role);
        return this.answer(route, { deleted: true });
      }
      Object.assign(role, body ?? {}, { updated_at: NOW });
      return this.answer(route, role);
    }
    if (path === "members" && method === "GET") {
      return this.answer(route, this.members);
    }
    const memberMatch = path.match(/^members\/([^/]+)$/);
    if (memberMatch) {
      const member = this.members.find((item) => item.user_id === memberMatch[1]);
      if (!member) {
        return this.refuse(route, 404, "MEMBER_UNKNOWN");
      }
      if (method === "DELETE") {
        this.members = this.members.filter((item) => item !== member);
        return this.answer(route, { removed: true });
      }
      this.assign(member, body ?? {});
      if (body && "environment_id" in body) {
        member.environment_id = (body.environment_id as string | null) ?? null;
        member.environment_name = member.environment_id === null ? null : "production";
      }
      return this.answer(route, member);
    }
    if (path === "invitations" && method === "GET") {
      return this.answer(route, this.invitations);
    }
    if (path === "invitations" && method === "POST") {
      this.sequence += 1;
      const invitation: Json & {
        role: string;
        custom_role_id: string | null;
        custom_role_name: string | null;
      } = {
        id: `inv-${this.sequence}`,
        email: body?.email,
        role: "read_only",
        custom_role_id: null,
        custom_role_name: null,
        environment_id: (body?.environment_id as string | undefined) ?? null,
        environment_name: body?.environment_id ? "production" : null,
        invited_by: "u1",
        created_at: NOW,
        expires_at: "2026-12-25T09:00:00Z",
      };
      this.assign(invitation, body ?? {});
      this.invitations.push(invitation);
      return this.answer(route, invitation, 201);
    }
    const invitationMatch = path.match(/^invitations\/([^/]+)$/);
    if (invitationMatch && method === "DELETE") {
      this.invitations = this.invitations.filter((item) => item.id !== invitationMatch[1]);
      return this.answer(route, { revoked: true });
    }
    return this.refuse(route, 404, "NOT_FOUND");
  }
}

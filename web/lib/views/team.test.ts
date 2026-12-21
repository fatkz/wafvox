import assert from "node:assert/strict";
import { test } from "node:test";
import type { Member, TeamCustomRole } from "../api/types.ts";
import { AREAS, PERMISSIONS, can, permissionsOf, rolePermissions } from "../permissions.ts";
import {
  grantable,
  inviteBody,
  manageable,
  memberChange,
  roleChoices,
  roleLabel,
  roleProblems,
  rolePayload,
  roleValue,
} from "./team.ts";

const ENV = "44444444-4444-4444-8444-444444444444";

const custom = (id: string, permissions: string[], name = "Custom " + id): TeamCustomRole => ({
  id,
  name,
  description: "",
  permissions,
  members: 0,
  invitations: 0,
  created_at: "2026-12-18T09:00:00Z",
  updated_at: "2026-12-18T09:00:00Z",
});

const person = (over: Partial<Member>): Member => ({
  user_id: "u9",
  email: "someone@example.com",
  name: "Someone",
  role: "read_only",
  custom_role_id: null,
  custom_role_name: null,
  environment_id: null,
  environment_name: null,
  joined_at: "2026-12-18T09:00:00Z",
  mfa_enabled: false,
  last_sign_in_at: null,
  ...over,
});

test("the permission check uses the server list first and the built-in matrix only as a fallback", () => {
  const reader = { role: "custom", permissions: ["org.read", "event.read", "restriction.read"] };
  assert.equal(can(reader, "event.read"), true);
  assert.equal(can(reader, "event.export"), false);
  assert.equal(can({ role: "owner", permissions: ["org.read"] }, "org.update"), false);
  assert.equal(can({ role: "owner" }, "org.update"), true);
  assert.equal(can({ role: "owner", permissions: null }, "member.roles"), true);
  assert.equal(can({ role: "custom" }, "org.read"), false);
  assert.equal(can("read_only", "policy.write"), false);
  assert.equal(can(null, "org.read"), false);
  assert.equal(can(undefined, "org.read"), false);
  assert.deepEqual(permissionsOf({ role: "custom", permissions: ["restriction.read", "nope", "org.read"] }), [
    "org.read",
    "restriction.read",
  ]);
  assert.deepEqual(permissionsOf("publisher"), rolePermissions("publisher"));
  assert.equal(can("admin", "member.roles"), true);
  assert.equal(can("security_analyst", "member.roles"), false);
});

test("the areas cover every permission exactly once", () => {
  const listed = AREAS.flatMap((area) => [...area.permissions]);
  assert.equal(listed.length, PERMISSIONS.length);
  assert.deepEqual([...listed].sort(), [...PERMISSIONS].sort());
});

test("a custom role is shown by its name and a built-in role by its translated label", () => {
  const label = (prefix: string, value: string) => `${prefix}:${value}`;
  assert.equal(roleLabel(label, { role: "developer" }), "role:developer");
  assert.equal(roleLabel(label, { role: "custom", role_name: "Incident reader" }), "Incident reader");
  assert.equal(roleLabel(label, { role: "custom", custom_role_name: "Night shift" }), "Night shift");
  assert.equal(roleLabel(label, { role: "custom" }), "custom");
});

test("role values round-trip built-in names and custom identifiers", () => {
  assert.equal(roleValue("developer"), "developer");
  assert.equal(roleValue("custom", "r1"), "custom:r1");
  assert.deepEqual(inviteBody(" a@example.com ", "developer", ""), {
    email: "a@example.com",
    role: "developer",
  });
  assert.deepEqual(inviteBody("a@example.com", "custom:r1", ENV), {
    email: "a@example.com",
    role_id: "r1",
    environment_id: ENV,
  });
});

test("role choices mark roles that would grant more than the actor holds", () => {
  const roles = [custom("r1", ["event.read"]), custom("r2", ["event.read", "policy.write"])];
  const manager = { role: "custom", permissions: ["org.read", "member.read", "member.invite", "event.read"] };
  const choices = roleChoices(manager, roles);
  const allowed = choices.filter((item) => item.allowed).map((item) => item.value);
  assert.deepEqual(allowed, ["custom:r1"]);
  assert.equal(
    choices.some((item) => item.value === "owner"),
    false,
  );
  const admin = roleChoices({ role: "admin" }, roles);
  assert.equal(
    admin.some((item) => item.value === "owner"),
    false,
  );
  assert.deepEqual(
    admin.filter((item) => item.allowed).map((item) => item.value),
    ["admin", "security_analyst", "developer", "publisher", "read_only", "custom:r1", "custom:r2"],
  );
  const owner = roleChoices({ role: "owner" }, roles);
  assert.equal(owner[0]?.value, "owner");
  assert.equal(
    owner.every((item) => item.allowed),
    true,
  );
  assert.equal(owner.find((item) => item.value === "custom:r2")?.name, "Custom r2");
  assert.equal(owner.find((item) => item.value === "custom:r2")?.builtIn, false);
});

test("member changes send only what changed", () => {
  const scoped = person({ role: "custom", custom_role_id: "r1", environment_id: ENV });
  assert.equal(memberChange(scoped, "custom:r1", ENV), null);
  assert.deepEqual(memberChange(scoped, "custom:r1", ""), { environment_id: null });
  assert.deepEqual(memberChange(scoped, "developer", ENV), { role: "developer" });
  assert.deepEqual(memberChange(person({}), "custom:r2", ENV), { role_id: "r2", environment_id: ENV });
  assert.deepEqual(memberChange(person({}), "read_only", ""), null);
});

test("an actor manages only members whose access it fully holds and never itself", () => {
  const roles = [custom("r1", ["event.read"])];
  const admin = { role: "admin" };
  assert.equal(manageable(admin, "u1", person({ user_id: "u1", role: "admin" }), roles), false);
  assert.equal(manageable(admin, "u1", person({ role: "owner" }), roles), false);
  assert.equal(manageable({ role: "owner" }, "u1", person({ role: "owner" }), roles), true);
  assert.equal(manageable(admin, "u1", person({ role: "developer" }), roles), true);
  const manager = { role: "custom", permissions: ["org.read", "member.read", "member.update", "event.read"] };
  assert.equal(manageable(manager, "u1", person({ role: "read_only" }), roles), false);
  assert.equal(manageable(manager, "u1", person({ role: "custom", custom_role_id: "r1" }), roles), true);
  assert.equal(manageable(manager, "u1", person({ role: "custom", custom_role_id: "gone" }), roles), false);
  assert.equal(manageable({ role: "read_only" }, "u1", person({ role: "read_only" }), roles), false);
});

test("only held permissions can be granted and owner-only ones need the owner", () => {
  assert.equal(grantable({ role: "admin" }, "event.read"), true);
  assert.equal(grantable({ role: "admin" }, "org.delete"), false);
  assert.equal(grantable({ role: "admin" }, "restriction.network_wide"), false);
  assert.equal(grantable({ role: "owner" }, "org.delete"), true);
  assert.equal(
    grantable({ role: "custom", permissions: ["org.read", "member.roles", "event.read"] }, "event.export"),
    false,
  );
  assert.equal(grantable({ role: "owner" }, "not.a.permission"), false);
});

test("the role form is validated and only changed fields are sent", () => {
  assert.deepEqual(roleProblems({ name: " ", description: "", permissions: [] }), ["name", "permissions"]);
  assert.deepEqual(
    roleProblems({ name: "x".repeat(61), description: "d".repeat(201), permissions: ["event.read"] }),
    ["name", "description"],
  );
  assert.deepEqual(roleProblems({ name: "Readers", description: "", permissions: ["event.read"] }), []);
  assert.deepEqual(
    rolePayload({ name: " Readers ", description: "", permissions: ["restriction.read", "event.read"] }),
    {
      name: "Readers",
      description: "",
      permissions: ["event.read", "restriction.read"],
    },
  );
  const stored = custom("r1", ["event.read"], "Readers");
  assert.equal(rolePayload({ name: "Readers", description: "", permissions: ["event.read"] }, stored), null);
  assert.deepEqual(
    rolePayload({ name: "Readers", description: "", permissions: ["event.read", "event.export"] }, stored),
    {
      permissions: ["event.read", "event.export"],
    },
  );
  assert.deepEqual(
    rolePayload({ name: "Analysts", description: "Night shift", permissions: ["event.read"] }, stored),
    {
      name: "Analysts",
      description: "Night shift",
    },
  );
});

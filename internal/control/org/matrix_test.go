package org_test

import (
	"strings"
	"testing"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

type fixture struct {
	t      *testing.T
	w      *world
	tenant coretest.Tenant
	owner  *coretest.Client
}

func newFixture(t *testing.T, w *world) *fixture {
	t.Helper()
	tenant := coretest.NewTenant(t, w.app)
	return &fixture{t: t, w: w, tenant: tenant, owner: w.login(t, tenant.UserID)}
}

func (f *fixture) member(role string) string {
	f.t.Helper()
	return coretest.NewMember(f.t, f.w.app, f.tenant, role).UserID
}

type route struct {
	name       string
	method     string
	permission string
	ownerOnly  bool
	success    int
	audited    int
	prepare    func(f *fixture) (string, any)
}

func routes() []route {
	return []route{
		{"organization read", "GET", core.OrgRead, false, 200, 0, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID), nil
		}},
		{"organization name", "PATCH", core.OrgUpdate, false, 200, 1, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID), map[string]string{"name": coretest.Unique("Name")}
		}},
		{"member list", "GET", core.MemberRead, false, 200, 0, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID) + "/members", nil
		}},
		{"role change", "PATCH", core.MemberUpdate, false, 200, 1, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID) + "/members/" + f.member(core.RoleReadOnly), map[string]string{"role": core.RoleDeveloper}
		}},
		{"owner promotion", "PATCH", core.MemberUpdate, true, 200, 1, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID) + "/members/" + f.member(core.RoleReadOnly), map[string]string{"role": core.RoleOwner}
		}},
		{"owner demotion", "PATCH", core.MemberUpdate, true, 200, 1, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID) + "/members/" + f.member(core.RoleOwner), map[string]string{"role": core.RoleAdmin}
		}},
		{"member removal", "DELETE", core.MemberRemove, false, 200, 1, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID) + "/members/" + f.member(core.RoleReadOnly), nil
		}},
		{"owner removal", "DELETE", core.MemberRemove, true, 200, 1, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID) + "/members/" + f.member(core.RoleOwner), nil
		}},
		{"invitation", "POST", core.MemberInvite, false, 201, 1, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID) + "/invitations", map[string]string{"email": coretest.Email("invitee"), "role": core.RoleDeveloper}
		}},
		{"owner invitation", "POST", core.MemberInvite, true, 201, 1, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID) + "/invitations", map[string]string{"email": coretest.Email("invitee"), "role": core.RoleOwner}
		}},
		{"invitation list", "GET", core.MemberInvite, false, 200, 0, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID) + "/invitations", nil
		}},
		{"invitation revocation", "DELETE", core.MemberInvite, false, 200, 1, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID) + "/invitations/" + invite(f.t, f.owner, f.tenant.OrgID, coretest.Email("invitee"), core.RoleReadOnly).ID, nil
		}},
		{"key issuance", "POST", core.KeyWrite, false, 201, 1, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID) + "/api-keys", map[string]any{"name": "ci", "permissions": []string{core.AuditRead}, "expires_in_days": 30}
		}},
		{"key list", "GET", core.KeyRead, false, 200, 0, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID) + "/api-keys", nil
		}},
		{"key revocation", "DELETE", core.KeyWrite, false, 200, 1, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID) + "/api-keys/" + issue(f.t, f.owner, f.tenant.OrgID, 30, core.AuditRead).ID, nil
		}},
		{"audit log", "GET", core.AuditRead, false, 200, 0, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID) + "/audit", nil
		}},
		{"organization deletion", "DELETE", core.OrgDelete, false, 200, 2, func(f *fixture) (string, any) {
			return base(f.tenant.OrgID), map[string]string{"confirm_slug": slugOf(f.t, f.owner, f.tenant.OrgID), "reason": "test teardown"}
		}},
	}
}

func TestPermissionMatrixMatchesRoles(t *testing.T) {
	w := newWorld(t)
	for _, role := range core.Roles {
		t.Run(role, func(t *testing.T) {
			f := newFixture(t, w)
			actor := w.login(t, f.member(role))
			for _, item := range routes() {
				path, body := item.prepare(f)
				before := w.auditCount(t, f.tenant)
				got := actor.Do(item.method, path, body)
				written := w.auditCount(t, f.tenant) - before
				allowed := core.Allowed(role, item.permission) && (!item.ownerOnly || role == core.RoleOwner)
				if allowed {
					if got.Status != item.success || written != item.audited {
						t.Errorf("for role %s, %s: expected %d and %d audit rows, saw %d and %d rows %s", role, item.name, item.success, item.audited, got.Status, written, got.Body)
					}
					continue
				}
				code := got.Code()
				if got.Status != 403 || code != "PERMISSION_DENIED" && code != "OWNER_REQUIRED" || written != 0 {
					t.Errorf("for role %s, %s should have been rejected: %d %s, %d audit rows", role, item.name, got.Status, got.Body, written)
				}
				if item.ownerOnly && core.Allowed(role, item.permission) && code != "OWNER_REQUIRED" {
					t.Errorf("for role %s, %s should have been rejected by the owner rule: %s", role, item.name, got.Body)
				}
			}
		})
	}
	t.Run("billing", func(t *testing.T) {
		const removed = "billing"
		for _, role := range core.Roles {
			if role == removed {
				t.Fatal("the removed role is still listed")
			}
		}
		for _, permission := range core.Permissions {
			if core.Allowed(removed, permission) {
				t.Errorf("the removed role still grants %s", permission)
			}
		}
		f := newFixture(t, w)
		member := f.member(core.RoleDeveloper)
		before := w.auditCount(t, f.tenant)
		expect(t, f.owner.Do("POST", base(f.tenant.OrgID)+"/invitations", map[string]string{"email": coretest.Email("removed"), "role": removed}), 400, "ROLE_INVALID")
		expect(t, f.owner.Do("PATCH", base(f.tenant.OrgID)+"/members/"+member, map[string]string{"role": removed}), 400, "ROLE_INVALID")
		if written := w.auditCount(t, f.tenant) - before; written != 0 {
			t.Fatalf("refused requests for the removed role wrote %d audit rows", written)
		}
		if role := roleOf(t, f.owner, f.tenant.OrgID, member); role != core.RoleDeveloper {
			t.Fatalf("a refused role change altered the member: %q", role)
		}
	})
}

func TestEveryRoleCanLeave(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	for _, role := range core.Roles {
		user := f.member(role)
		client := w.login(t, user)
		got := client.Do("DELETE", base(f.tenant.OrgID)+"/members/"+user, nil)
		expect(t, got, 200, "")
		expect(t, client.Do("GET", base(f.tenant.OrgID), nil), 404, "ORGANIZATION_UNKNOWN")
		if roleOf(t, f.owner, f.tenant.OrgID, user) != "" {
			t.Fatalf("member with role %s stayed in the list after leaving", role)
		}
	}
}

func TestOutsidersLearnNothingAboutOrganization(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	other := coretest.NewTenant(t, w.app)
	outsider := w.login(t, other.UserID)
	anonymous := w.guest(t)
	name := "Test Organization"
	for _, item := range routes() {
		path, body := item.prepare(f)
		before := w.auditCount(t, f.tenant)
		got := outsider.Do(item.method, path, body)
		unknown := outsider.Do(item.method, strings.Replace(path, f.tenant.OrgID, randomUUID(), 1), body)
		if got.Status != 404 || got.Code() != "ORGANIZATION_UNKNOWN" || stripped(t, got) != stripped(t, unknown) {
			t.Errorf("%s: response for a foreign member can be told apart from a random ID: %d %s / %d %s", item.name, got.Status, got.Body, unknown.Status, unknown.Body)
		}
		if strings.Contains(string(got.Body), name) || strings.Contains(string(got.Body), f.tenant.Email) {
			t.Errorf("%s: response leaks organization information: %s", item.name, got.Body)
		}
		if got := anonymous.Do(item.method, path, body); got.Status != 401 || got.Code() != "SESSION_REQUIRED" {
			t.Errorf("%s: request without session %d %s", item.name, got.Status, got.Body)
		}
		if written := w.auditCount(t, f.tenant) - before; written != 0 {
			t.Errorf("%s: foreign request wrote %d audit rows", item.name, written)
		}
	}
	malformed := outsider.Do("GET", "/api/v1/orgs/invalid/members", nil)
	expect(t, malformed, 404, "ORGANIZATION_UNKNOWN")
	var seen struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	got := f.owner.Do("GET", base(f.tenant.OrgID), nil)
	expect(t, got, 200, "")
	got.JSON(t, &seen)
	if seen.Name != name || seen.Status != "active" {
		t.Fatalf("foreign requests changed the organization: %s", got.Body)
	}
}

package org_test

import (
	"bytes"
	"strconv"
	"testing"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func TestTenantsCannotReachEachOthersObjects(t *testing.T) {
	w := newWorld(t)
	a, b := newFixture(t, w), newFixture(t, w)
	orgA, orgB := a.tenant.OrgID, b.tenant.OrgID
	memberB := b.member(core.RoleDeveloper)
	guestEmail := coretest.Email("guest")
	invitationB := invite(t, b.owner, orgB, guestEmail, core.RoleAdmin)
	tokenB := w.invitationToken(t, guestEmail)
	keyB := issue(t, b.owner, orgB, 30, core.AuditRead)
	siteB := coretest.NewSite(t, w.app, b.tenant, coretest.Unique("shop")+".example.com")
	auditB := auditLog(t, b.owner, orgB, "?limit=200")
	before := w.auditCount(t, b.tenant)
	unknown := randomUUID()
	same := func(method, path, other string, body any, status int, code string) {
		t.Helper()
		got, baseline := a.owner.Do(method, path, body), a.owner.Do(method, other, body)
		expect(t, got, status, code)
		if stripped(t, got) != stripped(t, baseline) {
			t.Fatalf("%s %s response can be told apart from a random ID: %s / %s", method, path, got.Body, baseline.Body)
		}
	}
	same("PATCH", base(orgA)+"/members/"+memberB, base(orgA)+"/members/"+unknown, map[string]string{"role": core.RoleAdmin}, 404, "MEMBER_UNKNOWN")
	same("PATCH", base(orgA)+"/members/"+b.tenant.UserID, base(orgA)+"/members/"+unknown, map[string]string{"role": core.RoleAdmin}, 404, "MEMBER_UNKNOWN")
	same("DELETE", base(orgA)+"/members/"+memberB, base(orgA)+"/members/"+unknown, nil, 404, "MEMBER_UNKNOWN")
	same("DELETE", base(orgA)+"/members/"+b.tenant.UserID, base(orgA)+"/members/"+unknown, nil, 404, "MEMBER_UNKNOWN")
	same("DELETE", base(orgA)+"/invitations/"+invitationB.ID, base(orgA)+"/invitations/"+unknown, nil, 404, "INVITATION_UNKNOWN")
	same("DELETE", base(orgA)+"/api-keys/"+keyB.ID, base(orgA)+"/api-keys/"+unknown, nil, 404, "API_KEY_UNKNOWN")
	body := func(environment string) map[string]any {
		return map[string]any{"name": "ci", "permissions": []string{core.AuditRead}, "expires_in_days": 30, "environment_id": environment}
	}
	expect(t, a.owner.Do("POST", base(orgA)+"/api-keys", body(siteB.EnvironmentID)), 400, "ENVIRONMENT_UNKNOWN")
	expect(t, a.owner.Do("POST", base(orgA)+"/api-keys", body(unknown)), 400, "ENVIRONMENT_UNKNOWN")
	for _, query := range []string{"/members?after=" + memberB, "/invitations?after=" + invitationB.ID, "/api-keys?after=" + keyB.ID} {
		got := a.owner.Do("GET", base(orgA)+query, nil)
		expect(t, got, 200, "")
		if string(got.Body) != "[]" {
			t.Fatalf("%s returned data with another organization's cursor: %s", query, got.Body)
		}
	}
	lists := map[string][]string{
		"/members":     {memberB, b.tenant.UserID, b.tenant.Email},
		"/invitations": {invitationB.ID, guestEmail},
		"/api-keys":    {keyB.ID, keyB.Prefix},
		"/audit":       {orgB, keyB.ID, invitationB.ID, memberB, b.tenant.UserID},
	}
	invite(t, a.owner, orgA, coretest.Email("own"), core.RoleReadOnly)
	issue(t, a.owner, orgA, 30, core.AuditRead)
	for path, hidden := range lists {
		got := a.owner.Do("GET", base(orgA)+path+"?limit=200", nil)
		expect(t, got, 200, "")
		for _, value := range hidden {
			if bytes.Contains(got.Body, []byte(value)) {
				t.Fatalf("%s showed another organization's data: %s", path, value)
			}
		}
	}
	newest := auditB[0].ID
	for _, item := range auditLog(t, a.owner, orgA, "?before="+strconv.FormatInt(newest+1000, 10)) {
		for _, foreign := range auditB {
			if item.ID == foreign.ID {
				t.Fatalf("another organization's audit row was read with the cursor: %d", item.ID)
			}
		}
	}
	expect(t, a.owner.Do("POST", "/api/v1/invitations/accept", map[string]string{"token": tokenB}), 404, "INVITATION_INVALID")
	expect(t, a.owner.Do("GET", base(orgB), nil), 404, "ORGANIZATION_UNKNOWN")
	client := w.bearer(t, keyB.Key)
	expect(t, client.Do("GET", base(orgA)+"/audit", nil), 404, "ORGANIZATION_UNKNOWN")
	expect(t, client.Do("GET", base(orgB)+"/audit", nil), 200, "")
	keyA := issue(t, a.owner, orgA, 30, core.AuditRead)
	expect(t, w.bearer(t, keyA.Key).Do("GET", base(orgB)+"/audit", nil), 404, "ORGANIZATION_UNKNOWN")
	expect(t, lookup(w.guest(t), tokenB), 200, "")
	if roleOf(t, b.owner, orgB, memberB) != core.RoleDeveloper || roleOf(t, b.owner, orgB, b.tenant.UserID) != core.RoleOwner || roleOf(t, b.owner, orgB, a.tenant.UserID) != "" {
		t.Fatal("another organization's members changed")
	}
	if items := pending(t, b.owner, orgB); len(items) != 1 || items[0].ID != invitationB.ID {
		t.Fatalf("another organization's invitation changed: %+v", items)
	}
	if keys := keyList(t, b.owner, orgB, ""); len(keys) != 1 || keys[0].ID != keyB.ID {
		t.Fatalf("another organization's key changed: %+v", keys)
	}
	if w.auditCount(t, b.tenant) != before {
		t.Fatal("a row was written to another organization's audit log")
	}
}

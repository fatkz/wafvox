package org_test

import (
	"testing"

	"wafcore/internal/control/core"
)

func TestRemovingMemberRevokesKeysTheyCreated(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org := f.tenant.OrgID
	admin := f.member(core.RoleAdmin)
	adminClient := w.login(t, admin)
	theirs := issue(t, adminClient, org, 30, core.AuditRead)
	kept := issue(t, f.owner, org, 30, core.AuditRead)
	if got := w.bearer(t, theirs.Key).Do("GET", base(org)+"/audit", nil); got.Status != 200 {
		t.Fatalf("key does not work while the member is in the organization: %d %s", got.Status, got.Body)
	}
	expect(t, f.owner.Do("DELETE", base(org)+"/members/"+admin, nil), 200, "")
	if got := w.bearer(t, theirs.Key).Do("GET", base(org)+"/audit", nil); got.Status != 401 {
		t.Fatalf("removed member's key is still valid: %d %s", got.Status, got.Body)
	}
	if got := w.bearer(t, kept.Key).Do("GET", base(org)+"/audit", nil); got.Status != 200 {
		t.Fatalf("another member's key was revoked too: %d %s", got.Status, got.Body)
	}
	log := auditLog(t, f.owner, org, "?limit=1")
	if log[0].Action != "member.remove" || log[0].Summary["revoked_keys"] != float64(1) {
		t.Fatalf("audit row does not carry the number of revoked keys: %+v", log[0])
	}
}

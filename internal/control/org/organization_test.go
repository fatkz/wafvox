package org_test

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

type organization struct {
	ID        string    `json:"id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	Role      string    `json:"role"`
}

var utcStamp = regexp.MustCompile(`"created_at":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z"`)

func TestOrganizationReadAndRename(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org := f.tenant.OrgID
	got := f.owner.Do("GET", base(org), nil)
	expect(t, got, 200, "")
	var fields map[string]any
	got.JSON(t, &fields)
	var seen organization
	got.JSON(t, &seen)
	if len(fields) != 10 || fields["role_name"] != core.RoleOwner || fields["environment_id"] != nil || fields["custom_role_id"] != nil || len(fields["permissions"].([]any)) != len(core.Permissions) || seen.ID != org || seen.Name != "Test Organization" || seen.Status != "active" || seen.Role != core.RoleOwner || !strings.HasPrefix(seen.Slug, "organization-") || seen.CreatedAt.IsZero() || !utcStamp.Match(got.Body) {
		t.Fatalf("organization response: %s", got.Body)
	}
	reader := w.login(t, f.member(core.RoleReadOnly))
	got = reader.Do("GET", base(org), nil)
	expect(t, got, 200, "")
	got.JSON(t, &seen)
	if seen.Role != core.RoleReadOnly || seen.ID != org {
		t.Fatalf("organization seen by the read-only member: %s", got.Body)
	}
	expect(t, reader.Do("PATCH", base(org), map[string]string{"name": "Unauthorized"}), 403, "PERMISSION_DENIED")
	before := w.auditCount(t, f.tenant)
	bad := []struct {
		body any
		code string
	}{
		{map[string]string{}, "NAME_INVALID"},
		{map[string]string{"name": ""}, "NAME_INVALID"},
		{map[string]string{"name": "   "}, "NAME_INVALID"},
		{map[string]string{"name": strings.Repeat("a", 121)}, "NAME_INVALID"},
		{map[string]string{"name": "Line\nBreak"}, "NAME_INVALID"},
		{map[string]string{"name": "Name", "slug": "other-organization"}, "JSON_INVALID"},
		{map[string]string{"name": "Name", "status": "deleted"}, "JSON_INVALID"},
		{`{"name":"Name"}{"name":"Second"}`, "JSON_INVALID"},
	}
	for _, item := range bad {
		expect(t, f.owner.Do("PATCH", base(org), item.body), 400, item.code)
	}
	if w.auditCount(t, f.tenant) != before || slugOf(t, f.owner, org) != seen.Slug {
		t.Fatal("invalid request changed the organization")
	}
	got = f.owner.Do("PATCH", base(org), map[string]string{"name": "  New Organization Name  "})
	expect(t, got, 200, "")
	got.JSON(t, &seen)
	if seen.Name != "New Organization Name" || seen.ID != org || seen.Role != core.RoleOwner || seen.Status != "active" {
		t.Fatalf("rename response: %s", got.Body)
	}
	reader.Do("GET", base(org), nil).JSON(t, &seen)
	if seen.Name != "New Organization Name" {
		t.Fatalf("new name was not read: %+v", seen)
	}
	log := auditLog(t, f.owner, org, "?limit=1")
	if w.auditCount(t, f.tenant)-before != 1 || log[0].Action != "organization.update" || log[0].ActorType != "user" || log[0].ActorID != f.tenant.UserID || log[0].TargetType != "organization" || log[0].TargetID != org || log[0].Summary["name"] != "New Organization Name" {
		t.Fatalf("rename audit row: %+v", log[0])
	}
	expect(t, f.owner.Do("PATCH", base(org), map[string]string{"name": "New Organization Name"}), 200, "")
	if w.auditCount(t, f.tenant)-before != 1 {
		t.Fatal("an audit row was written for an unchanged name")
	}
	longest := strings.Repeat("é", 120)
	got = f.owner.Do("PATCH", base(org), map[string]string{"name": longest})
	expect(t, got, 200, "")
	got.JSON(t, &seen)
	if seen.Name != longest {
		t.Fatalf("120-character name was not accepted: %s", got.Body)
	}
}

func TestOrganizationDeleteRevokesEverything(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org := f.tenant.OrgID
	site := coretest.NewSite(t, w.app, f.tenant, coretest.Unique("shop")+".example.com")
	agents := []core.AgentIdentity{coretest.NewAgent(t, w.app, f.tenant, site), coretest.NewAgent(t, w.app, f.tenant, site)}
	kept := newFixture(t, w)
	keptSite := coretest.NewSite(t, w.app, kept.tenant, coretest.Unique("shop")+".example.com")
	keptAgent := coretest.NewAgent(t, w.app, kept.tenant, keptSite)
	keptKey := issue(t, kept.owner, kept.tenant.OrgID, 30, core.AuditRead)
	identify := func(serial string) coretest.Result {
		client := &coretest.Client{T: t, Handler: w.handler, Serial: serial}
		return client.Do("POST", "/agent/v1/identity", map[string]int{})
	}
	for _, agent := range append(agents, keptAgent) {
		expect(t, identify(agent.Serial), 200, "")
	}
	admin, reader := w.login(t, f.member(core.RoleAdmin)), w.login(t, f.member(core.RoleReadOnly))
	key := issue(t, f.owner, org, 30, core.AuditRead)
	expect(t, w.bearer(t, key.Key).Do("GET", base(org)+"/audit", nil), 200, "")
	email := coretest.Email("pending")
	invite(t, f.owner, org, email, core.RoleDeveloper)
	token := w.invitationToken(t, email)
	slug := slugOf(t, f.owner, org)
	keptSlug := slugOf(t, kept.owner, kept.tenant.OrgID)
	confirm := map[string]string{"confirm_slug": slug, "reason": "contract ended"}
	expect(t, admin.Do("DELETE", base(org), confirm), 403, "PERMISSION_DENIED")
	expect(t, reader.Do("DELETE", base(org), confirm), 403, "PERMISSION_DENIED")
	expect(t, kept.owner.Do("DELETE", base(org), confirm), 404, "ORGANIZATION_UNKNOWN")
	before := w.auditCount(t, f.tenant)
	bad := []struct {
		body any
		code string
	}{
		{map[string]string{"confirm_slug": slug + "x", "reason": "wrong name"}, "CONFIRMATION_MISMATCH"},
		{map[string]string{"confirm_slug": keptSlug, "reason": "another organization"}, "CONFIRMATION_MISMATCH"},
		{map[string]string{"confirm_slug": strings.ToUpper(slug), "reason": "uppercase"}, "CONFIRMATION_MISMATCH"},
		{map[string]string{"confirm_slug": "", "reason": "empty"}, "CONFIRMATION_MISMATCH"},
		{map[string]string{"reason": "unconfirmed"}, "CONFIRMATION_MISMATCH"},
		{map[string]string{"confirm_slug": slug}, "REASON_INVALID"},
		{map[string]string{"confirm_slug": slug, "reason": "  "}, "REASON_INVALID"},
		{map[string]string{"confirm_slug": slug, "reason": strings.Repeat("a", 251)}, "REASON_INVALID"},
		{map[string]string{"confirm_slug": slug, "reason": "extra field", "org_id": kept.tenant.OrgID}, "JSON_INVALID"},
	}
	for _, item := range bad {
		expect(t, f.owner.Do("DELETE", base(org), item.body), 400, item.code)
	}
	w.clock.Advance(11 * time.Minute)
	expect(t, f.owner.Do("DELETE", base(org), confirm), 403, "REAUTH_REQUIRED")
	if w.auditCount(t, f.tenant) != before || identify(agents[0].Serial).Status != 200 || slugOf(t, f.owner, org) != slug {
		t.Fatal("rejected deletion request affected the organization")
	}
	fresh := w.login(t, f.tenant.UserID)
	got := fresh.Do("DELETE", base(org), confirm)
	expect(t, got, 200, "")
	var body map[string]any
	got.JSON(t, &body)
	if len(body) != 1 || body["revoked_certificates"] != float64(2) {
		t.Fatalf("deletion response: %s", got.Body)
	}
	for _, agent := range agents {
		expect(t, identify(agent.Serial), 403, "AGENT_CERTIFICATE_REJECTED")
	}
	expect(t, identify(keptAgent.Serial), 200, "")
	for _, client := range []*coretest.Client{fresh, f.owner, admin, reader} {
		for _, path := range []string{"", "/members", "/invitations", "/api-keys", "/audit"} {
			expect(t, client.Do("GET", base(org)+path, nil), 404, "ORGANIZATION_UNKNOWN")
		}
		expect(t, client.Do("PATCH", base(org), map[string]string{"name": "Go Back"}), 404, "ORGANIZATION_UNKNOWN")
		expect(t, client.Do("DELETE", base(org), confirm), 404, "ORGANIZATION_UNKNOWN")
	}
	expect(t, w.bearer(t, key.Key).Do("GET", base(org)+"/audit", nil), 401, "API_KEY_INVALID")
	expect(t, lookup(w.guest(t), token), 404, "INVITATION_INVALID")
	expect(t, w.guest(t).Do("POST", "/api/v1/invitations/register", map[string]string{"token": token, "name": "Latecomer", "password": coretest.Password}), 404, "INVITATION_INVALID")
	var requested, deleted int
	var reason, status string
	w.row(t, org, f.tenant.UserID, "SELECT count(*) FILTER (WHERE action = 'organization.delete_request'), count(*) FILTER (WHERE action = 'organization.delete'), coalesce(max(reason) FILTER (WHERE action = 'organization.delete_request'), '') FROM waf.audit_log WHERE org_id = $1", []any{org}, &requested, &deleted, &reason)
	w.row(t, org, "", "SELECT status FROM waf.organizations WHERE id = $1", []any{org}, &status)
	if requested != 1 || deleted != 1 || reason != "contract ended" || status != "deleted" || w.auditCount(t, f.tenant)-before != 2 {
		t.Fatalf("deletion audit rows: request %d, deletion %d, reason %q, status %q", requested, deleted, reason, status)
	}
	expect(t, kept.owner.Do("GET", base(kept.tenant.OrgID), nil), 200, "")
	expect(t, w.bearer(t, keptKey.Key).Do("GET", base(kept.tenant.OrgID)+"/audit", nil), 200, "")
	if slugOf(t, kept.owner, kept.tenant.OrgID) != keptSlug {
		t.Fatal("another organization was affected")
	}
}

package org_test

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func TestEveryMutationWritesExactlyOneMaskedAuditRow(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org := f.tenant.OrgID
	email := coretest.Email("audit")
	expect(t, f.owner.Do("PATCH", base(org), map[string]string{"name": "Audited Organization"}), 200, "")
	first := invite(t, f.owner, org, email, core.RoleReadOnly)
	firstToken := w.invitationToken(t, email)
	second := invite(t, f.owner, org, email, core.RoleDeveloper)
	secondToken := w.invitationToken(t, email)
	expect(t, f.owner.Do("DELETE", base(org)+"/invitations/"+second.ID, nil), 200, "")
	key := issue(t, f.owner, org, 30, core.AuditRead, core.PolicyRead)
	expect(t, f.owner.Do("DELETE", base(org)+"/api-keys/"+key.ID, nil), 200, "")
	target := f.member(core.RoleReadOnly)
	expect(t, f.owner.Do("PATCH", base(org)+"/members/"+target, map[string]string{"role": core.RolePublisher}), 200, "")
	expect(t, f.owner.Do("DELETE", base(org)+"/members/"+target, nil), 200, "")
	rejected := []coretest.Result{
		f.owner.Do("PATCH", base(org)+"/members/"+f.tenant.UserID, map[string]string{"role": core.RoleAdmin}),
		f.owner.Do("DELETE", base(org)+"/members/"+target, nil),
		f.owner.Do("DELETE", base(org)+"/invitations/"+first.ID, nil),
		f.owner.Do("DELETE", base(org)+"/api-keys/"+key.ID, nil),
		f.owner.Do("POST", base(org)+"/invitations", map[string]string{"email": f.tenant.Email, "role": core.RoleAdmin}),
		f.owner.Do("PATCH", base(org), map[string]string{"name": ""}),
	}
	for _, got := range rejected {
		if got.Status < 400 {
			t.Fatalf("a request that should have been rejected was accepted: %d %s", got.Status, got.Body)
		}
	}
	raw := f.owner.Do("GET", base(org)+"/audit", nil)
	expect(t, raw, 200, "")
	log := auditLog(t, f.owner, org, "")
	want := []string{"member.remove", "member.update", "invitation.accept", "apikey.revoke", "apikey.create", "invitation.revoke", "invitation.create", "invitation.create", "organization.update", "organization.create"}
	if !slices.Equal(actions(log), want) {
		t.Fatalf("audit rows:\n%v\nexpected:\n%v", actions(log), want)
	}
	targets := []string{target, target, "", key.ID, key.ID, second.ID, second.ID, first.ID, org, org}
	kinds := []string{"user", "user", "invitation", "api_key", "api_key", "invitation", "invitation", "invitation", "organization", "organization"}
	for i, item := range log {
		actor := f.tenant.UserID
		if item.Action == "invitation.accept" {
			actor = target
		}
		if item.ActorType != "user" || item.ActorID != actor || item.TargetType != kinds[i] || targets[i] != "" && item.TargetID != targets[i] || item.At.IsZero() || item.At.Location() != time.UTC || item.Summary == nil || item.ID <= 0 {
			t.Fatalf("%s row is wrong: %+v", item.Action, item)
		}
		if i > 0 && item.ID >= log[i-1].ID {
			t.Fatalf("rows are not ordered newest to oldest: %d then %d", log[i-1].ID, item.ID)
		}
		if item.Action != "organization.create" && item.Action != "invitation.accept" && !item.At.Equal(w.clock.Now()) {
			t.Fatalf("time of the %s row does not come from the application clock: %v", item.Action, item.At)
		}
	}
	if log[1].Summary["from"] != core.RoleReadOnly || log[1].Summary["to"] != core.RolePublisher || log[0].Summary["role"] != core.RolePublisher || log[4].Summary["prefix"] != key.Prefix || log[3].Summary["prefix"] != key.Prefix || log[6].Summary["role"] != core.RoleDeveloper || log[8].Summary["name"] != "Audited Organization" {
		t.Fatalf("summaries do not carry the expected fields: %s", raw.Body)
	}
	for _, secret := range []string{key.Key, key.Key[14:], strings.TrimPrefix(firstToken, "inv_"), strings.TrimPrefix(secondToken, "inv_"), email, coretest.Password, "argon2"} {
		if bytes.Contains(raw.Body, []byte(secret)) {
			t.Fatalf("audit record contains secret data: %q", secret)
		}
	}
	var fields []map[string]any
	raw.JSON(t, &fields)
	for _, item := range fields {
		if len(item) != 9 {
			t.Fatalf("audit row fields: %v", item)
		}
		for _, name := range []string{"id", "at", "actor_type", "actor_id", "action", "target_type", "target_id", "summary", "reason"} {
			if _, ok := item[name]; !ok {
				t.Fatalf("audit row has no %s field: %v", name, item)
			}
		}
	}
}

func TestAuditPaginationIsStable(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org := f.tenant.OrgID
	other := newFixture(t, w)
	for range 7 {
		expect(t, f.owner.Do("PATCH", base(org), map[string]string{"name": coretest.Unique("Name")}), 200, "")
		expect(t, other.owner.Do("PATCH", base(other.tenant.OrgID), map[string]string{"name": coretest.Unique("Name")}), 200, "")
	}
	all := auditLog(t, f.owner, org, "?limit=200")
	if len(all) != 8 {
		t.Fatalf("audit row count %d", len(all))
	}
	if page := auditLog(t, f.owner, org, ""); len(page) != 8 {
		t.Fatalf("%d rows with the default limit", len(page))
	}
	var paged []int64
	query := "?limit=3"
	for round := range 5 {
		page := auditLog(t, f.owner, org, query)
		if len(page) > 3 {
			t.Fatalf("limit exceeded: %d", len(page))
		}
		if len(page) == 0 {
			break
		}
		for _, item := range page {
			paged = append(paged, item.ID)
		}
		query = "?limit=3&before=" + strconv.FormatInt(page[len(page)-1].ID, 10)
		if round == 0 {
			expect(t, f.owner.Do("PATCH", base(org), map[string]string{"name": coretest.Unique("Interleaved")}), 200, "")
		}
	}
	if len(paged) != len(all) {
		t.Fatalf("pagination returned %d rows, expected %d", len(paged), len(all))
	}
	for i, item := range all {
		if paged[i] != item.ID {
			t.Fatalf("pagination was affected by the interleaved row: %v", paged)
		}
		if i > 0 && item.ID >= all[i-1].ID {
			t.Fatalf("rows are not in descending ID order: %v", paged)
		}
	}
	if newest := auditLog(t, f.owner, org, "?limit=1"); len(newest) != 1 || newest[0].ID <= all[0].ID {
		t.Fatalf("interleaved row is not the newest row: %+v", newest)
	}
	foreign := auditLog(t, other.owner, other.tenant.OrgID, "?limit=200")
	for _, item := range foreign {
		for _, own := range all {
			if item.ID == own.ID {
				t.Fatalf("two organizations saw the same audit row: %d", item.ID)
			}
		}
		if item.TargetID == org || item.ActorID == f.tenant.UserID {
			t.Fatalf("another organization's row leaked: %+v", item)
		}
	}
	if page := auditLog(t, f.owner, org, "?before=1"); len(page) != 0 || page == nil {
		t.Fatalf("nothing should precede the oldest row: %v", page)
	}
	for _, query := range []string{"?limit=0", "?limit=x", "?limit=-1", "?before=x", "?before=0", "?before=-5", "?before=1.5"} {
		if got := f.owner.Do("GET", base(org)+"/audit"+query, nil); got.Status != 400 {
			t.Fatalf("status for %s is %d %s", query, got.Status, got.Body)
		}
	}
	if page := auditLog(t, f.owner, org, "?limit=100000"); len(page) != 9 {
		t.Fatalf("%d rows with a value above the upper limit", len(page))
	}
}

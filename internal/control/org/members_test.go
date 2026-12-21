package org_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func TestMemberListIsBoundedAndOrdered(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	expected := []string{f.tenant.UserID}
	for _, role := range []string{core.RoleAdmin, core.RoleDeveloper, core.RolePublisher, core.RoleReadOnly} {
		expected = append(expected, f.member(role))
	}
	protected := expected[1]
	ctx := context.Background()
	if err := w.app.AsUser(ctx, protected, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE waf.users SET mfa_enabled_at = $2 WHERE id = $1", protected, w.app.Now())
		return err
	}); err != nil {
		t.Fatalf("could not mark multi-factor sign-in: %v", err)
	}
	raw := f.owner.Do("GET", base(f.tenant.OrgID)+"/members", nil)
	expect(t, raw, 200, "")
	if strings.Contains(string(raw.Body), "argon2") || strings.Contains(string(raw.Body), "password") || strings.Contains(string(raw.Body), "mfa_secret") {
		t.Fatalf("member list contains a secret field: %s", raw.Body)
	}
	all := memberList(t, f.owner, f.tenant.OrgID, "")
	if len(all) != len(expected) {
		t.Fatalf("member count %d, expected %d", len(all), len(expected))
	}
	seen := map[string]member{}
	for i, item := range all {
		seen[item.UserID] = item
		if item.JoinedAt.IsZero() || item.JoinedAt.Location() != time.UTC || item.MFAEnabled != (item.UserID == protected) || item.Name == "" {
			t.Fatalf("member fields are incomplete: %+v", item)
		}
		if i > 0 && item.JoinedAt.Before(all[i-1].JoinedAt) {
			t.Fatalf("members are not in join order: %+v", all)
		}
	}
	first := seen[f.tenant.UserID]
	if all[0].UserID != f.tenant.UserID || first.Email != f.tenant.Email || first.Role != core.RoleOwner || first.Name != "Test Owner" {
		t.Fatalf("owner row is wrong: %+v", all[0])
	}
	for _, user := range expected {
		if _, ok := seen[user]; !ok {
			t.Fatalf("%s is not in the list", user)
		}
	}
	var paged []string
	query := "?limit=2"
	for range 4 {
		page := memberList(t, f.owner, f.tenant.OrgID, query)
		if len(page) > 2 {
			t.Fatalf("limit exceeded: %d", len(page))
		}
		if len(page) == 0 {
			break
		}
		for _, item := range page {
			paged = append(paged, item.UserID)
		}
		query = "?limit=2&after=" + page[len(page)-1].UserID
	}
	if len(paged) != len(all) {
		t.Fatalf("pagination returned %d members, expected %d", len(paged), len(all))
	}
	for i, item := range all {
		if paged[i] != item.UserID {
			t.Fatalf("pagination order differs from the full list: %v", paged)
		}
	}
	if page := memberList(t, f.owner, f.tenant.OrgID, "?after="+randomUUID()); len(page) != 0 || page == nil {
		t.Fatalf("unknown cursor should have returned an empty list: %v", page)
	}
	for _, query := range []string{"?limit=0", "?limit=-3", "?limit=on", "?after=invalid"} {
		if got := f.owner.Do("GET", base(f.tenant.OrgID)+"/members"+query, nil); got.Status != 400 {
			t.Fatalf("status for %s is %d %s", query, got.Status, got.Body)
		}
	}
	if page := memberList(t, f.owner, f.tenant.OrgID, "?limit=5000"); len(page) != len(all) {
		t.Fatalf("value above the upper limit should have been clamped: %d", len(page))
	}
}

func TestRoleChangeAppliesToExistingSession(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	user := f.member(core.RoleReadOnly)
	session := w.login(t, user)
	path := base(f.tenant.OrgID) + "/audit"
	expect(t, session.Do("GET", path, nil), 403, "PERMISSION_DENIED")
	got := f.owner.Do("PATCH", base(f.tenant.OrgID)+"/members/"+user, map[string]string{"role": core.RoleAnalyst})
	expect(t, got, 200, "")
	var changed member
	got.JSON(t, &changed)
	if changed.UserID != user || changed.Role != core.RoleAnalyst || changed.Email == "" {
		t.Fatalf("role change response: %s", got.Body)
	}
	expect(t, session.Do("GET", path, nil), 200, "")
	var seen struct {
		Role string `json:"role"`
	}
	session.Do("GET", base(f.tenant.OrgID), nil).JSON(t, &seen)
	if seen.Role != core.RoleAnalyst {
		t.Fatalf("existing session did not see the new role: %q", seen.Role)
	}
	expect(t, f.owner.Do("PATCH", base(f.tenant.OrgID)+"/members/"+user, map[string]string{"role": "billing"}), 400, "ROLE_INVALID")
	expect(t, f.owner.Do("PATCH", base(f.tenant.OrgID)+"/members/"+user, map[string]string{"role": core.RolePublisher}), 200, "")
	expect(t, session.Do("GET", path, nil), 403, "PERMISSION_DENIED")
	expect(t, session.Do("POST", base(f.tenant.OrgID)+"/invitations", map[string]string{"email": coretest.Email("x"), "role": core.RoleReadOnly}), 403, "PERMISSION_DENIED")
	expect(t, f.owner.Do("PATCH", base(f.tenant.OrgID)+"/members/"+user, map[string]string{"role": core.RoleAdmin}), 200, "")
	expect(t, session.Do("POST", base(f.tenant.OrgID)+"/invitations", map[string]string{"email": coretest.Email("x"), "role": core.RoleReadOnly}), 201, "")
}

func TestOnlyFreshOwnersTouchOwners(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org := f.tenant.OrgID
	admin, second, developer := f.member(core.RoleAdmin), f.member(core.RoleOwner), f.member(core.RoleDeveloper)
	adminClient := w.login(t, admin)
	before := w.auditCount(t, f.tenant)
	expect(t, adminClient.Do("PATCH", base(org)+"/members/"+second, map[string]string{"role": core.RoleAdmin}), 403, "OWNER_REQUIRED")
	expect(t, adminClient.Do("PATCH", base(org)+"/members/"+second, map[string]string{"role": core.RoleOwner}), 403, "OWNER_REQUIRED")
	expect(t, adminClient.Do("PATCH", base(org)+"/members/"+developer, map[string]string{"role": core.RoleOwner}), 403, "OWNER_REQUIRED")
	expect(t, adminClient.Do("PATCH", base(org)+"/members/"+admin, map[string]string{"role": core.RoleOwner}), 403, "SELF_ROLE_CHANGE")
	expect(t, adminClient.Do("DELETE", base(org)+"/members/"+second, nil), 403, "OWNER_REQUIRED")
	expect(t, adminClient.Do("POST", base(org)+"/invitations", map[string]string{"email": coretest.Email("owner"), "role": core.RoleOwner}), 403, "OWNER_REQUIRED")
	if roleOf(t, f.owner, org, second) != core.RoleOwner || roleOf(t, f.owner, org, developer) != core.RoleDeveloper || roleOf(t, f.owner, org, admin) != core.RoleAdmin {
		t.Fatal("admin could change ownership state")
	}
	if written := w.auditCount(t, f.tenant) - before; written != 0 {
		t.Fatalf("rejected requests wrote %d audit rows", written)
	}
	expect(t, adminClient.Do("PATCH", base(org)+"/members/"+developer, map[string]string{"role": core.RolePublisher}), 200, "")
	w.clock.Advance(11 * time.Minute)
	expect(t, f.owner.Do("PATCH", base(org)+"/members/"+developer, map[string]string{"role": core.RoleOwner}), 403, "REAUTH_REQUIRED")
	expect(t, f.owner.Do("PATCH", base(org)+"/members/"+second, map[string]string{"role": core.RoleAdmin}), 403, "REAUTH_REQUIRED")
	expect(t, f.owner.Do("DELETE", base(org)+"/members/"+second, nil), 403, "REAUTH_REQUIRED")
	expect(t, f.owner.Do("POST", base(org)+"/invitations", map[string]string{"email": coretest.Email("owner"), "role": core.RoleOwner}), 403, "REAUTH_REQUIRED")
	if roleOf(t, f.owner, org, second) != core.RoleOwner || roleOf(t, f.owner, org, developer) != core.RolePublisher {
		t.Fatal("ownership changed with stale verification")
	}
	expect(t, f.owner.Do("PATCH", base(org)+"/members/"+developer, map[string]string{"role": core.RoleDeveloper}), 200, "")
	expect(t, f.owner.Do("DELETE", base(org)+"/members/"+admin, nil), 200, "")
	fresh := w.login(t, f.tenant.UserID)
	expect(t, fresh.Do("PATCH", base(org)+"/members/"+developer, map[string]string{"role": core.RoleOwner}), 200, "")
	expect(t, fresh.Do("PATCH", base(org)+"/members/"+second, map[string]string{"role": core.RoleAdmin}), 200, "")
	if roleOf(t, fresh, org, developer) != core.RoleOwner || roleOf(t, fresh, org, second) != core.RoleAdmin {
		t.Fatal("newly verified owner could not change roles")
	}
	log := auditLog(t, fresh, org, "?limit=2")
	if log[0].Action != "member.update" || log[0].TargetID != second || log[0].Summary["from"] != core.RoleOwner || log[0].Summary["to"] != core.RoleAdmin || log[0].ActorID != f.tenant.UserID || log[0].TargetType != "user" {
		t.Fatalf("role change audit row: %+v", log[0])
	}
	if log[1].Summary["from"] != core.RoleDeveloper || log[1].Summary["to"] != core.RoleOwner || log[1].TargetID != developer {
		t.Fatalf("owner promotion audit row: %+v", log[1])
	}
}

func TestLastOwnerCannotBeDemotedOrRemoved(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org, first := f.tenant.OrgID, f.tenant.UserID
	before := w.auditCount(t, f.tenant)
	expect(t, f.owner.Do("PATCH", base(org)+"/members/"+first, map[string]string{"role": core.RoleAdmin}), 403, "SELF_ROLE_CHANGE")
	expect(t, f.owner.Do("DELETE", base(org)+"/members/"+first, nil), 409, "LAST_OWNER")
	if roleOf(t, f.owner, org, first) != core.RoleOwner || w.auditCount(t, f.tenant) != before {
		t.Fatal("last owner changed or an audit row was written")
	}
	expect(t, f.owner.Do("PATCH", base(org)+"/members/"+first, map[string]string{"role": core.RoleOwner}), 403, "SELF_ROLE_CHANGE")
	if w.auditCount(t, f.tenant) != before {
		t.Fatal("an audit row was written for a refused change")
	}
	second := f.member(core.RoleAdmin)
	secondClient := w.login(t, second)
	expect(t, f.owner.Do("PATCH", base(org)+"/members/"+second, map[string]string{"role": core.RoleOwner}), 200, "")
	unchanged := w.auditCount(t, f.tenant)
	expect(t, f.owner.Do("PATCH", base(org)+"/members/"+second, map[string]string{"role": core.RoleOwner}), 200, "")
	if w.auditCount(t, f.tenant) != unchanged {
		t.Fatal("an audit row was written for an unchanged role")
	}
	expect(t, secondClient.Do("PATCH", base(org)+"/members/"+first, map[string]string{"role": core.RoleAdmin}), 200, "")
	if roleOf(t, secondClient, org, first) != core.RoleAdmin || w.owners(t, f.tenant) != 1 {
		t.Fatal("first owner could not be demoted while a second owner exists")
	}
	expect(t, secondClient.Do("PATCH", base(org)+"/members/"+second, map[string]string{"role": core.RoleReadOnly}), 403, "SELF_ROLE_CHANGE")
	expect(t, secondClient.Do("DELETE", base(org)+"/members/"+second, nil), 409, "LAST_OWNER")
	expect(t, f.owner.Do("DELETE", base(org)+"/members/"+second, nil), 403, "OWNER_REQUIRED")
	expect(t, f.owner.Do("PATCH", base(org)+"/members/"+second, map[string]string{"role": core.RoleAdmin}), 403, "OWNER_REQUIRED")
	if w.owners(t, f.tenant) != 1 || roleOf(t, secondClient, org, second) != core.RoleOwner {
		t.Fatal("organization was left without an owner")
	}
	third := f.member(core.RoleOwner)
	expect(t, secondClient.Do("DELETE", base(org)+"/members/"+second, nil), 200, "")
	if w.owners(t, f.tenant) != 1 || roleOf(t, w.login(t, third), org, third) != core.RoleOwner {
		t.Fatal("owner count is wrong after leaving while another owner exists")
	}
}

func TestConcurrentOwnerChangesKeepExactlyOneOwner(t *testing.T) {
	w := newWorld(t)
	cases := []struct {
		name    string
		status  int
		code    string
		winners int
		owners  int
		build   func(org, self, other string) (string, string, any)
	}{
		{"mutual demotion", 403, "OWNER_REQUIRED", 1, 1, func(org, _, other string) (string, string, any) {
			return "PATCH", base(org) + "/members/" + other, map[string]string{"role": core.RoleAdmin}
		}},
		{"self-demotion at the same time", 403, "SELF_ROLE_CHANGE", 0, 2, func(org, self, _ string) (string, string, any) {
			return "PATCH", base(org) + "/members/" + self, map[string]string{"role": core.RoleAdmin}
		}},
		{"leaving at the same time", 409, "LAST_OWNER", 1, 1, func(org, self, _ string) (string, string, any) {
			return "DELETE", base(org) + "/members/" + self, nil
		}},
		{"mutual removal", 404, "ORGANIZATION_UNKNOWN", 1, 1, func(org, _, other string) (string, string, any) {
			return "DELETE", base(org) + "/members/" + other, nil
		}},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			for round := range 6 {
				f := newFixture(t, w)
				users := []string{f.tenant.UserID, f.member(core.RoleOwner)}
				clients := []*coretest.Client{f.owner, w.login(t, users[1])}
				results := make([]coretest.Result, 2)
				start := make(chan struct{})
				var group sync.WaitGroup
				for i := range 2 {
					group.Go(func() {
						method, path, body := item.build(f.tenant.OrgID, users[i], users[1-i])
						<-start
						results[i] = clients[i].Do(method, path, body)
					})
				}
				close(start)
				group.Wait()
				winners := 0
				for _, got := range results {
					if got.Status == 200 {
						winners++
						continue
					}
					if got.Status != item.status || got.Code() != item.code {
						t.Fatalf("round %d: losing request %d %s", round, got.Status, got.Body)
					}
				}
				if owners := w.owners(t, f.tenant); winners != item.winners || owners != item.owners {
					t.Fatalf("round %d: %d requests succeeded, %d owners remain", round, winners, owners)
				}
			}
		})
	}
}

func TestMemberRemovalAndLeaving(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org := f.tenant.OrgID
	reader, developer := f.member(core.RoleReadOnly), f.member(core.RoleDeveloper)
	readerClient := w.login(t, reader)
	expect(t, readerClient.Do("DELETE", base(org)+"/members/"+developer, nil), 403, "PERMISSION_DENIED")
	expect(t, readerClient.Do("DELETE", base(org)+"/members/"+randomUUID(), nil), 403, "PERMISSION_DENIED")
	expect(t, readerClient.Do("PATCH", base(org)+"/members/"+reader, map[string]string{"role": core.RoleAdmin}), 403, "PERMISSION_DENIED")
	before := w.auditCount(t, f.tenant)
	expect(t, readerClient.Do("DELETE", base(org)+"/members/"+reader, nil), 200, "")
	expect(t, readerClient.Do("GET", base(org), nil), 404, "ORGANIZATION_UNKNOWN")
	expect(t, readerClient.Do("DELETE", base(org)+"/members/"+reader, nil), 404, "ORGANIZATION_UNKNOWN")
	if roleOf(t, f.owner, org, reader) != "" || roleOf(t, f.owner, org, developer) != core.RoleDeveloper {
		t.Fatal("departed member stayed in the list or another member was affected")
	}
	log := auditLog(t, f.owner, org, "?limit=1")
	if w.auditCount(t, f.tenant)-before != 1 || log[0].Action != "member.remove" || log[0].ActorID != reader || log[0].TargetID != reader || log[0].Summary["self"] != true || log[0].Summary["role"] != core.RoleReadOnly {
		t.Fatalf("leave audit row: %+v", log[0])
	}
	expect(t, f.owner.Do("DELETE", base(org)+"/members/"+developer, nil), 200, "")
	log = auditLog(t, f.owner, org, "?limit=1")
	if log[0].Action != "member.remove" || log[0].ActorID != f.tenant.UserID || log[0].TargetID != developer || log[0].Summary["self"] != false {
		t.Fatalf("removal audit row: %+v", log[0])
	}
	expect(t, f.owner.Do("DELETE", base(org)+"/members/"+developer, nil), 404, "MEMBER_UNKNOWN")
	expect(t, f.owner.Do("DELETE", base(org)+"/members/"+randomUUID(), nil), 404, "MEMBER_UNKNOWN")
	expect(t, f.owner.Do("DELETE", base(org)+"/members/invalid", nil), 404, "MEMBER_UNKNOWN")
	expect(t, f.owner.Do("PATCH", base(org)+"/members/"+randomUUID(), map[string]string{"role": core.RoleAdmin}), 404, "MEMBER_UNKNOWN")
	expect(t, f.owner.Do("PATCH", base(org)+"/members/invalid", map[string]string{"role": core.RoleAdmin}), 404, "MEMBER_UNKNOWN")
	target := f.member(core.RoleReadOnly)
	expect(t, f.owner.Do("PATCH", base(org)+"/members/"+target, map[string]string{"role": "root"}), 400, "ROLE_INVALID")
	expect(t, f.owner.Do("PATCH", base(org)+"/members/"+target, map[string]string{}), 400, "CHANGE_REQUIRED")
	expect(t, f.owner.Do("PATCH", base(org)+"/members/"+target, map[string]any{"role": nil}), 400, "CHANGE_REQUIRED")
	expect(t, f.owner.Do("PATCH", base(org)+"/members/"+target, map[string]string{"role": core.RoleAdmin, "user_id": f.tenant.UserID}), 400, "JSON_INVALID")
	if roleOf(t, f.owner, org, target) != core.RoleReadOnly {
		t.Fatal("invalid request changed the role")
	}
}

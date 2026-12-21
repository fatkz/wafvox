package org_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

type looked struct {
	OrganizationName string `json:"organization_name"`
	Email            string `json:"email"`
	Role             string `json:"role"`
}

func lookup(client *coretest.Client, token string) coretest.Result {
	return client.Do("GET", "/api/v1/invitations/lookup?token="+token, nil)
}

func TestInvitationRegistersNewAccount(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org := f.tenant.OrgID
	email := coretest.Email("new")
	var responses []coretest.Result
	record := func(got coretest.Result) coretest.Result {
		responses = append(responses, got)
		return got
	}
	created := record(f.owner.Do("POST", base(org)+"/invitations", map[string]string{"email": "  " + strings.ToUpper(email) + " ", "role": core.RoleDeveloper}))
	expect(t, created, 201, "")
	var fields map[string]any
	created.JSON(t, &fields)
	if len(fields) != 8 || fields["custom_role_id"] != nil || fields["environment_id"] != nil || fields["id"] == nil || fields["email"] != email || fields["role"] != core.RoleDeveloper || fields["expires_at"] == nil {
		t.Fatalf("invitation response fields: %s", created.Body)
	}
	var invitation invited
	created.JSON(t, &invitation)
	if !invitation.ExpiresAt.Equal(w.clock.Now().Add(7*24*time.Hour)) || !core.UUID.MatchString(invitation.ID) {
		t.Fatalf("invitation expiry or ID is wrong: %s", created.Body)
	}
	letters := w.mailbox(t, email)
	if len(letters) != 1 || letters[0].Kind != "invitation" || !strings.Contains(letters[0].Subject, "Test Organization") || !strings.Contains(letters[0].Body, "Test Organization") {
		t.Fatalf("invitation message: %+v", letters)
	}
	token := w.invitationToken(t, email)
	list := record(f.owner.Do("GET", base(org)+"/invitations", nil))
	expect(t, list, 200, "")
	items := pending(t, f.owner, org)
	if len(items) != 1 || items[0].ID != invitation.ID || items[0].Email != email || items[0].Role != core.RoleDeveloper || items[0].InvitedBy != f.tenant.UserID || !items[0].CreatedAt.Equal(w.clock.Now()) {
		t.Fatalf("pending invitation list: %s", list.Body)
	}
	guest := w.guest(t)
	found := record(lookup(guest, token))
	expect(t, found, 200, "")
	var seen looked
	found.JSON(t, &seen)
	if seen.OrganizationName != "Test Organization" || seen.Email != email || seen.Role != core.RoleDeveloper {
		t.Fatalf("invitation query: %s", found.Body)
	}
	for _, bad := range []string{"", "inv_" + strings.Repeat("A", 43), token[:len(token)-1], strings.ToLower(token), invitation.ID, strings.Repeat("x", 500)} {
		expect(t, lookup(guest, bad), 404, "INVITATION_INVALID")
	}
	register := func(body any) coretest.Result {
		return record(guest.Do("POST", "/api/v1/invitations/register", body))
	}
	expect(t, register(map[string]string{"token": token, "name": "New Member", "password": "short"}), 400, "PASSWORD_WEAK")
	expect(t, register(map[string]string{"token": token, "name": "New Member", "password": strings.Repeat("a", 20)}), 400, "PASSWORD_WEAK")
	expect(t, register(map[string]string{"token": token, "name": "New Member"}), 400, "PASSWORD_WEAK")
	expect(t, register(map[string]string{"token": token, "name": "  ", "password": coretest.Password}), 400, "NAME_INVALID")
	expect(t, register(map[string]string{"token": token, "password": coretest.Password}), 400, "NAME_INVALID")
	expect(t, register(map[string]string{"name": "New Member", "password": coretest.Password}), 400, "TOKEN_REQUIRED")
	expect(t, register(map[string]string{"token": "inv_" + strings.Repeat("B", 43), "name": "New Member", "password": coretest.Password}), 404, "INVITATION_INVALID")
	expect(t, register(map[string]string{"token": token, "name": "New Member", "password": coretest.Password, "role": core.RoleOwner}), 400, "JSON_INVALID")
	expect(t, register(map[string]string{"token": token, "name": "New Member", "password": coretest.Password, "email": coretest.Email("other")}), 400, "JSON_INVALID")
	if len(memberList(t, f.owner, org, "")) != 1 {
		t.Fatal("rejected sign-up created a member")
	}
	done := register(map[string]string{"token": token, "name": "  New Member ", "password": coretest.Password})
	expect(t, done, 201, "")
	var registered map[string]any
	done.JSON(t, &registered)
	if len(registered) != 1 || registered["organization_id"] != org {
		t.Fatalf("sign-up response: %s", done.Body)
	}
	expect(t, record(lookup(guest, token)), 404, "INVITATION_INVALID")
	expect(t, register(map[string]string{"token": token, "name": "New Member", "password": coretest.Password}), 404, "INVITATION_INVALID")
	if items := pending(t, f.owner, org); len(items) != 0 {
		t.Fatalf("accepted invitation appears pending: %+v", items)
	}
	var joined member
	for _, item := range memberList(t, f.owner, org, "") {
		if item.Email == email {
			joined = item
		}
	}
	if joined.UserID == "" || joined.Role != core.RoleDeveloper || joined.Name != "New Member" {
		t.Fatalf("signed-up member is not in the list: %+v", joined)
	}
	var status, hash string
	var verified bool
	w.row(t, org, f.tenant.UserID, "SELECT status, email_verified_at IS NOT NULL, password_hash FROM waf.users WHERE email = $1", []any{email}, &status, &verified, &hash)
	if status != "active" || !verified || !strings.HasPrefix(hash, "$argon2id$") || strings.Contains(hash, coretest.Password) {
		t.Fatalf("signed-up user is not active and verified: %s %v", status, verified)
	}
	session := w.login(t, joined.UserID)
	var own struct {
		Role string `json:"role"`
	}
	got := session.Do("GET", base(org), nil)
	expect(t, got, 200, "")
	got.JSON(t, &own)
	if own.Role != core.RoleDeveloper {
		t.Fatalf("new member's role: %s", got.Body)
	}
	log := auditLog(t, f.owner, org, "?limit=2")
	responses = append(responses, f.owner.Do("GET", base(org)+"/audit", nil))
	if log[0].Action != "invitation.accept" || log[0].ActorID != joined.UserID || log[1].Action != "invitation.create" || log[1].ActorID != f.tenant.UserID || log[1].TargetID != invitation.ID || log[1].TargetType != "invitation" || log[1].Summary["role"] != core.RoleDeveloper {
		t.Fatalf("invitation audit rows: %+v", log)
	}
	if masked, _ := log[1].Summary["email"].(string); masked == email || !strings.Contains(masked, "***") {
		t.Fatalf("audit summary does not mask the e-mail: %+v", log[1].Summary)
	}
	secret := strings.TrimPrefix(token, "inv_")
	for _, got := range responses {
		if bytes.Contains(got.Body, []byte(secret)) {
			t.Fatalf("invitation token appeared in the response: %s", got.Body)
		}
	}
}

func TestInvitationAcceptNeedsMatchingAccount(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org := f.tenant.OrgID
	invitee, stranger := coretest.NewTenant(t, w.app), coretest.NewTenant(t, w.app)
	invitation := invite(t, f.owner, org, invitee.Email, core.RoleAdmin)
	token := w.invitationToken(t, invitee.Email)
	inviteeClient, strangerClient := w.login(t, invitee.UserID), w.login(t, stranger.UserID)
	expect(t, w.guest(t).Do("POST", "/api/v1/invitations/accept", map[string]string{"token": token}), 401, "SESSION_REQUIRED")
	expect(t, strangerClient.Do("POST", "/api/v1/invitations/accept", map[string]string{"token": token}), 404, "INVITATION_INVALID")
	expect(t, strangerClient.Do("GET", base(org), nil), 404, "ORGANIZATION_UNKNOWN")
	expect(t, w.guest(t).Do("POST", "/api/v1/invitations/register", map[string]string{"token": token, "name": "Fake", "password": coretest.Password}), 404, "INVITATION_INVALID")
	expect(t, lookup(w.guest(t), token), 200, "")
	expect(t, inviteeClient.Do("POST", "/api/v1/invitations/accept", map[string]string{}), 400, "TOKEN_REQUIRED")
	expect(t, inviteeClient.Do("POST", "/api/v1/invitations/accept", map[string]string{"token": "inv_" + strings.Repeat("C", 43)}), 404, "INVITATION_INVALID")
	missing := *inviteeClient
	missing.CSRF = ""
	expect(t, missing.Do("POST", "/api/v1/invitations/accept", map[string]string{"token": token}), 403, "CSRF_REJECTED")
	expect(t, inviteeClient.Do("GET", base(org), nil), 404, "ORGANIZATION_UNKNOWN")
	accepted := inviteeClient.Do("POST", "/api/v1/invitations/accept", map[string]string{"token": token})
	expect(t, accepted, 200, "")
	var body map[string]any
	accepted.JSON(t, &body)
	if len(body) != 1 || body["organization_id"] != org {
		t.Fatalf("acceptance response: %s", accepted.Body)
	}
	var own struct {
		Role string `json:"role"`
	}
	got := inviteeClient.Do("GET", base(org), nil)
	expect(t, got, 200, "")
	got.JSON(t, &own)
	if own.Role != core.RoleAdmin || roleOf(t, f.owner, org, invitee.UserID) != core.RoleAdmin {
		t.Fatalf("accepting member's role: %s", got.Body)
	}
	expect(t, inviteeClient.Do("POST", "/api/v1/invitations/accept", map[string]string{"token": token}), 404, "INVITATION_INVALID")
	expect(t, lookup(w.guest(t), token), 404, "INVITATION_INVALID")
	expect(t, f.owner.Do("DELETE", base(org)+"/invitations/"+invitation.ID, nil), 404, "INVITATION_UNKNOWN")
	expect(t, f.owner.Do("POST", base(org)+"/invitations", map[string]string{"email": invitee.Email, "role": core.RoleReadOnly}), 409, "ALREADY_MEMBER")
	expect(t, f.owner.Do("POST", base(org)+"/invitations", map[string]string{"email": strings.ToUpper(f.tenant.Email), "role": core.RoleReadOnly}), 409, "ALREADY_MEMBER")
	if letters := w.mailbox(t, invitee.Email); len(letters) != 1 {
		t.Fatalf("a message was sent to an address that is already a member: %d", len(letters))
	}
}

func TestInvitationExpiresRevokesAndIsReplaced(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org := f.tenant.OrgID
	guest := w.guest(t)
	expiring, existing := coretest.Email("late"), coretest.NewTenant(t, w.app)
	invite(t, f.owner, org, expiring, core.RoleReadOnly)
	invite(t, f.owner, org, existing.Email, core.RoleReadOnly)
	late, lateAccept := w.invitationToken(t, expiring), w.invitationToken(t, existing.Email)
	w.clock.Advance(7*24*time.Hour - time.Minute)
	expect(t, lookup(guest, late), 200, "")
	w.clock.Advance(time.Minute)
	expect(t, lookup(guest, late), 404, "INVITATION_INVALID")
	expect(t, guest.Do("POST", "/api/v1/invitations/register", map[string]string{"token": late, "name": "Latecomer", "password": coretest.Password}), 404, "INVITATION_INVALID")
	expect(t, w.login(t, existing.UserID).Do("POST", "/api/v1/invitations/accept", map[string]string{"token": lateAccept}), 404, "INVITATION_INVALID")
	owner := w.login(t, f.tenant.UserID)
	if items := pending(t, owner, org); len(items) != 0 {
		t.Fatalf("expired invitation appears pending: %+v", items)
	}
	if len(memberList(t, owner, org, "")) != 1 {
		t.Fatal("expired invitation created a member")
	}
	revoked := coretest.NewTenant(t, w.app)
	invitation := invite(t, owner, org, revoked.Email, core.RoleAdmin)
	dead := w.invitationToken(t, revoked.Email)
	before := w.auditCount(t, f.tenant)
	got := owner.Do("DELETE", base(org)+"/invitations/"+invitation.ID, nil)
	expect(t, got, 200, "")
	if bytes.Contains(got.Body, []byte(strings.TrimPrefix(dead, "inv_"))) {
		t.Fatalf("revocation response contains a token: %s", got.Body)
	}
	log := auditLog(t, owner, org, "?limit=1")
	if w.auditCount(t, f.tenant)-before != 1 || log[0].Action != "invitation.revoke" || log[0].TargetID != invitation.ID || log[0].ActorID != f.tenant.UserID {
		t.Fatalf("revocation audit row: %+v", log[0])
	}
	expect(t, lookup(guest, dead), 404, "INVITATION_INVALID")
	expect(t, w.login(t, revoked.UserID).Do("POST", "/api/v1/invitations/accept", map[string]string{"token": dead}), 404, "INVITATION_INVALID")
	expect(t, guest.Do("POST", "/api/v1/invitations/register", map[string]string{"token": dead, "name": "Revocation", "password": coretest.Password}), 404, "INVITATION_INVALID")
	expect(t, owner.Do("DELETE", base(org)+"/invitations/"+invitation.ID, nil), 404, "INVITATION_UNKNOWN")
	expect(t, owner.Do("DELETE", base(org)+"/invitations/"+randomUUID(), nil), 404, "INVITATION_UNKNOWN")
	expect(t, owner.Do("DELETE", base(org)+"/invitations/invalid", nil), 404, "INVITATION_UNKNOWN")
	if roleOf(t, owner, org, revoked.UserID) != "" {
		t.Fatal("revoked invitation created a membership")
	}
	again := coretest.Email("repeat")
	first := invite(t, owner, org, again, core.RoleReadOnly)
	old := w.invitationToken(t, again)
	before = w.auditCount(t, f.tenant)
	second := invite(t, owner, org, again, core.RoleAnalyst)
	current := w.invitationToken(t, again)
	if old == current || first.ID == second.ID {
		t.Fatal("new invitation did not produce a new token")
	}
	expect(t, lookup(guest, old), 404, "INVITATION_INVALID")
	found := lookup(guest, current)
	expect(t, found, 200, "")
	var seen looked
	found.JSON(t, &seen)
	if seen.Role != core.RoleAnalyst || seen.Email != again {
		t.Fatalf("renewed invitation: %s", found.Body)
	}
	items := pending(t, owner, org)
	if len(items) != 1 || items[0].ID != second.ID {
		t.Fatalf("more than one pending invitation for the same address: %+v", items)
	}
	log = auditLog(t, owner, org, "?limit=1")
	replaced, _ := json.Marshal(log[0].Summary["replaced"])
	if w.auditCount(t, f.tenant)-before != 1 || log[0].Action != "invitation.create" || !strings.Contains(string(replaced), first.ID) {
		t.Fatalf("renewal audit row: %+v", log[0])
	}
}

func TestInvitationValidationAndOwnerInvites(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org := f.tenant.OrgID
	before := w.auditCount(t, f.tenant)
	for _, email := range []string{"", "address", "@example.com", "a@", "a b@example.com", "Name <a@example.com>", "a@example.com\nBcc: b@example.com", strings.Repeat("a", 250) + "@example.com", "josé@example.com"} {
		expect(t, f.owner.Do("POST", base(org)+"/invitations", map[string]string{"email": email, "role": core.RoleAdmin}), 400, "EMAIL_INVALID")
	}
	expect(t, f.owner.Do("POST", base(org)+"/invitations", map[string]string{"role": core.RoleAdmin}), 400, "EMAIL_INVALID")
	for _, role := range []string{"", "root", "OWNER"} {
		expect(t, f.owner.Do("POST", base(org)+"/invitations", map[string]string{"email": coretest.Email("role"), "role": role}), 400, "ROLE_INVALID")
	}
	expect(t, f.owner.Do("POST", base(org)+"/invitations", map[string]string{"email": coretest.Email("role")}), 400, "ROLE_INVALID")
	expect(t, f.owner.Do("POST", base(org)+"/invitations", map[string]any{"email": coretest.Email("role"), "role": core.RoleAdmin, "org_id": randomUUID()}), 400, "JSON_INVALID")
	if w.auditCount(t, f.tenant) != before || len(pending(t, f.owner, org)) != 0 {
		t.Fatal("invalid invitation request created a record")
	}
	email := coretest.Email("shared")
	invite(t, f.owner, org, email, core.RoleOwner)
	token := w.invitationToken(t, email)
	guest := w.guest(t)
	expect(t, guest.Do("POST", "/api/v1/invitations/register", map[string]string{"token": token, "name": "Co-owner", "password": coretest.Password}), 201, "")
	if w.owners(t, f.tenant) != 2 {
		t.Fatal("owner invitation did not create the second owner")
	}
	for i := range 5 {
		invite(t, f.owner, org, coretest.Email("page"), core.RoleReadOnly)
		w.clock.Advance(time.Duration(i%2) * time.Second)
	}
	all := pending(t, f.owner, org)
	var paged []string
	query := "?limit=2"
	for range 4 {
		got := f.owner.Do("GET", base(org)+"/invitations"+query, nil)
		expect(t, got, 200, "")
		var page []invited
		got.JSON(t, &page)
		if len(page) == 0 {
			break
		}
		for _, item := range page {
			paged = append(paged, item.ID)
		}
		query = "?limit=2&after=" + page[len(page)-1].ID
	}
	if len(all) != 5 || len(paged) != 5 {
		t.Fatalf("pending invitation pagination: %d and %d", len(all), len(paged))
	}
	for i, item := range all {
		if paged[i] != item.ID {
			t.Fatalf("invitation pagination order differs: %v", paged)
		}
		if i > 0 && item.CreatedAt.After(all[i-1].CreatedAt) {
			t.Fatalf("invitations are not ordered newest to oldest: %+v", all)
		}
	}
}

func TestConcurrentRegistrationsCreateOneAccount(t *testing.T) {
	w := newWorld(t)
	fixtures := []*fixture{newFixture(t, w), newFixture(t, w)}
	roles := []string{core.RoleDeveloper, core.RoleAnalyst}
	email := coretest.Email("race")
	tokens := make([]string, 2)
	for i, f := range fixtures {
		invite(t, f.owner, f.tenant.OrgID, email, roles[i])
		tokens[i] = w.invitationToken(t, email)
	}
	results := make([]coretest.Result, 2)
	start := make(chan struct{})
	var group sync.WaitGroup
	for i := range 2 {
		group.Go(func() {
			client := w.guest(t)
			<-start
			results[i] = client.Do("POST", "/api/v1/invitations/register", map[string]string{"token": tokens[i], "name": "Racing Member", "password": coretest.Password})
		})
	}
	close(start)
	group.Wait()
	winner := -1
	for i, got := range results {
		if got.Status == 201 && winner < 0 {
			winner = i
			continue
		}
		expect(t, got, 404, "INVITATION_INVALID")
	}
	if winner < 0 {
		t.Fatalf("both sign-ups were rejected: %s / %s", results[0].Body, results[1].Body)
	}
	won, lost := fixtures[winner], fixtures[1-winner]
	var user string
	for _, item := range memberList(t, won.owner, won.tenant.OrgID, "") {
		if item.Email == email {
			user = item.UserID
		}
	}
	if user == "" || len(memberList(t, lost.owner, lost.tenant.OrgID, "")) != 1 {
		t.Fatal("racing sign-ups did not create a single account and a single membership")
	}
	expect(t, lookup(w.guest(t), tokens[1-winner]), 200, "")
	session := w.login(t, user)
	expect(t, session.Do("POST", "/api/v1/invitations/accept", map[string]string{"token": tokens[1-winner]}), 200, "")
	if roleOf(t, lost.owner, lost.tenant.OrgID, user) != roles[1-winner] || roleOf(t, won.owner, won.tenant.OrgID, user) != roles[winner] {
		t.Fatal("roles in the two organizations do not match the invitations")
	}
}

func TestInvitationLookupIsRateLimitedPerAddress(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	email := coretest.Email("limit")
	invite(t, f.owner, f.tenant.OrgID, email, core.RoleReadOnly)
	token := w.invitationToken(t, email)
	guest := w.guest(t)
	for i := range 30 {
		probe := "inv_" + strings.Repeat("D", 43)
		if i == 0 {
			probe = token
		}
		if got := lookup(guest, probe); got.Status == 429 {
			t.Fatalf("query %d was limited", i+1)
		}
	}
	limited := lookup(guest, token)
	expect(t, limited, 429, "RATE_LIMITED")
	if limited.Header.Get("Retry-After") == "" || strings.Contains(string(limited.Body), email) {
		t.Fatalf("limit response: %v %s", limited.Header, limited.Body)
	}
	neighbour := &coretest.Client{T: t, Handler: w.handler, Remote: strings.Replace(guest.Remote, "::1]", "::beef]", 1)}
	expect(t, lookup(neighbour, token), 429, "RATE_LIMITED")
	expect(t, lookup(w.guest(t), token), 200, "")
	w.clock.Advance(14 * time.Minute)
	expect(t, lookup(guest, token), 429, "RATE_LIMITED")
	w.clock.Advance(time.Minute + time.Second)
	expect(t, lookup(guest, token), 200, "")
}

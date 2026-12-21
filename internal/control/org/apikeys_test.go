package org_test

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

var keyPattern = regexp.MustCompile(`^wafk_[a-z0-9]{8}_[A-Za-z0-9_-]{43}$`)

func TestAPIKeyAuthenticatesUntilRevokedOrExpired(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org := f.tenant.OrgID
	other := newFixture(t, w)
	before := w.auditCount(t, f.tenant)
	created := f.owner.Do("POST", base(org)+"/api-keys", map[string]any{"name": " CI key ", "permissions": []string{core.AuditRead, core.ProjectRead, core.AuditRead}, "expires_in_days": 30})
	expect(t, created, 201, "")
	var fields map[string]any
	created.JSON(t, &fields)
	var key issued
	created.JSON(t, &key)
	if len(fields) != 4 || !keyPattern.MatchString(key.Key) || key.Prefix != key.Key[:13] || !core.UUID.MatchString(key.ID) || !key.ExpiresAt.Equal(w.clock.Now().Add(30*24*time.Hour)) {
		t.Fatalf("key response: %s", created.Body)
	}
	secret := key.Key[14:]
	var digest []byte
	var prefix, stored string
	w.row(t, org, f.tenant.UserID, "SELECT key_hash, prefix, row_to_json(k)::text FROM waf.api_keys k WHERE id = $1", []any{key.ID}, &digest, &prefix, &stored)
	if !bytes.Equal(digest, authn.HashToken(key.Key)) || bytes.Equal(digest, []byte(key.Key)) || prefix != key.Prefix || strings.Contains(stored, secret) {
		t.Fatalf("key is not stored as a hash: %s", stored)
	}
	log := auditLog(t, f.owner, org, "?limit=1")
	if w.auditCount(t, f.tenant)-before != 1 || log[0].Action != "apikey.create" || log[0].TargetID != key.ID || log[0].TargetType != "api_key" || log[0].Summary["prefix"] != key.Prefix || log[0].ActorID != f.tenant.UserID || log[0].Summary["name"] != "CI key" {
		t.Fatalf("key audit row: %+v", log[0])
	}
	raw := f.owner.Do("GET", base(org)+"/api-keys", nil)
	expect(t, raw, 200, "")
	audit := f.owner.Do("GET", base(org)+"/audit", nil)
	if bytes.Contains(raw.Body, []byte(secret)) || bytes.Contains(audit.Body, []byte(secret)) || strings.Contains(string(raw.Body), "key_hash") {
		t.Fatalf("key list or audit record shows the secret: %s", raw.Body)
	}
	listed := keyList(t, f.owner, org, "")
	if len(listed) != 1 || listed[0].ID != key.ID || listed[0].Name != "CI key" || listed[0].Prefix != key.Prefix || listed[0].Status != "active" || listed[0].LastUsedAt != nil || listed[0].EnvironmentID != nil || listed[0].CreatedBy != f.tenant.UserID || strings.Join(listed[0].Permissions, ",") != core.ProjectRead+","+core.AuditRead || !listed[0].CreatedAt.Equal(w.clock.Now()) {
		t.Fatalf("key list: %s", raw.Body)
	}
	client := w.bearer(t, key.Key)
	rows := auditLog(t, client, org, "")
	if len(rows) == 0 || rows[0].Action != "apikey.create" {
		t.Fatalf("audit read with a key: %+v", rows)
	}
	if listed = keyList(t, f.owner, org, ""); listed[0].LastUsedAt == nil || !listed[0].LastUsedAt.Equal(w.clock.Now()) {
		t.Fatalf("last-used time was not recorded: %+v", listed[0])
	}
	expect(t, client.Do("GET", base(other.tenant.OrgID)+"/audit", nil), 404, "ORGANIZATION_UNKNOWN")
	expect(t, client.Do("GET", base(randomUUID())+"/audit", nil), 404, "ORGANIZATION_UNKNOWN")
	for _, path := range []string{"", "/members", "/invitations", "/api-keys"} {
		expect(t, client.Do("GET", base(org)+path, nil), 403, "PERMISSION_DENIED")
	}
	expect(t, client.Do("POST", base(org)+"/api-keys", map[string]any{"name": "x", "permissions": []string{core.AuditRead}, "expires_in_days": 1}), 403, "PERMISSION_DENIED")
	expect(t, client.Do("DELETE", base(org)+"/api-keys/"+key.ID, nil), 403, "PERMISSION_DENIED")
	expect(t, client.Do("DELETE", base(org), map[string]string{"confirm_slug": slugOf(t, f.owner, org), "reason": "deletion with a key"}), 403, "PERMISSION_DENIED")
	expect(t, client.Do("POST", "/api/v1/invitations/accept", map[string]string{"token": "inv_" + strings.Repeat("E", 43)}), 403, "SESSION_REQUIRED")
	limited := issue(t, f.owner, org, 30, core.ProjectRead)
	expect(t, w.bearer(t, limited.Key).Do("GET", base(org)+"/audit", nil), 403, "PERMISSION_DENIED")
	tampered := key.Key[:len(key.Key)-1] + "A"
	if tampered == key.Key {
		tampered = key.Key[:len(key.Key)-1] + "B"
	}
	expect(t, w.bearer(t, tampered).Do("GET", base(org)+"/audit", nil), 401, "API_KEY_INVALID")
	expect(t, w.bearer(t, key.Prefix).Do("GET", base(org)+"/audit", nil), 401, "API_KEY_INVALID")
	before = w.auditCount(t, f.tenant)
	expect(t, other.owner.Do("DELETE", base(other.tenant.OrgID)+"/api-keys/"+key.ID, nil), 404, "API_KEY_UNKNOWN")
	expect(t, client.Do("GET", base(org)+"/audit", nil), 200, "")
	revoked := f.owner.Do("DELETE", base(org)+"/api-keys/"+key.ID, nil)
	expect(t, revoked, 200, "")
	log = auditLog(t, f.owner, org, "?limit=1")
	if w.auditCount(t, f.tenant)-before != 1 || log[0].Action != "apikey.revoke" || log[0].TargetID != key.ID || log[0].Summary["prefix"] != key.Prefix || bytes.Contains(revoked.Body, []byte(secret)) {
		t.Fatalf("revocation audit row: %+v", log[0])
	}
	expect(t, client.Do("GET", base(org)+"/audit", nil), 401, "API_KEY_INVALID")
	expect(t, f.owner.Do("DELETE", base(org)+"/api-keys/"+key.ID, nil), 404, "API_KEY_UNKNOWN")
	expect(t, f.owner.Do("DELETE", base(org)+"/api-keys/"+randomUUID(), nil), 404, "API_KEY_UNKNOWN")
	expect(t, f.owner.Do("DELETE", base(org)+"/api-keys/invalid", nil), 404, "API_KEY_UNKNOWN")
	if listed = keyList(t, f.owner, org, ""); len(listed) != 1 || listed[0].ID != limited.ID {
		t.Fatalf("revoked key is in the list: %+v", listed)
	}
	short := issue(t, f.owner, org, 1, core.AuditRead)
	shortClient := w.bearer(t, short.Key)
	w.clock.Advance(24*time.Hour - time.Minute)
	expect(t, shortClient.Do("GET", base(org)+"/audit", nil), 200, "")
	w.clock.Advance(time.Minute)
	expect(t, shortClient.Do("GET", base(org)+"/audit", nil), 401, "API_KEY_INVALID")
	owner := w.login(t, f.tenant.UserID)
	states := map[string]string{}
	for _, item := range keyList(t, owner, org, "") {
		states[item.ID] = item.Status
	}
	if len(states) != 2 || states[short.ID] != "expired" || states[limited.ID] != "active" {
		t.Fatalf("key states: %+v", states)
	}
}

func TestAPIKeyCreationIsValidatedAndNeedsStepUp(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org := f.tenant.OrgID
	site := coretest.NewSite(t, w.app, f.tenant, coretest.Unique("shop")+".example.com")
	foreign := newFixture(t, w)
	foreignSite := coretest.NewSite(t, w.app, foreign.tenant, coretest.Unique("shop")+".example.com")
	before := w.auditCount(t, f.tenant)
	valid := []string{core.AuditRead}
	bad := []struct {
		body any
		code string
	}{
		{map[string]any{"permissions": valid, "expires_in_days": 30}, "NAME_INVALID"},
		{map[string]any{"name": "", "permissions": valid, "expires_in_days": 30}, "NAME_INVALID"},
		{map[string]any{"name": strings.Repeat("a", 81), "permissions": valid, "expires_in_days": 30}, "NAME_INVALID"},
		{map[string]any{"name": "ci", "expires_in_days": 30}, "PERMISSIONS_INVALID"},
		{map[string]any{"name": "ci", "permissions": []string{}, "expires_in_days": 30}, "PERMISSIONS_INVALID"},
		{map[string]any{"name": "ci", "permissions": []string{core.AuditRead, core.KeyWrite}, "expires_in_days": 30}, "PERMISSIONS_INVALID"},
		{map[string]any{"name": "ci", "permissions": []string{core.OrgDelete}, "expires_in_days": 30}, "PERMISSIONS_INVALID"},
		{map[string]any{"name": "ci", "permissions": []string{"*"}, "expires_in_days": 30}, "PERMISSIONS_INVALID"},
		{map[string]any{"name": "ci", "permissions": valid}, "EXPIRY_INVALID"},
		{map[string]any{"name": "ci", "permissions": valid, "expires_in_days": 0}, "EXPIRY_INVALID"},
		{map[string]any{"name": "ci", "permissions": valid, "expires_in_days": 366}, "EXPIRY_INVALID"},
		{map[string]any{"name": "ci", "permissions": valid, "expires_in_days": -1}, "EXPIRY_INVALID"},
		{map[string]any{"name": "ci", "permissions": valid, "expires_in_days": 30, "environment_id": "invalid"}, "ENVIRONMENT_UNKNOWN"},
		{map[string]any{"name": "ci", "permissions": valid, "expires_in_days": 30, "environment_id": randomUUID()}, "ENVIRONMENT_UNKNOWN"},
		{map[string]any{"name": "ci", "permissions": valid, "expires_in_days": 30, "environment_id": foreignSite.EnvironmentID}, "ENVIRONMENT_UNKNOWN"},
		{map[string]any{"name": "ci", "permissions": valid, "expires_in_days": 30, "org_id": foreign.tenant.OrgID}, "JSON_INVALID"},
		{map[string]any{"name": "ci", "permissions": valid, "expires_in_days": 30, "key": "wafk_aaaaaaaa_" + strings.Repeat("a", 43)}, "JSON_INVALID"},
	}
	for _, item := range bad {
		expect(t, f.owner.Do("POST", base(org)+"/api-keys", item.body), 400, item.code)
	}
	if w.auditCount(t, f.tenant) != before || len(keyList(t, f.owner, org, "")) != 0 {
		t.Fatal("invalid request created a key")
	}
	all := f.owner.Do("POST", base(org)+"/api-keys", map[string]any{"name": "environment", "permissions": core.KeyPermissions, "expires_in_days": 365, "environment_id": site.EnvironmentID})
	expect(t, all, 201, "")
	var scoped issued
	all.JSON(t, &scoped)
	listed := keyList(t, f.owner, org, "")
	if len(listed) != 1 || listed[0].EnvironmentID == nil || *listed[0].EnvironmentID != site.EnvironmentID || len(listed[0].Permissions) != len(core.KeyPermissions) {
		t.Fatalf("environment-bound key: %+v", listed)
	}
	expect(t, w.bearer(t, scoped.Key).Do("GET", base(org)+"/audit", nil), 403, "PERMISSION_DENIED")
	for range 4 {
		issue(t, f.owner, org, 30, core.AuditRead)
	}
	everything := keyList(t, f.owner, org, "")
	var paged []string
	query := "?limit=2"
	for range 4 {
		page := keyList(t, f.owner, org, query)
		if len(page) == 0 {
			break
		}
		for _, item := range page {
			paged = append(paged, item.ID)
		}
		query = "?limit=2&after=" + page[len(page)-1].ID
	}
	if len(everything) != 5 || len(paged) != 5 {
		t.Fatalf("key pagination: %d and %d", len(everything), len(paged))
	}
	for i, item := range everything {
		if paged[i] != item.ID {
			t.Fatalf("key pagination order differs: %v", paged)
		}
	}
	admin := w.login(t, f.member(core.RoleAdmin))
	w.clock.Advance(11 * time.Minute)
	expect(t, f.owner.Do("POST", base(org)+"/api-keys", map[string]any{"name": "ci", "permissions": valid, "expires_in_days": 30}), 403, "REAUTH_REQUIRED")
	expect(t, admin.Do("POST", base(org)+"/api-keys", map[string]any{"name": "ci", "permissions": valid, "expires_in_days": 30}), 403, "REAUTH_REQUIRED")
	if len(keyList(t, f.owner, org, "?limit=200")) != 5 {
		t.Fatal("key was issued without re-verification")
	}
	expect(t, admin.Do("DELETE", base(org)+"/api-keys/"+scoped.ID, nil), 200, "")
	expect(t, w.login(t, f.tenant.UserID).Do("POST", base(org)+"/api-keys", map[string]any{"name": "ci", "permissions": valid, "expires_in_days": 30}), 201, "")
}

func TestStoredKeyPermissionsNeverReplaceSession(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	org := f.tenant.OrgID
	target := f.member(core.RoleDeveloper)
	invitation := invite(t, f.owner, org, coretest.Email("key"), core.RoleReadOnly)
	existing := issue(t, f.owner, org, 30, core.AuditRead)
	key, digest, err := authn.Token("wafk_zzzzzzzz_")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	err = w.app.Tx(ctx, org, f.tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO waf.api_keys (org_id, name, prefix, key_hash, permissions, created_by, expires_at) VALUES ($1, 'manual', 'wafk_zzzzzzzz', $2, $3, $4, $5)",
			org, digest, core.Permissions, f.tenant.UserID, w.app.Now().Add(time.Hour))
		return err
	})
	if err != nil {
		t.Fatalf("could not add key: %v", err)
	}
	client := w.bearer(t, key)
	before := w.auditCount(t, f.tenant)
	for _, path := range []string{"", "/members", "/invitations", "/api-keys", "/audit"} {
		expect(t, client.Do("GET", base(org)+path, nil), 200, "")
	}
	slug := slugOf(t, f.owner, org)
	denied := []struct {
		method string
		path   string
		body   any
	}{
		{"PATCH", base(org), map[string]string{"name": "Taken Over"}},
		{"DELETE", base(org), map[string]string{"confirm_slug": slug, "reason": "deletion with a key"}},
		{"PATCH", base(org) + "/members/" + target, map[string]string{"role": core.RoleOwner}},
		{"DELETE", base(org) + "/members/" + target, nil},
		{"POST", base(org) + "/invitations", map[string]string{"email": coretest.Email("key"), "role": core.RoleOwner}},
		{"DELETE", base(org) + "/invitations/" + invitation.ID, nil},
		{"POST", base(org) + "/api-keys", map[string]any{"name": "derived", "permissions": []string{core.AuditRead}, "expires_in_days": 365}},
		{"DELETE", base(org) + "/api-keys/" + existing.ID, nil},
	}
	for _, item := range denied {
		expect(t, client.Do(item.method, item.path, item.body), 403, "SESSION_REQUIRED")
	}
	if w.auditCount(t, f.tenant) != before || roleOf(t, f.owner, org, target) != core.RoleDeveloper || len(pending(t, f.owner, org)) != 1 || len(keyList(t, f.owner, org, "")) != 2 {
		t.Fatal("key could perform an action that requires a session")
	}
}

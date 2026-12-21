package org_test

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/events"
	"wafcore/internal/control/fleet"
	"wafcore/internal/control/org"
	"wafcore/internal/ids"
)

type customRole struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Permissions []string  `json:"permissions"`
	Members     int       `json:"members"`
	Invitations int       `json:"invitations"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type roleCatalogue struct {
	Areas []struct {
		Area        string   `json:"area"`
		Permissions []string `json:"permissions"`
	} `json:"areas"`
	BuiltIn []struct {
		ID          string   `json:"id"`
		Permissions []string `json:"permissions"`
	} `json:"built_in"`
	Custom []customRole `json:"custom"`
}

type teamMember struct {
	UserID          string     `json:"user_id"`
	Email           string     `json:"email"`
	Role            string     `json:"role"`
	CustomRoleID    *string    `json:"custom_role_id"`
	CustomRoleName  *string    `json:"custom_role_name"`
	EnvironmentID   *string    `json:"environment_id"`
	EnvironmentName *string    `json:"environment_name"`
	LastSignInAt    *time.Time `json:"last_sign_in_at"`
}

type standingView struct {
	Role          string   `json:"role"`
	CustomRoleID  *string  `json:"custom_role_id"`
	RoleName      string   `json:"role_name"`
	EnvironmentID *string  `json:"environment_id"`
	Permissions   []string `json:"permissions"`
}

func teamWorld(t *testing.T) *world {
	t.Helper()
	app, clock := coretest.New(t)
	mux := http.NewServeMux()
	org.Register(mux, app)
	fleet.Register(mux, mux, app, fleet.Deps{})
	events.Register(mux, mux, app)
	return &world{app: app, clock: clock, handler: mux}
}

func createRole(t *testing.T, client *coretest.Client, organization, name string, permissions ...string) customRole {
	t.Helper()
	got := client.Do("POST", base(organization)+"/roles", map[string]any{"name": name, "description": "Created in a test", "permissions": permissions})
	expect(t, got, 201, "")
	var out customRole
	got.JSON(t, &out)
	return out
}

func catalogue(t *testing.T, client *coretest.Client, organization string) roleCatalogue {
	t.Helper()
	got := client.Do("GET", base(organization)+"/roles", nil)
	expect(t, got, 200, "")
	var out roleCatalogue
	got.JSON(t, &out)
	return out
}

func teamList(t *testing.T, client *coretest.Client, organization string) map[string]teamMember {
	t.Helper()
	got := client.Do("GET", base(organization)+"/members?limit=200", nil)
	expect(t, got, 200, "")
	var items []teamMember
	got.JSON(t, &items)
	out := map[string]teamMember{}
	for _, item := range items {
		out[item.UserID] = item
	}
	return out
}

func standingOf(t *testing.T, client *coretest.Client, organization string) standingView {
	t.Helper()
	got := client.Do("GET", base(organization), nil)
	expect(t, got, 200, "")
	var out standingView
	got.JSON(t, &out)
	return out
}

func (w *world) join(t *testing.T, owner *coretest.Client, organization string, body map[string]any) (string, *coretest.Client) {
	t.Helper()
	email := coretest.Email("teammate")
	body["email"] = email
	expect(t, owner.Do("POST", base(organization)+"/invitations", body), 201, "")
	token := w.invitationToken(t, email)
	got := w.guest(t).Do("POST", "/api/v1/invitations/register", map[string]string{"token": token, "name": "Team Mate", "password": coretest.Password})
	expect(t, got, 201, "")
	var user string
	w.row(t, organization, "", "SELECT m.user_id::text FROM waf.memberships m JOIN waf.users u ON u.id = m.user_id WHERE m.org_id = $1 AND u.email = $2", []any{organization, email}, &user)
	return user, w.login(t, user)
}

func latest(t *testing.T, client *coretest.Client, organization string) entry {
	t.Helper()
	return auditLog(t, client, organization, "?limit=1")[0]
}

func TestCustomRolesAreManagedAndAudited(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	orgID := f.tenant.OrgID
	listed := catalogue(t, f.owner, orgID)
	if len(listed.Areas) != len(core.Areas) || len(listed.BuiltIn) != len(core.Roles) || len(listed.Custom) != 0 {
		t.Fatalf("empty catalogue: %+v", listed)
	}
	for i, role := range listed.BuiltIn {
		if role.ID != core.Roles[i] || !slices.Equal(role.Permissions, core.RolePermissions(role.ID)) {
			t.Fatalf("built-in role %d: %+v", i, role)
		}
	}
	created := createRole(t, f.owner, orgID, "Incident reader", core.RestrictionRead, core.EventRead, core.EventRead)
	if !core.UUID.MatchString(created.ID) || created.Name != "Incident reader" || !slices.Equal(created.Permissions, []string{core.EventRead, core.RestrictionRead}) || created.Members != 0 {
		t.Fatalf("created role: %+v", created)
	}
	entry := latest(t, f.owner, orgID)
	if entry.Action != "role.create" || entry.TargetType != "role" || entry.TargetID != created.ID || entry.Summary["name"] != "Incident reader" {
		t.Fatalf("role creation audit row: %+v", entry)
	}
	before := w.auditCount(t, f.tenant)
	for _, item := range []struct {
		body   map[string]any
		status int
		code   string
	}{
		{map[string]any{"name": "incident READER", "permissions": []string{core.EventRead}}, 409, "ROLE_NAME_TAKEN"},
		{map[string]any{"name": "  ", "permissions": []string{core.EventRead}}, 400, "ROLE_NAME_INVALID"},
		{map[string]any{"name": strings.Repeat("x", 61), "permissions": []string{core.EventRead}}, 400, "ROLE_NAME_INVALID"},
		{map[string]any{"name": "Owner", "permissions": []string{core.EventRead}}, 409, "ROLE_NAME_TAKEN"},
		{map[string]any{"name": "Bad", "permissions": []string{}}, 400, "PERMISSIONS_INVALID"},
		{map[string]any{"name": "Bad", "permissions": []string{"billing.read"}}, 400, "PERMISSIONS_INVALID"},
		{map[string]any{"name": "Bad", "description": strings.Repeat("d", 201), "permissions": []string{core.EventRead}}, 400, "DESCRIPTION_INVALID"},
	} {
		expect(t, f.owner.Do("POST", base(orgID)+"/roles", item.body), item.status, item.code)
	}
	if written := w.auditCount(t, f.tenant) - before; written != 0 {
		t.Fatalf("refused role requests wrote %d audit rows", written)
	}
	got := f.owner.Do("PATCH", base(orgID)+"/roles/"+created.ID, map[string]any{"name": "Incident responder", "permissions": []string{core.EventRead, core.RestrictionRead, core.RestrictionApprove}})
	expect(t, got, 200, "")
	var updated customRole
	got.JSON(t, &updated)
	if updated.Name != "Incident responder" || !slices.Equal(updated.Permissions, []string{core.RestrictionRead, core.EventRead, core.RestrictionApprove}) && !slices.Equal(updated.Permissions, []string{core.EventRead, core.RestrictionRead, core.RestrictionApprove}) {
		t.Fatalf("updated role: %s", got.Body)
	}
	entry = latest(t, f.owner, orgID)
	if entry.Action != "role.update" || entry.TargetID != created.ID || entry.Summary["name"] != "Incident responder" {
		t.Fatalf("role update audit row: %+v", entry)
	}
	before = w.auditCount(t, f.tenant)
	expect(t, f.owner.Do("PATCH", base(orgID)+"/roles/"+created.ID, map[string]any{"name": "Incident responder"}), 200, "")
	if w.auditCount(t, f.tenant) != before {
		t.Fatal("an unchanged role was audited")
	}
	expect(t, f.owner.Do("PATCH", base(orgID)+"/roles/"+created.ID, map[string]any{}), 400, "CHANGE_REQUIRED")
	expect(t, f.owner.Do("PATCH", base(orgID)+"/roles/"+core.RoleAdmin, map[string]any{"name": "Changed"}), 409, "ROLE_BUILT_IN")
	expect(t, f.owner.Do("DELETE", base(orgID)+"/roles/"+core.RoleOwner, nil), 409, "ROLE_BUILT_IN")
	expect(t, f.owner.Do("PATCH", base(orgID)+"/roles/"+randomUUID(), map[string]any{"name": "Changed"}), 404, "ROLE_UNKNOWN")
	other := coretest.NewTenant(t, w.app)
	otherOwner := w.login(t, other.UserID)
	expect(t, otherOwner.Do("PATCH", base(other.OrgID)+"/roles/"+created.ID, map[string]any{"name": "Stolen"}), 404, "ROLE_UNKNOWN")
	expect(t, otherOwner.Do("DELETE", base(other.OrgID)+"/roles/"+created.ID, nil), 404, "ROLE_UNKNOWN")
	if len(catalogue(t, otherOwner, other.OrgID).Custom) != 0 {
		t.Fatal("a custom role is visible to another organisation")
	}
	expect(t, f.owner.Do("DELETE", base(orgID)+"/roles/"+created.ID, nil), 200, "")
	entry = latest(t, f.owner, orgID)
	if entry.Action != "role.delete" || entry.TargetID != created.ID {
		t.Fatalf("role deletion audit row: %+v", entry)
	}
	expect(t, f.owner.Do("DELETE", base(orgID)+"/roles/"+created.ID, nil), 404, "ROLE_UNKNOWN")
	reader := w.login(t, f.member(core.RoleReadOnly))
	if len(catalogue(t, reader, orgID).Areas) == 0 {
		t.Fatal("read-only members must see the catalogue")
	}
	expect(t, reader.Do("POST", base(orgID)+"/roles", map[string]any{"name": "Mine", "permissions": []string{core.EventRead}}), 403, "PERMISSION_DENIED")
}

func TestRoleEditorsCannotEscalate(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	orgID := f.tenant.OrgID
	admin := w.login(t, f.member(core.RoleAdmin))
	expect(t, admin.Do("POST", base(orgID)+"/roles", map[string]any{"name": "Deleter", "permissions": []string{core.EventRead, core.OrgDelete}}), 403, "OWNER_REQUIRED")
	expect(t, admin.Do("POST", base(orgID)+"/roles", map[string]any{"name": "Wide", "permissions": []string{core.NetworkWide}}), 403, "OWNER_REQUIRED")
	createRole(t, f.owner, orgID, "Network", core.RestrictionRead, core.NetworkWide)
	manager := createRole(t, admin, orgID, "Role manager", core.MemberRead, core.MemberRoles, core.MemberInvite, core.MemberUpdate, core.EventRead)
	if manager.Name != "Role manager" {
		t.Fatalf("admin could not create a role: %+v", manager)
	}
	user, client := w.join(t, f.owner, orgID, map[string]any{"role_id": manager.ID})
	expect(t, client.Do("POST", base(orgID)+"/roles", map[string]any{"name": "Wider", "permissions": []string{core.EventRead, core.PolicyWrite}}), 403, "PERMISSION_ESCALATION")
	expect(t, client.Do("PATCH", base(orgID)+"/roles/"+manager.ID, map[string]any{"permissions": []string{core.MemberRead, core.MemberRoles, core.MemberInvite, core.MemberUpdate, core.EventRead, core.EventExport}}), 403, "PERMISSION_ESCALATION")
	narrow := createRole(t, client, orgID, "Narrow", core.EventRead)
	expect(t, client.Do("POST", base(orgID)+"/invitations", map[string]any{"email": coretest.Email("x"), "role": core.RoleReadOnly}), 403, "PERMISSION_ESCALATION")
	expect(t, client.Do("POST", base(orgID)+"/invitations", map[string]any{"email": coretest.Email("x"), "role_id": manager.ID}), 201, "")
	target := f.member(core.RoleReadOnly)
	expect(t, client.Do("PATCH", base(orgID)+"/members/"+target, map[string]any{"role_id": narrow.ID}), 403, "PERMISSION_ESCALATION")
	developer := f.member(core.RoleDeveloper)
	expect(t, client.Do("PATCH", base(orgID)+"/members/"+developer, map[string]any{"role_id": narrow.ID}), 403, "PERMISSION_ESCALATION")
	peer, _ := w.join(t, f.owner, orgID, map[string]any{"role_id": narrow.ID})
	expect(t, client.Do("PATCH", base(orgID)+"/members/"+peer, map[string]any{"role_id": manager.ID}), 200, "")
	expect(t, client.Do("PATCH", base(orgID)+"/members/"+user, map[string]any{"role_id": narrow.ID}), 403, "SELF_ROLE_CHANGE")
	expect(t, client.Do("PATCH", base(orgID)+"/members/"+f.tenant.UserID, map[string]any{"role_id": narrow.ID}), 403, "OWNER_REQUIRED")
	expect(t, f.owner.Do("PATCH", base(orgID)+"/members/"+f.tenant.UserID, map[string]any{"role": core.RoleAdmin}), 403, "SELF_ROLE_CHANGE")
	if got := standingOf(t, client, orgID); got.Role != core.RoleCustom || got.RoleName != "Role manager" || got.CustomRoleID == nil || *got.CustomRoleID != manager.ID {
		t.Fatalf("custom member standing: %+v", got)
	}
}

func TestRolesInUseCannotBeDeleted(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	orgID := f.tenant.OrgID
	role := createRole(t, f.owner, orgID, "Watcher", core.EventRead)
	user, _ := w.join(t, f.owner, orgID, map[string]any{"role_id": role.ID})
	listed := catalogue(t, f.owner, orgID)
	if len(listed.Custom) != 1 || listed.Custom[0].Members != 1 {
		t.Fatalf("role usage count: %+v", listed.Custom)
	}
	expect(t, f.owner.Do("DELETE", base(orgID)+"/roles/"+role.ID, nil), 409, "ROLE_IN_USE")
	expect(t, f.owner.Do("PATCH", base(orgID)+"/members/"+user, map[string]any{"role": core.RoleReadOnly}), 200, "")
	pendingInvite := invite(t, f.owner, orgID, coretest.Email("later"), core.RoleReadOnly)
	expect(t, f.owner.Do("POST", base(orgID)+"/invitations", map[string]any{"email": coretest.Email("pending"), "role_id": role.ID}), 201, "")
	if listed := catalogue(t, f.owner, orgID); listed.Custom[0].Members != 0 || listed.Custom[0].Invitations != 1 {
		t.Fatalf("role usage after the change: %+v", listed.Custom)
	}
	expect(t, f.owner.Do("DELETE", base(orgID)+"/roles/"+role.ID, nil), 409, "ROLE_IN_USE")
	for _, item := range pending(t, f.owner, orgID) {
		if item.ID != pendingInvite.ID {
			expect(t, f.owner.Do("DELETE", base(orgID)+"/invitations/"+item.ID, nil), 200, "")
		}
	}
	expect(t, f.owner.Do("DELETE", base(orgID)+"/roles/"+role.ID, nil), 200, "")
	if roleOf(t, f.owner, orgID, user) != core.RoleReadOnly {
		t.Fatal("deleting an unused role changed a member")
	}
}

func TestInvitationCarriesCustomRoleAndScope(t *testing.T) {
	w := teamWorld(t)
	f := newFixture(t, w)
	orgID := f.tenant.OrgID
	site := coretest.NewSite(t, w.app, f.tenant, coretest.Unique("scoped")+".example.test")
	foreign := coretest.NewSite(t, w.app, coretest.NewTenant(t, w.app), coretest.Unique("foreign")+".example.test")
	role := createRole(t, f.owner, orgID, "Restrictions viewer", core.EventRead, core.RestrictionRead, core.ProjectRead)
	expect(t, f.owner.Do("POST", base(orgID)+"/invitations", map[string]any{"email": coretest.Email("a"), "role_id": role.ID, "environment_id": foreign.EnvironmentID}), 400, "ENVIRONMENT_UNKNOWN")
	expect(t, f.owner.Do("POST", base(orgID)+"/invitations", map[string]any{"email": coretest.Email("a"), "role": core.RoleOwner, "environment_id": site.EnvironmentID}), 400, "OWNER_SCOPE_FORBIDDEN")
	expect(t, f.owner.Do("POST", base(orgID)+"/invitations", map[string]any{"email": coretest.Email("a"), "role_id": randomUUID()}), 404, "ROLE_UNKNOWN")
	expect(t, f.owner.Do("POST", base(orgID)+"/invitations", map[string]any{"email": coretest.Email("a"), "role": core.RoleAdmin, "role_id": role.ID}), 400, "ROLE_INVALID")
	expect(t, f.owner.Do("POST", base(orgID)+"/invitations", map[string]any{"email": coretest.Email("a")}), 400, "ROLE_INVALID")
	email := coretest.Email("scoped")
	got := f.owner.Do("POST", base(orgID)+"/invitations", map[string]any{"email": email, "role_id": role.ID, "environment_id": site.EnvironmentID})
	expect(t, got, 201, "")
	var made map[string]any
	got.JSON(t, &made)
	if made["role"] != core.RoleCustom || made["custom_role_id"] != role.ID || made["custom_role_name"] != "Restrictions viewer" || made["environment_id"] != site.EnvironmentID || made["environment_name"] != "test" {
		t.Fatalf("invitation response: %s", got.Body)
	}
	entry := latest(t, f.owner, orgID)
	if entry.Action != "invitation.create" || entry.Summary["custom_role_id"] != role.ID || entry.Summary["environment_id"] != site.EnvironmentID {
		t.Fatalf("invitation audit row: %+v", entry)
	}
	letters := w.mailbox(t, email)
	if len(letters) != 1 || !strings.Contains(letters[0].Body, "Restrictions viewer") {
		t.Fatalf("invitation message does not name the role: %+v", letters)
	}
	token := w.invitationToken(t, email)
	found := lookup(w.guest(t), token)
	expect(t, found, 200, "")
	var preview map[string]any
	found.JSON(t, &preview)
	if preview["role"] != core.RoleCustom || preview["role_name"] != "Restrictions viewer" || preview["environment_name"] != "test" {
		t.Fatalf("invitation preview: %s", found.Body)
	}
	listedInvite := f.owner.Do("GET", base(orgID)+"/invitations", nil)
	if !strings.Contains(string(listedInvite.Body), role.ID) || !strings.Contains(string(listedInvite.Body), site.EnvironmentID) {
		t.Fatalf("invitation list lacks role or scope: %s", listedInvite.Body)
	}
	registered := w.guest(t).Do("POST", "/api/v1/invitations/register", map[string]string{"token": token, "name": "Scoped Reader", "password": coretest.Password})
	expect(t, registered, 201, "")
	var user string
	w.row(t, orgID, "", "SELECT m.user_id::text FROM waf.memberships m JOIN waf.users u ON u.id = m.user_id WHERE m.org_id = $1 AND u.email = $2", []any{orgID, email}, &user)
	client := w.login(t, user)
	standing := standingOf(t, client, orgID)
	if standing.Role != core.RoleCustom || standing.EnvironmentID == nil || *standing.EnvironmentID != site.EnvironmentID || !slices.Equal(standing.Permissions, []string{core.OrgRead, core.ProjectRead, core.EventRead, core.RestrictionRead}) {
		t.Fatalf("scoped member standing: %+v", standing)
	}
	team := teamList(t, f.owner, orgID)
	seen := team[user]
	if seen.Role != core.RoleCustom || seen.CustomRoleName == nil || *seen.CustomRoleName != "Restrictions viewer" || seen.EnvironmentName == nil || *seen.EnvironmentName != "test" || seen.LastSignInAt == nil {
		t.Fatalf("member row: %+v", seen)
	}
	if owner := team[f.tenant.UserID]; owner.Role != core.RoleOwner || owner.CustomRoleID != nil || owner.EnvironmentID != nil {
		t.Fatalf("owner row: %+v", owner)
	}
	existing := coretest.NewTenant(t, w.app)
	expect(t, f.owner.Do("POST", base(orgID)+"/invitations", map[string]any{"email": existing.Email, "role_id": role.ID, "environment_id": site.EnvironmentID}), 201, "")
	accepted := w.login(t, existing.UserID).Do("POST", "/api/v1/invitations/accept", map[string]string{"token": w.invitationToken(t, existing.Email)})
	expect(t, accepted, 200, "")
	again := standingOf(t, w.login(t, existing.UserID), orgID)
	if again.EnvironmentID == nil || *again.EnvironmentID != site.EnvironmentID || again.CustomRoleID == nil || *again.CustomRoleID != role.ID {
		t.Fatalf("accepted invitation lost role or scope: %+v", again)
	}
}

func TestMemberRoleAndScopeChanges(t *testing.T) {
	w := teamWorld(t)
	f := newFixture(t, w)
	orgID := f.tenant.OrgID
	site := coretest.NewSite(t, w.app, f.tenant, coretest.Unique("change")+".example.test")
	role := createRole(t, f.owner, orgID, "Reader", core.EventRead)
	target := f.member(core.RoleDeveloper)
	got := f.owner.Do("PATCH", base(orgID)+"/members/"+target, map[string]any{"role_id": role.ID, "environment_id": site.EnvironmentID})
	expect(t, got, 200, "")
	var changed teamMember
	got.JSON(t, &changed)
	if changed.Role != core.RoleCustom || changed.CustomRoleID == nil || *changed.CustomRoleID != role.ID || changed.EnvironmentID == nil || *changed.EnvironmentID != site.EnvironmentID {
		t.Fatalf("changed member: %s", got.Body)
	}
	entry := latest(t, f.owner, orgID)
	if entry.Action != "member.update" || entry.Summary["from"] != core.RoleDeveloper || entry.Summary["to"] != core.RoleCustom || entry.Summary["custom_role_id"] != role.ID || entry.Summary["environment_id"] != site.EnvironmentID {
		t.Fatalf("member change audit row: %+v", entry)
	}
	got = f.owner.Do("PATCH", base(orgID)+"/members/"+target, map[string]any{"environment_id": nil})
	expect(t, got, 200, "")
	got.JSON(t, &changed)
	if changed.EnvironmentID != nil || changed.Role != core.RoleCustom {
		t.Fatalf("scope was not cleared: %s", got.Body)
	}
	if entry := latest(t, f.owner, orgID); entry.Summary["environment_from"] != site.EnvironmentID {
		t.Fatalf("scope removal audit row: %+v", entry)
	}
	second := f.member(core.RoleOwner)
	fresh := w.login(t, f.tenant.UserID)
	before := w.auditCount(t, f.tenant)
	expect(t, f.owner.Do("PATCH", base(orgID)+"/members/"+target, map[string]any{}), 400, "CHANGE_REQUIRED")
	expect(t, f.owner.Do("PATCH", base(orgID)+"/members/"+target, map[string]any{"environment_id": "not-a-uuid"}), 400, "ENVIRONMENT_UNKNOWN")
	expect(t, fresh.Do("PATCH", base(orgID)+"/members/"+second, map[string]any{"environment_id": site.EnvironmentID}), 400, "OWNER_SCOPE_FORBIDDEN")
	expect(t, fresh.Do("PATCH", base(orgID)+"/members/"+f.tenant.UserID, map[string]any{"environment_id": site.EnvironmentID}), 403, "SELF_ROLE_CHANGE")
	if w.auditCount(t, f.tenant) != before {
		t.Fatal("refused member changes were audited")
	}
	expect(t, fresh.Do("PATCH", base(orgID)+"/members/"+second, map[string]any{"role": core.RoleAdmin, "environment_id": site.EnvironmentID}), 200, "")
	if seen := teamList(t, f.owner, orgID)[second]; seen.Role != core.RoleAdmin || seen.EnvironmentID == nil {
		t.Fatalf("owner demoted into a scoped admin: %+v", seen)
	}
	expect(t, fresh.Do("PATCH", base(orgID)+"/members/"+second, map[string]any{"role": core.RoleOwner}), 400, "OWNER_SCOPE_FORBIDDEN")
	if w.owners(t, f.tenant) != 1 {
		t.Fatal("owner count changed")
	}
}

func TestScopedMembersSeeOnlyTheirEnvironment(t *testing.T) {
	w := teamWorld(t)
	f := newFixture(t, w)
	orgID := f.tenant.OrgID
	inside := coretest.NewSite(t, w.app, f.tenant, coretest.Unique("inside")+".example.test")
	outside := coretest.NewSite(t, w.app, f.tenant, coretest.Unique("outside")+".example.test")
	insideAgent := coretest.NewAgent(t, w.app, f.tenant, inside)
	outsideAgent := coretest.NewAgent(t, w.app, f.tenant, outside)
	ctx := context.Background()
	for _, place := range []struct {
		site  coretest.Site
		agent core.AgentIdentity
	}{{inside, insideAgent}, {outside, outsideAgent}} {
		err := w.app.Tx(ctx, orgID, f.tenant.UserID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO waf.events (org_id, environment_id, site_id, agent_id, request_id, decision_id, route_id, policy_version, mode, action, would_action, origin, severity, reason_code, http_status, at)
				VALUES ($1, $2, $3, $4, $5, $6, 'checkout-v1', 'rev-1', 'enforce', 'block', 'block', 'security', 'HIGH', 'TEST_REASON', 403, $7)`,
				orgID, place.site.EnvironmentID, place.site.SiteID, place.agent.AgentID, ids.New("req_"), ids.New("dec_"), w.app.Now().Add(-time.Minute))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	role := createRole(t, f.owner, orgID, "Scoped operator", core.ProjectRead, core.ProjectWrite, core.AgentRead, core.AgentRevoke, core.EventRead, core.AuditRead, core.KeyRead)
	_, client := w.join(t, f.owner, orgID, map[string]any{"role_id": role.ID, "environment_id": inside.EnvironmentID})
	got := client.Do("GET", base(orgID)+"/events?limit=50", nil)
	expect(t, got, 200, "")
	var listedEvents struct {
		Items []struct {
			EnvironmentID string `json:"environment_id"`
			SiteID        string `json:"site_id"`
		} `json:"items"`
	}
	got.JSON(t, &listedEvents)
	if len(listedEvents.Items) != 1 || listedEvents.Items[0].SiteID != inside.SiteID {
		t.Fatalf("scoped member events: %s", got.Body)
	}
	got = client.Do("GET", base(orgID)+"/events?limit=50&environment="+outside.EnvironmentID, nil)
	got.JSON(t, &listedEvents)
	if got.Status != 200 || len(listedEvents.Items) != 1 || listedEvents.Items[0].SiteID != inside.SiteID {
		t.Fatalf("scoped member widened the environment filter: %s", got.Body)
	}
	got = client.Do("GET", base(orgID)+"/agents", nil)
	expect(t, got, 200, "")
	if !strings.Contains(string(got.Body), insideAgent.AgentID) || strings.Contains(string(got.Body), outsideAgent.AgentID) {
		t.Fatalf("scoped member agents: %s", got.Body)
	}
	got = client.Do("GET", base(orgID)+"/projects", nil)
	expect(t, got, 200, "")
	if !strings.Contains(string(got.Body), inside.ProjectID) || strings.Contains(string(got.Body), outside.ProjectID) {
		t.Fatalf("scoped member projects: %s", got.Body)
	}
	expect(t, client.Do("GET", base(orgID)+"/sites/"+outside.SiteID, nil), 404, "SITE_UNKNOWN")
	expect(t, client.Do("GET", base(orgID)+"/sites/"+inside.SiteID, nil), 200, "")
	expect(t, client.Do("GET", base(orgID)+"/environments/"+outside.EnvironmentID+"/sites", nil), 404, "ENVIRONMENT_UNKNOWN")
	expect(t, client.Do("GET", base(orgID)+"/audit", nil), 403, "PERMISSION_DENIED")
	expect(t, client.Do("GET", base(orgID)+"/api-keys", nil), 403, "PERMISSION_DENIED")
	expect(t, client.Do("POST", base(orgID)+"/projects", map[string]string{"name": "Escape"}), 403, "ENVIRONMENT_SCOPE_DENIED")
	expect(t, client.Do("POST", base(orgID)+"/agents/"+outsideAgent.AgentID+"/revoke", map[string]string{"reason": "scoped revoke"}), 403, "ENVIRONMENT_SCOPE_DENIED")
	expect(t, client.Do("POST", base(orgID)+"/invitations", map[string]any{"email": coretest.Email("x"), "role": core.RoleReadOnly}), 403, "PERMISSION_DENIED")
	standing := standingOf(t, client, orgID)
	if slices.Contains(standing.Permissions, core.KeyRead) || !slices.Contains(standing.Permissions, core.AgentRevoke) {
		t.Fatalf("scoped standing: %+v", standing)
	}
}

func TestCustomRoleTableIsTenantIsolated(t *testing.T) {
	w := newWorld(t)
	f := newFixture(t, w)
	other := coretest.NewTenant(t, w.app)
	role := createRole(t, f.owner, f.tenant.OrgID, "Private", core.EventRead)
	ctx := context.Background()
	count := func(organization, user string) int {
		var n int
		w.row(t, organization, user, "SELECT count(*) FROM waf.custom_roles WHERE id = $1", []any{role.ID}, &n)
		return n
	}
	if count(f.tenant.OrgID, "") != 1 || count(other.OrgID, other.UserID) != 0 || count("", "") != 0 || count("", other.UserID) != 0 {
		t.Fatal("custom roles leak across organisations")
	}
	holder, _ := w.join(t, f.owner, f.tenant.OrgID, map[string]any{"role_id": role.ID})
	if count("", holder) != 1 {
		t.Fatal("a member cannot read the role they hold outside the organisation context")
	}
	err := w.app.Tx(ctx, other.OrgID, other.UserID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE waf.custom_roles SET permissions = $2 WHERE id = $1", role.ID, core.Permissions)
		if err == nil && tag.RowsAffected() != 0 {
			t.Error("another organisation updated the role")
		}
		_, err = tx.Exec(ctx, "INSERT INTO waf.custom_roles (org_id, name, permissions, created_by) VALUES ($1, 'Forged', $2, $3)", f.tenant.OrgID, []string{core.EventRead}, other.UserID)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatalf("cross-organisation insert was not refused: %v", err)
	}
	var own int
	w.row(t, f.tenant.OrgID, f.tenant.UserID, "SELECT count(*) FROM waf.member_activity()", nil, &own)
	var foreign int
	w.row(t, f.tenant.OrgID, other.UserID, "SELECT count(*) FROM waf.member_activity()", nil, &foreign)
	if own == 0 || foreign != 0 {
		t.Fatalf("member activity: own %d, foreign caller %d", own, foreign)
	}
}

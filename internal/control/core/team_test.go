package core_test

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func teamHandler(app *core.App) http.Handler {
	mux := http.NewServeMux()
	echo := func(w http.ResponseWriter, _ *http.Request, actor *core.Actor) {
		core.JSON(w, http.StatusOK, map[string]any{"role": actor.Role, "custom_role_id": actor.CustomRoleID, "role_name": actor.RoleName, "environment": actor.Environment, "permissions": actor.PermissionList(), "can_export": actor.Can(core.EventExport)})
	}
	mux.HandleFunc("GET /api/v1/orgs/{org}/events", app.Org(core.EventRead, echo))
	mux.HandleFunc("GET /api/v1/orgs/{org}/policy", app.Org(core.PolicyWrite, echo))
	mux.HandleFunc("GET /api/v1/orgs/{org}/keys", app.Org(core.KeyRead, echo))
	mux.HandleFunc("GET /api/v1/orgs/{org}/alerts", app.OrgWide(core.AuditRead, echo))
	return mux
}

func customRole(t testing.TB, app *core.App, tenant coretest.Tenant, name string, permissions ...string) string {
	t.Helper()
	var id string
	ctx := context.Background()
	err := app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "INSERT INTO waf.custom_roles (org_id, name, permissions, created_by) VALUES ($1, $2, $3, $4) RETURNING id::text", tenant.OrgID, name, permissions, tenant.UserID).Scan(&id)
	})
	if err != nil {
		t.Fatalf("could not create custom role: %v", err)
	}
	return id
}

func assign(t testing.TB, app *core.App, tenant coretest.Tenant, user, role, customID, environment string) {
	t.Helper()
	ctx := context.Background()
	err := app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE waf.memberships SET role = $3, custom_role_id = nullif($4, '')::uuid, environment_id = nullif($5, '')::uuid WHERE org_id = $1 AND user_id = $2", tenant.OrgID, user, role, customID, environment)
		return err
	})
	if err != nil {
		t.Fatalf("could not assign role: %v", err)
	}
}

type echoed struct {
	Role         string   `json:"role"`
	CustomRoleID string   `json:"custom_role_id"`
	RoleName     string   `json:"role_name"`
	Environment  string   `json:"environment"`
	Permissions  []string `json:"permissions"`
	CanExport    bool     `json:"can_export"`
}

func TestPermissionCatalogueIsGroupedOnce(t *testing.T) {
	seen := map[string]int{}
	for _, area := range core.Areas {
		if area.Name == "" || len(area.Permissions) == 0 {
			t.Fatalf("empty area: %+v", area)
		}
		for _, permission := range area.Permissions {
			seen[permission]++
		}
	}
	if len(seen) != len(core.Permissions) {
		t.Fatalf("areas cover %d permissions, catalogue has %d", len(seen), len(core.Permissions))
	}
	for _, permission := range core.Permissions {
		if seen[permission] != 1 {
			t.Errorf("permission %s appears %d times in the areas", permission, seen[permission])
		}
	}
	if !slices.Contains(core.Permissions, core.MemberRoles) || !core.Allowed(core.RoleOwner, core.MemberRoles) || !core.Allowed(core.RoleAdmin, core.MemberRoles) {
		t.Fatal("owner and admin must manage roles")
	}
	for _, role := range []string{core.RoleAnalyst, core.RoleDeveloper, core.RolePublisher, core.RoleReadOnly} {
		if core.Allowed(role, core.MemberRoles) {
			t.Errorf("%s can manage roles", role)
		}
	}
	if !slices.Equal(core.OwnerOnly, []string{core.OrgDelete, core.NetworkWide}) {
		t.Fatalf("owner-only permissions: %v", core.OwnerOnly)
	}
	if core.ValidRole(core.RoleCustom) {
		t.Fatal("the custom marker is not a role that can be assigned by name")
	}
}

func TestNormalizeAndEffectivePermissions(t *testing.T) {
	got, ok := core.Normalize([]string{core.RestrictionRead, core.EventRead, core.EventRead})
	if !ok || !slices.Equal(got, []string{core.EventRead, core.RestrictionRead}) {
		t.Fatalf("normalized permissions: %v %v", got, ok)
	}
	for _, bad := range [][]string{nil, {}, {"missing.permission"}, {core.EventRead, "billing.read"}} {
		if _, ok := core.Normalize(bad); ok {
			t.Errorf("accepted %v", bad)
		}
	}
	if owner := core.RolePermissions(core.RoleOwner); !slices.Equal(owner, core.Permissions) {
		t.Fatalf("owner permissions: %v", owner)
	}
	if core.RolePermissions(core.RoleCustom) != nil || core.RolePermissions("superuser") != nil {
		t.Fatal("unknown roles have permissions")
	}
	reader := core.RolePermissions(core.RoleReadOnly)
	if slices.Contains(reader, core.EventExport) || !slices.Contains(reader, core.EventRead) {
		t.Fatalf("read-only permissions: %v", reader)
	}
	custom := core.Effective(core.RoleCustom, []string{core.KeyRead, core.EventRead, "missing.permission"}, "")
	if !slices.Equal(custom, []string{core.OrgRead, core.EventRead, core.KeyRead}) {
		t.Fatalf("custom effective permissions: %v", custom)
	}
	scoped := core.Effective(core.RoleAdmin, nil, "5b3b8a3e-1111-4222-8333-444444444444")
	for _, permission := range core.OrganizationWide {
		if slices.Contains(scoped, permission) {
			t.Errorf("scoped admin keeps the organisation-wide permission %s", permission)
		}
	}
	for _, permission := range []string{core.EventRead, core.PolicyWrite, core.RestrictionApprove, core.MemberRead} {
		if !slices.Contains(scoped, permission) {
			t.Errorf("scoped admin lost %s", permission)
		}
	}
	for _, permission := range []string{core.OrgUpdate, core.MemberInvite, core.MemberUpdate, core.MemberRemove, core.MemberRoles, core.KeyRead, core.KeyWrite, core.SupportGrant, core.NetworkWide, core.OrgDelete} {
		if !slices.Contains(core.OrganizationWide, permission) {
			t.Errorf("%s must be organisation-wide", permission)
		}
	}
	if !slices.Equal(core.Effective(core.RoleCustom, nil, ""), []string{core.OrgRead}) {
		t.Fatal("every member must be able to read the organisation")
	}
	holder := &core.Actor{Permissions: map[string]bool{core.EventRead: true, core.PolicyRead: true}}
	if !holder.Can(core.EventRead) || holder.Can(core.PolicyWrite) || !holder.Holds([]string{core.EventRead, core.PolicyRead}) || holder.Holds([]string{core.EventRead, core.PolicyWrite}) || !holder.Holds(nil) {
		t.Fatal("actor permission helpers disagree with the permission set")
	}
	if !slices.Equal(holder.PermissionList(), []string{core.EventRead, core.PolicyRead}) {
		t.Fatalf("permission list is not in catalogue order: %v", holder.PermissionList())
	}
}

func TestGateUsesCustomRoleAndEnvironmentScope(t *testing.T) {
	app, _ := coretest.New(t)
	tenant := coretest.NewTenant(t, app)
	site := coretest.NewSite(t, app, tenant, coretest.Unique("scope")+".example.test")
	h := teamHandler(app)
	base := "/api/v1/orgs/" + tenant.OrgID
	owner := coretest.Login(t, app, h, tenant.UserID)
	var seen echoed
	got := owner.Do("GET", base+"/events", nil)
	got.JSON(t, &seen)
	if got.Status != 200 || seen.Role != core.RoleOwner || !slices.Equal(seen.Permissions, core.Permissions) || !seen.CanExport || seen.Environment != "" {
		t.Fatalf("owner actor: %d %s", got.Status, got.Body)
	}
	role := customRole(t, app, tenant, "Events reader", core.EventRead, core.KeyRead)
	member := coretest.NewMember(t, app, tenant, core.RoleReadOnly)
	assign(t, app, tenant, member.UserID, core.RoleCustom, role, "")
	client := coretest.Login(t, app, h, member.UserID)
	got = client.Do("GET", base+"/events", nil)
	got.JSON(t, &seen)
	if got.Status != 200 || seen.Role != core.RoleCustom || seen.CustomRoleID != role || seen.RoleName != "Events reader" || !slices.Equal(seen.Permissions, []string{core.OrgRead, core.EventRead, core.KeyRead}) || seen.CanExport {
		t.Fatalf("custom role actor: %d %s", got.Status, got.Body)
	}
	if got := client.Do("GET", base+"/policy", nil); got.Status != 403 || got.Code() != "PERMISSION_DENIED" {
		t.Fatalf("custom role reached a permission it does not hold: %d %s", got.Status, got.Body)
	}
	if got := client.Do("GET", base+"/keys", nil); got.Status != 200 {
		t.Fatalf("unscoped custom role lost a granted permission: %d %s", got.Status, got.Body)
	}
	if got := client.Do("GET", base+"/alerts", nil); got.Status != 403 || got.Code() != "PERMISSION_DENIED" {
		t.Fatalf("organisation-wide gate ignored the permission: %d %s", got.Status, got.Body)
	}
	ctx := context.Background()
	if err := app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE waf.custom_roles SET permissions = $2 WHERE id = $1", role, []string{core.EventRead, core.EventExport, core.AuditRead, core.KeyRead})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	got = client.Do("GET", base+"/events", nil)
	got.JSON(t, &seen)
	if !seen.CanExport {
		t.Fatalf("a role edit did not reach the next request: %s", got.Body)
	}
	if got := client.Do("GET", base+"/alerts", nil); got.Status != 200 {
		t.Fatalf("unscoped member was refused an organisation-wide read: %d %s", got.Status, got.Body)
	}
	assign(t, app, tenant, member.UserID, core.RoleCustom, role, site.EnvironmentID)
	got = client.Do("GET", base+"/events", nil)
	got.JSON(t, &seen)
	if got.Status != 200 || seen.Environment != site.EnvironmentID || slices.Contains(seen.Permissions, core.KeyRead) {
		t.Fatalf("scoped actor: %d %s", got.Status, got.Body)
	}
	if got := client.Do("GET", base+"/keys", nil); got.Status != 403 || got.Code() != "PERMISSION_DENIED" {
		t.Fatalf("scoped member kept an organisation-wide permission: %d %s", got.Status, got.Body)
	}
	if got := client.Do("GET", base+"/alerts", nil); got.Status != 403 || got.Code() != "ENVIRONMENT_SCOPE_DENIED" {
		t.Fatalf("scoped member reached an organisation-wide route: %d %s", got.Status, got.Body)
	}
	admin := coretest.NewMember(t, app, tenant, core.RoleAdmin)
	assign(t, app, tenant, admin.UserID, core.RoleAdmin, "", site.EnvironmentID)
	adminClient := coretest.Login(t, app, h, admin.UserID)
	got = adminClient.Do("GET", base+"/events", nil)
	got.JSON(t, &seen)
	if seen.Role != core.RoleAdmin || seen.Environment != site.EnvironmentID || slices.Contains(seen.Permissions, core.MemberInvite) || !slices.Contains(seen.Permissions, core.PolicyWrite) {
		t.Fatalf("scoped admin: %s", got.Body)
	}
}

func TestOrganizationWideGateRefusesEnvironmentKeys(t *testing.T) {
	app, _ := coretest.New(t)
	tenant := coretest.NewTenant(t, app)
	site := coretest.NewSite(t, app, tenant, coretest.Unique("keyed")+".example.test")
	h := teamHandler(app)
	base := "/api/v1/orgs/" + tenant.OrgID
	key := func(environment string) string {
		secret, digest, err := authn.Token("wafk_abcdefgh_")
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		err = app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "INSERT INTO waf.api_keys (org_id, environment_id, name, prefix, key_hash, permissions, created_by, expires_at) VALUES ($1, nullif($2, '')::uuid, 'ci', 'wafk_abcdefgh', $3, $4, $5, $6)",
				tenant.OrgID, environment, digest, []string{core.EventRead, core.AuditRead}, tenant.UserID, app.Now().Add(time.Hour))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	bound := &coretest.Client{T: t, Handler: h, Bearer: key(site.EnvironmentID)}
	if got := bound.Do("GET", base+"/alerts", nil); got.Status != 403 || got.Code() != "ENVIRONMENT_SCOPE_DENIED" {
		t.Fatalf("environment key reached an organisation-wide route: %d %s", got.Status, got.Body)
	}
	var seen echoed
	got := bound.Do("GET", base+"/events", nil)
	got.JSON(t, &seen)
	if got.Status != 200 || !slices.Equal(seen.Permissions, []string{core.EventRead, core.AuditRead}) || seen.Environment != site.EnvironmentID {
		t.Fatalf("environment key actor: %d %s", got.Status, got.Body)
	}
	open := &coretest.Client{T: t, Handler: h, Bearer: key("")}
	if got := open.Do("GET", base+"/alerts", nil); got.Status != 200 {
		t.Fatalf("organisation key was refused: %d %s", got.Status, got.Body)
	}
}

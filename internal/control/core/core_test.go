package core_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func handler(app *core.App) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/me", app.Session(func(w http.ResponseWriter, _ *http.Request, actor *core.Actor) {
		core.JSON(w, http.StatusOK, map[string]string{"user": actor.UserID, "email": actor.Email})
	}))
	mux.HandleFunc("POST /api/v1/write", app.Session(func(w http.ResponseWriter, _ *http.Request, _ *core.Actor) {
		core.JSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("GET /api/v1/orgs/{org}/read", app.Org(core.OrgRead, func(w http.ResponseWriter, _ *http.Request, actor *core.Actor) {
		core.JSON(w, http.StatusOK, map[string]string{"org": actor.OrgID, "role": actor.Role})
	}))
	mux.HandleFunc("POST /api/v1/orgs/{org}/delete", app.Org(core.OrgDelete, func(w http.ResponseWriter, _ *http.Request, actor *core.Actor) {
		if !app.Fresh(w, actor) {
			return
		}
		core.JSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))
	return mux
}

func TestSessionCookieAuthenticatesAndExpires(t *testing.T) {
	app, clock := coretest.New(t)
	tenant := coretest.NewTenant(t, app)
	h := handler(app)
	client := coretest.Login(t, app, h, tenant.UserID)
	var me map[string]string
	got := client.Do("GET", "/api/v1/me", nil)
	got.JSON(t, &me)
	if got.Status != 200 || me["user"] != tenant.UserID || me["email"] != tenant.Email || got.Header.Get("Cache-Control") != "no-store" || got.Header.Get("X-Request-Id") == "" {
		t.Fatalf("session response: %d %s", got.Status, got.Body)
	}
	anonymous := &coretest.Client{T: t, Handler: h}
	if got := anonymous.Do("GET", "/api/v1/me", nil); got.Status != 401 || got.Code() != "SESSION_REQUIRED" {
		t.Fatalf("request without session: %d %s", got.Status, got.Body)
	}
	forged := &coretest.Client{T: t, Handler: h, Cookie: "ses_" + strings.Repeat("A", 43)}
	if got := forged.Do("GET", "/api/v1/me", nil); got.Status != 401 {
		t.Fatalf("forged cookie: %d", got.Status)
	}
	clock.Advance(29 * time.Minute)
	if got := client.Do("GET", "/api/v1/me", nil); got.Status != 200 {
		t.Fatalf("session dropped at minute 29: %d", got.Status)
	}
	clock.Advance(29 * time.Minute)
	if got := client.Do("GET", "/api/v1/me", nil); got.Status != 200 {
		t.Fatalf("session in use was not extended: %d", got.Status)
	}
	clock.Advance(31 * time.Minute)
	if got := client.Do("GET", "/api/v1/me", nil); got.Status != 401 {
		t.Fatalf("idle session is still valid: %d", got.Status)
	}
	long := coretest.Login(t, app, h, tenant.UserID)
	for range 30 {
		clock.Advance(25 * time.Minute)
		long.Do("GET", "/api/v1/me", nil)
	}
	if got := long.Do("GET", "/api/v1/me", nil); got.Status != 401 {
		t.Fatalf("absolute lifetime limit was not applied: %d", got.Status)
	}
}

func TestUnsafeRequestsNeedTokenAndSameOrigin(t *testing.T) {
	app, _ := coretest.New(t)
	tenant := coretest.NewTenant(t, app)
	h := handler(app)
	client := coretest.Login(t, app, h, tenant.UserID)
	if got := client.Do("POST", "/api/v1/write", map[string]int{}); got.Status != 200 {
		t.Fatalf("valid write: %d %s", got.Status, got.Body)
	}
	missing := *client
	missing.CSRF = ""
	if got := missing.Do("POST", "/api/v1/write", map[string]int{}); got.Status != 403 || got.Code() != "CSRF_REJECTED" {
		t.Fatalf("write without token: %d %s", got.Status, got.Body)
	}
	wrong := *client
	wrong.CSRF = "csrf_" + strings.Repeat("B", 43)
	if got := wrong.Do("POST", "/api/v1/write", map[string]int{}); got.Status != 403 {
		t.Fatalf("wrong token: %d", got.Status)
	}
	foreign := *client
	foreign.Origin = "https://evil.example.net"
	if got := foreign.Do("POST", "/api/v1/write", map[string]int{}); got.Status != 403 || got.Code() != "CSRF_REJECTED" {
		t.Fatalf("write from another origin: %d %s", got.Status, got.Body)
	}
	other := coretest.Login(t, app, h, tenant.UserID)
	crossed := *client
	crossed.CSRF = other.CSRF
	if got := crossed.Do("POST", "/api/v1/write", map[string]int{}); got.Status != 403 {
		t.Fatalf("another session's token was accepted: %d", got.Status)
	}
}

func TestOrganizationScopeComesFromMembership(t *testing.T) {
	app, clock := coretest.New(t)
	a, b := coretest.NewTenant(t, app), coretest.NewTenant(t, app)
	h := handler(app)
	owner := coretest.Login(t, app, h, a.UserID)
	var seen map[string]string
	got := owner.Do("GET", "/api/v1/orgs/"+a.OrgID+"/read", nil)
	got.JSON(t, &seen)
	if got.Status != 200 || seen["org"] != a.OrgID || seen["role"] != "owner" {
		t.Fatalf("own organization: %d %s", got.Status, got.Body)
	}
	for _, path := range []string{"/api/v1/orgs/" + b.OrgID + "/read", "/api/v1/orgs/00000000-0000-4000-8000-000000000000/read", "/api/v1/orgs/invalid/read"} {
		if got := owner.Do("GET", path, nil); got.Status != 404 || got.Code() != "ORGANIZATION_UNKNOWN" {
			t.Fatalf("status for %s is %d %s", path, got.Status, got.Body)
		}
	}
	reader := coretest.NewMember(t, app, a, core.RoleReadOnly)
	viewer := coretest.Login(t, app, h, reader.UserID)
	if got := viewer.Do("GET", "/api/v1/orgs/"+a.OrgID+"/read", nil); got.Status != 200 {
		t.Fatalf("read-only member could not read: %d", got.Status)
	}
	if got := viewer.Do("POST", "/api/v1/orgs/"+a.OrgID+"/delete", map[string]int{}); got.Status != 403 || got.Code() != "PERMISSION_DENIED" {
		t.Fatalf("read-only member could delete: %d %s", got.Status, got.Body)
	}
	if got := owner.Do("POST", "/api/v1/orgs/"+a.OrgID+"/delete", map[string]int{}); got.Status != 200 {
		t.Fatalf("sensitive action with a new session: %d %s", got.Status, got.Body)
	}
	clock.Advance(11 * time.Minute)
	if got := owner.Do("POST", "/api/v1/orgs/"+a.OrgID+"/delete", map[string]int{}); got.Status != 403 || got.Code() != "REAUTH_REQUIRED" {
		t.Fatalf("sensitive action with stale verification: %d %s", got.Status, got.Body)
	}
}

func TestRowLevelSecurityHidesOtherTenantsAndContextEndsWithTransaction(t *testing.T) {
	app, _ := coretest.New(t)
	a, b := coretest.NewTenant(t, app), coretest.NewTenant(t, app)
	ctx := context.Background()
	count := func(org, user, query string, args ...any) int {
		var n int
		if err := app.Tx(ctx, org, user, func(tx pgx.Tx) error { return tx.QueryRow(ctx, query, args...).Scan(&n) }); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return n
	}
	if n := count(a.OrgID, a.UserID, "SELECT count(*) FROM waf.organizations"); n != 1 {
		t.Fatalf("number of organizations seen in organization context is %d", n)
	}
	if n := count(a.OrgID, a.UserID, "SELECT count(*) FROM waf.organizations WHERE id = $1", b.OrgID); n != 0 {
		t.Fatal("another organization could be read")
	}
	if n := count(a.OrgID, a.UserID, "SELECT count(*) FROM waf.memberships WHERE org_id = $1", b.OrgID); n != 0 {
		t.Fatal("another organization's memberships could be read")
	}
	if n := count(a.OrgID, a.UserID, "SELECT count(*) FROM waf.users WHERE id = $1", b.UserID); n != 0 {
		t.Fatal("another organization's user could be read")
	}
	if n := count("", "", "SELECT count(*) FROM waf.organizations"); n != 0 {
		t.Fatalf("query without context saw %d organizations", n)
	}
	if n := count("", "", "SELECT count(*) FROM waf.users"); n != 0 {
		t.Fatalf("query without context saw %d users", n)
	}
	err := app.Tx(ctx, a.OrgID, a.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO waf.projects (org_id, name) VALUES ($1, 'intrusion')", b.OrgID)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatalf("a row could be written to another organization: %v", err)
	}
	err = app.Tx(ctx, a.OrgID, a.UserID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE waf.organizations SET name = 'taken over' WHERE id = $1", b.OrgID)
		if err == nil && tag.RowsAffected() != 0 {
			t.Fatal("another organization was updated")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{"SELECT count(*) FROM waf.mailbox", "SELECT count(*) FROM waf.auth_attempts", "DELETE FROM waf.audit_log", "UPDATE waf.audit_log SET reason = 'x'", "DELETE FROM waf.events", "INSERT INTO waf.users (email, name, password_hash) VALUES ('x@example.com', 'x', 'x')", "INSERT INTO waf.organizations (slug, name) VALUES ('intrusion-org', 'x')", "INSERT INTO waf.platform_staff (user_id, role) VALUES ('" + a.UserID + "', 'operator')"} {
		err := app.Tx(ctx, a.OrgID, a.UserID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, statement)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("application role could run: %s (%v)", statement, err)
		}
	}
	conn, err := app.Pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SELECT set_config('waf.org_id', $1, true), set_config('waf.user_id', $2, true)", a.OrgID, a.UserID); err != nil {
		t.Fatal(err)
	}
	var inside int
	tx.QueryRow(ctx, "SELECT count(*) FROM waf.organizations").Scan(&inside)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var org, user string
	var after int
	if err := conn.QueryRow(ctx, "SELECT coalesce(current_setting('waf.org_id', true), ''), coalesce(current_setting('waf.user_id', true), ''), (SELECT count(*) FROM waf.organizations)").Scan(&org, &user, &after); err != nil {
		t.Fatal(err)
	}
	if inside != 1 || org != "" || user != "" || after != 0 {
		t.Fatalf("context stayed on the same connection after the transaction ended: inside %d, organization %q, user %q, after %d", inside, org, user, after)
	}
	var bypass, super bool
	if err := conn.QueryRow(ctx, "SELECT rolbypassrls, rolsuper FROM pg_roles WHERE rolname = current_user").Scan(&bypass, &super); err != nil {
		t.Fatal(err)
	}
	var owned int
	conn.QueryRow(ctx, "SELECT count(*) FROM pg_tables WHERE schemaname = 'waf' AND tableowner = current_user").Scan(&owned)
	if bypass || super || owned != 0 {
		t.Fatalf("application role is privileged: bypass=%v super=%v owned tables=%d", bypass, super, owned)
	}
}

func TestRoleMatrixIsExplicit(t *testing.T) {
	for _, role := range core.Roles {
		if !core.ValidRole(role) || !core.Allowed(role, core.OrgRead) || !core.Allowed(role, core.MemberRead) {
			t.Errorf("role %s lacks the basic read permission", role)
		}
	}
	if core.ValidRole("superuser") || core.Allowed("superuser", core.OrgRead) || core.Allowed(core.RoleOwner, "missing.permission") {
		t.Fatal("undefined role or permission was accepted")
	}
	for _, permission := range core.Permissions {
		if !core.Allowed(core.RoleOwner, permission) {
			t.Errorf("owner lacks permission %s", permission)
		}
		if core.Allowed(core.RoleAdmin, permission) != (permission != core.OrgDelete && permission != core.NetworkWide) {
			t.Errorf("permission %s is not expected for admin", permission)
		}
	}
	denied := map[string][]string{
		core.RoleReadOnly:  {core.MemberInvite, core.ProjectWrite, core.AgentEnroll, core.AgentRevoke, core.EventExport, core.AuditRead, core.KeyWrite, core.PolicyWrite, core.ConnectorWrite, core.RestrictionApprove, core.EnforcementHalt, core.NetworkWide},
		core.RoleAnalyst:   {core.MemberInvite, core.ProjectWrite, core.AgentEnroll, core.AgentRevoke, core.KeyWrite, core.PolicyWrite, core.PolicyPublish, core.ConnectorWrite, core.RestrictionApprove, core.EnforcementHalt, core.NetworkWide},
		core.RoleDeveloper: {core.MemberInvite, core.AgentRevoke, core.PolicyPublish, core.PolicyApprove, core.AuditRead, core.EventExport, core.OrgUpdate, core.RestrictionApprove, core.EnforcementHalt, core.NetworkWide},
		core.RolePublisher: {core.MemberInvite, core.ProjectWrite, core.AgentRevoke, core.AuditRead, core.KeyWrite, core.OrgUpdate, core.ConnectorWrite, core.EnforcementHalt, core.NetworkWide},
	}
	if core.ValidRole("billing") || core.Allowed("billing", core.OrgRead) || len(core.Roles) != 6 {
		t.Fatalf("the product has no billing role: %v", core.Roles)
	}
	for _, role := range core.Roles {
		if !core.Allowed(role, core.OrgRead) || !core.Allowed(role, core.EventRead) {
			t.Errorf("role %s must be able to read the organisation and its events", role)
		}
	}
	for _, permission := range core.Permissions {
		if strings.HasPrefix(permission, "billing") {
			t.Errorf("permission %s belongs to a product that has no billing", permission)
		}
	}
	for role, permissions := range denied {
		for _, permission := range permissions {
			if core.Allowed(role, permission) {
				t.Errorf("role %s has permission %s", role, permission)
			}
		}
	}
	for _, permission := range core.KeyPermissions {
		if permission == core.MemberInvite || permission == core.OrgDelete || permission == core.KeyWrite || permission == core.AgentRevoke {
			t.Errorf("management key can carry permission %s", permission)
		}
	}
}

func TestAttemptLimiterUsesSlidingWindow(t *testing.T) {
	app, clock := coretest.New(t)
	bucket := coretest.Unique("trial")
	for i := range 3 {
		if ok, err := app.Attempt(context.Background(), bucket, time.Minute, 3); err != nil || !ok {
			t.Fatalf("attempt %d was rejected: %v", i, err)
		}
		clock.Advance(10 * time.Second)
	}
	if ok, _ := app.Attempt(context.Background(), bucket, time.Minute, 3); ok {
		t.Fatal("attempt was accepted after the limit was exceeded")
	}
	if ok, _ := app.Attempt(context.Background(), coretest.Unique("trial"), time.Minute, 3); !ok {
		t.Fatal("another bucket was affected")
	}
	clock.Advance(31 * time.Second)
	if ok, _ := app.Attempt(context.Background(), bucket, time.Minute, 3); !ok {
		t.Fatal("attempt was not accepted after the window slid")
	}
	scaled, err := core.New(app.Pool, core.Config{PublicURL: coretest.PublicURL, MFAKey: app.Config.MFAKey, AttemptScale: 3}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	wide := coretest.Unique("trial")
	for i := range 6 {
		if ok, _ := scaled.Attempt(context.Background(), wide, time.Minute, 2); !ok {
			t.Fatalf("attempt %d was rejected at the scaled limit", i)
		}
	}
	if ok, _ := scaled.Attempt(context.Background(), wide, time.Minute, 2); ok {
		t.Fatal("attempt was accepted after the scaled limit was exceeded")
	}
	if app.Config.AttemptScale != 1 {
		t.Fatalf("default scale %d", app.Config.AttemptScale)
	}
}

func TestAgentIdentityComesFromActiveCertificateSerial(t *testing.T) {
	app, clock := coretest.New(t)
	tenant := coretest.NewTenant(t, app)
	site := coretest.NewSite(t, app, tenant, coretest.Unique("shop")+".example.com")
	agent := coretest.NewAgent(t, app, tenant, site)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /agent/v1/identity", app.Agent(func(w http.ResponseWriter, _ *http.Request, got *core.AgentIdentity) {
		core.JSON(w, http.StatusOK, map[string]string{"agent": got.AgentID, "org": got.OrgID, "site": got.SiteID, "environment": got.EnvironmentID})
	}))
	client := &coretest.Client{T: t, Handler: mux, Serial: agent.Serial}
	var seen map[string]string
	got := client.Do("POST", "/agent/v1/identity", map[string]int{})
	got.JSON(t, &seen)
	if got.Status != 200 || seen["agent"] != agent.AgentID || seen["org"] != tenant.OrgID || seen["site"] != site.SiteID || seen["environment"] != site.EnvironmentID {
		t.Fatalf("agent identity: %d %s", got.Status, got.Body)
	}
	anonymous := &coretest.Client{T: t, Handler: mux}
	if got := anonymous.Do("POST", "/agent/v1/identity", map[string]int{}); got.Status != 401 || got.Code() != "AGENT_CERTIFICATE_REQUIRED" {
		t.Fatalf("agent without certificate: %d %s", got.Status, got.Body)
	}
	unknown := &coretest.Client{T: t, Handler: mux, Serial: strings.Repeat("9", 32)}
	if got := unknown.Do("POST", "/agent/v1/identity", map[string]int{}); got.Status != 403 || got.Code() != "AGENT_CERTIFICATE_REJECTED" {
		t.Fatalf("unknown serial: %d %s", got.Status, got.Body)
	}
	ctx := context.Background()
	if err := app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE waf.agent_certificates SET revoked_at = $2, revoke_reason = 'test' WHERE serial = $1", agent.Serial, app.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := client.Do("POST", "/agent/v1/identity", map[string]int{}); got.Status != 403 {
		t.Fatalf("revoked certificate was accepted: %d", got.Status)
	}
	fresh := coretest.NewAgent(t, app, tenant, site)
	late := &coretest.Client{T: t, Handler: mux, Serial: fresh.Serial}
	clock.Advance(25 * time.Hour)
	if got := late.Do("POST", "/agent/v1/identity", map[string]int{}); got.Status != 403 {
		t.Fatalf("expired certificate was accepted: %d", got.Status)
	}
}

func TestPendingAndAnySessionGuards(t *testing.T) {
	app, _ := coretest.New(t)
	tenant := coretest.NewTenant(t, app)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /pending", app.PendingSession(func(w http.ResponseWriter, _ *http.Request, actor *core.Actor) {
		core.JSON(w, http.StatusOK, map[string]bool{"pending": actor.PendingMFA})
	}))
	mux.HandleFunc("POST /any", app.AnySession(func(w http.ResponseWriter, _ *http.Request, actor *core.Actor) {
		core.JSON(w, http.StatusOK, map[string]bool{"pending": actor.PendingMFA})
	}))
	full := coretest.Login(t, app, mux, tenant.UserID)
	if got := full.Do("POST", "/pending", map[string]int{}); got.Status != 403 || got.Code() != "SESSION_ALREADY_VERIFIED" {
		t.Fatalf("full session reached the pending endpoint: %d %s", got.Status, got.Body)
	}
	if got := full.Do("POST", "/any", map[string]int{}); got.Status != 200 || strings.Contains(string(got.Body), "true") {
		t.Fatalf("full session could not reach the public endpoint: %d %s", got.Status, got.Body)
	}
	ctx := context.Background()
	if err := app.AsUser(ctx, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE waf.sessions SET pending_mfa = true WHERE user_id = $1", tenant.UserID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := full.Do("POST", "/pending", map[string]int{}); got.Status != 200 {
		t.Fatalf("pending session: %d %s", got.Status, got.Body)
	}
	if got := full.Do("POST", "/any", map[string]int{}); got.Status != 200 || !strings.Contains(string(got.Body), "true") {
		t.Fatalf("pending session could not reach the public endpoint: %d %s", got.Status, got.Body)
	}
	missing := *full
	missing.CSRF = ""
	if got := missing.Do("POST", "/any", map[string]int{}); got.Status != 403 || got.Code() != "CSRF_REJECTED" {
		t.Fatalf("public endpoint accepted a write without token: %d %s", got.Status, got.Body)
	}
	bearer := &coretest.Client{T: t, Handler: mux, Bearer: "wafk_abcdefgh_" + strings.Repeat("A", 43)}
	for _, path := range []string{"/pending", "/any"} {
		if got := bearer.Do("POST", path, map[string]int{}); got.Status != 401 {
			t.Fatalf("key reached the %s endpoint: %d %s", path, got.Status, got.Body)
		}
	}
	anonymous := &coretest.Client{T: t, Handler: mux}
	if got := anonymous.Do("POST", "/any", map[string]int{}); got.Status != 401 {
		t.Fatalf("request without session: %d", got.Status)
	}
}

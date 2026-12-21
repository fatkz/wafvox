package core_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

type statementCounter struct {
	count atomic.Int64
}

func (c *statementCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.count.Add(1)
	return ctx
}

func (c *statementCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func tracedApp(t testing.TB) (*core.App, *statementCounter) {
	t.Helper()
	host, database := os.Getenv("PGHOST"), os.Getenv("PGDATABASE")
	if host == "" || database == "" {
		t.Fatal("INFRA-ERROR PGHOST and PGDATABASE are not set")
	}
	password, err := os.ReadFile(filepath.Join(os.Getenv("SECRETS_DIR"), "app_password"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	counter := &statementCounter{}
	cfg.ConnConfig.Host, cfg.ConnConfig.Port, cfg.ConnConfig.Database = host, 5432, database
	cfg.ConnConfig.User, cfg.ConnConfig.Password = "waf_app", strings.TrimRight(string(password), "\r\n")
	cfg.ConnConfig.TLSConfig, cfg.ConnConfig.Fallbacks = nil, nil
	cfg.ConnConfig.Tracer = counter
	cfg.MaxConns = 4
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	app, err := core.New(pool, core.Config{PublicURL: coretest.PublicURL, Origins: []string{coretest.PanelOrigin}, Product: "wafvox", MFAKey: bytes.Repeat([]byte{42}, 32)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return app, counter
}

func gateHandler(app *core.App) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/orgs/{org}/events", app.Org(core.EventRead, func(w http.ResponseWriter, _ *http.Request, actor *core.Actor) {
		core.JSON(w, http.StatusOK, map[string]bool{"export": actor.Can(core.EventExport)})
	}))
	return mux
}

func TestGateStatementsDoNotGrowWithCustomRoles(t *testing.T) {
	app, counter := tracedApp(t)
	tenant := coretest.NewTenant(t, app)
	site := coretest.NewSite(t, app, tenant, coretest.Unique("cost")+".example.test")
	h := gateHandler(app)
	path := "/api/v1/orgs/" + tenant.OrgID + "/events"
	measure := func(client *coretest.Client) int64 {
		t.Helper()
		if got := client.Do("GET", path, nil); got.Status != 200 {
			t.Fatalf("warm-up request: %d %s", got.Status, got.Body)
		}
		before := counter.count.Load()
		if got := client.Do("GET", path, nil); got.Status != 200 {
			t.Fatalf("measured request: %d %s", got.Status, got.Body)
		}
		return counter.count.Load() - before
	}
	builtIn := coretest.NewMember(t, app, tenant, core.RoleReadOnly)
	baseline := measure(coretest.Login(t, app, h, builtIn.UserID))
	everything := customRole(t, app, tenant, "Everything", core.Permissions...)
	custom := coretest.NewMember(t, app, tenant, core.RoleReadOnly)
	assign(t, app, tenant, custom.UserID, core.RoleCustom, everything, "")
	customCost := measure(coretest.Login(t, app, h, custom.UserID))
	scoped := coretest.NewMember(t, app, tenant, core.RoleReadOnly)
	assign(t, app, tenant, scoped.UserID, core.RoleCustom, everything, site.EnvironmentID)
	scopedCost := measure(coretest.Login(t, app, h, scoped.UserID))
	owner := measure(coretest.Login(t, app, h, tenant.UserID))
	if baseline == 0 || customCost != baseline || scopedCost != baseline || owner != baseline {
		t.Fatalf("statements per authorised request: built-in %d, custom %d, scoped custom %d, owner %d", baseline, customCost, scopedCost, owner)
	}
	t.Logf("statements per authorised request: %d for built-in, custom and scoped custom roles", baseline)
}

func BenchmarkPermissionCheck(b *testing.B) {
	actor := &core.Actor{Kind: "user", Role: core.RoleCustom, Permissions: map[string]bool{}}
	for _, permission := range core.Permissions {
		actor.Permissions[permission] = true
	}
	b.ReportAllocs()
	for b.Loop() {
		if !actor.Can(core.RestrictionApprove) || actor.Can("missing.permission") {
			b.Fatal("unexpected answer")
		}
	}
}

func BenchmarkEffectiveCustomRole(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if len(core.Effective(core.RoleCustom, core.Permissions, "")) != len(core.Permissions) {
			b.Fatal("unexpected permission count")
		}
	}
}

func BenchmarkGateCustomRole(b *testing.B) {
	app, _ := tracedApp(b)
	tenant := coretest.NewTenant(b, app)
	everything := customRole(b, app, tenant, "Everything", core.Permissions...)
	member := coretest.NewMember(b, app, tenant, core.RoleReadOnly)
	assign(b, app, tenant, member.UserID, core.RoleCustom, everything, "")
	h := gateHandler(app)
	client := coretest.Login(b, app, h, member.UserID)
	request := httptest.NewRequest("GET", "/api/v1/orgs/"+tenant.OrgID+"/events", nil)
	request.AddCookie(&http.Cookie{Name: core.CookieName, Value: client.Cookie})
	b.ReportAllocs()
	for b.Loop() {
		recorder := httptest.NewRecorder()
		h.ServeHTTP(recorder, request)
		if recorder.Code != 200 {
			b.Fatalf("request failed: %d %s", recorder.Code, recorder.Body)
		}
	}
}

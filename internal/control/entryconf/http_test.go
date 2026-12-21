package entryconf_test

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/entryconf"
)

type entryBench struct {
	t       *testing.T
	app     *core.App
	clock   *coretest.Clock
	handler http.Handler
}

type entryEstate struct {
	tenant coretest.Tenant
	site   coretest.Site
	agent  core.AgentIdentity
	client *coretest.Client
	path   string
}

type entryView struct {
	SiteID   string `json:"site_id"`
	Hostname string `json:"hostname"`
	Profile  string `json:"profile"`
	Verified bool   `json:"verified"`
	Kind     string `json:"kind"`
	Agents   []struct {
		ID        string `json:"id"`
		Connected bool   `json:"connected"`
	} `json:"agents"`
	Defaults entryconf.Settings `json:"defaults"`
	Current  *struct {
		Version  int                 `json:"version"`
		Digest   string              `json:"digest"`
		FileName string              `json:"file_name"`
		Content  string              `json:"content"`
		Settings *entryconf.Settings `json:"settings"`
	} `json:"current"`
	Previous *struct {
		Version int    `json:"version"`
		Content string `json:"content"`
	} `json:"previous"`
	Diff     string            `json:"diff"`
	Changed  bool              `json:"changed"`
	Checks   []entryconf.Check `json:"checks"`
	Ready    bool              `json:"ready"`
	Rollback []entryconf.Step  `json:"rollback"`
}

func newEntryBench(t *testing.T) *entryBench {
	t.Helper()
	app, clock := coretest.New(t)
	mux := http.NewServeMux()
	entryconf.Register(mux, app)
	return &entryBench{t: t, app: app, clock: clock, handler: mux}
}

func (b *entryBench) estate(hostname string) entryEstate {
	b.t.Helper()
	tenant := coretest.NewTenant(b.t, b.app)
	site := coretest.NewSite(b.t, b.app, tenant, hostname)
	out := entryEstate{tenant: tenant, site: site, agent: coretest.NewAgent(b.t, b.app, tenant, site), client: coretest.Login(b.t, b.app, b.handler, tenant.UserID)}
	out.path = "/api/v1/orgs/" + tenant.OrgID + "/sites/" + site.SiteID + "/entry-drafts"
	return out
}

func (b *entryBench) exec(tenant coretest.Tenant, query string, args ...any) {
	b.t.Helper()
	ctx := context.Background()
	err := b.app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, query, args...)
		return err
	})
	if err != nil {
		b.t.Fatalf("statement failed: %v", err)
	}
}

func (b *entryBench) count(tenant coretest.Tenant, query string, args ...any) int {
	b.t.Helper()
	ctx := context.Background()
	total := 0
	err := b.app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, query, args...).Scan(&total)
	})
	if err != nil {
		b.t.Fatalf("count failed: %v", err)
	}
	return total
}

func entrySettings(kind, agent string) entryconf.Settings {
	out := entryconf.Defaults(kind, []string{agent})
	out.Agents[0].Address = "agent:8444"
	out.TrustedProxies = []string{"172.31.250.0/24"}
	return out
}

func entryBody(kind string, settings entryconf.Settings) map[string]any {
	return map[string]any{"kind": kind, "settings": settings}
}

func entryExpect(t *testing.T, what string, reply coretest.Result, status int, code string) entryView {
	t.Helper()
	if reply.Status != status || reply.Code() != code {
		t.Fatalf("%s: expected %d %q, saw %d %s", what, status, code, reply.Status, reply.Body)
	}
	var out entryView
	if status < 300 {
		reply.JSON(t, &out)
	}
	return out
}

func entryCheck(view entryView, id string) entryconf.Check {
	for _, check := range view.Checks {
		if check.ID == id {
			return check
		}
	}
	return entryconf.Check{}
}

func TestEntryDraftVersionsDiffChecksAndRollback(t *testing.T) {
	b := newEntryBench(t)
	e := b.estate("shop.example.com")

	empty := entryExpect(t, "first read", e.client.Do("GET", e.path, nil), 200, "")
	if empty.Current != nil || empty.Previous != nil || empty.Diff != "" || empty.Kind != "nginx" || empty.Profile != "inline" || empty.Ready || len(empty.Checks) != 0 ||
		len(empty.Agents) != 1 || empty.Agents[0].ID != e.agent.AgentID || len(empty.Defaults.Agents) != 1 || empty.Defaults.Agents[0].AgentID != e.agent.AgentID || empty.Defaults.ListenPort != 443 {
		t.Fatalf("unexpected view before any draft: %+v", empty)
	}

	settings := entrySettings("nginx", e.agent.AgentID)
	first := entryExpect(t, "first draft", e.client.Do("POST", e.path, entryBody("nginx", settings)), 201, "")
	if first.Current == nil || first.Current.Version != 1 || !first.Changed || first.Previous != nil || first.Diff != "" || first.Current.FileName != "entry-shop.example.com.conf" ||
		!strings.Contains(first.Current.Content, "server_name shop.example.com;") || !strings.Contains(first.Current.Content, "server agent:8444 max_fails=1 fail_timeout=3s;") ||
		first.Current.Settings == nil || first.Current.Settings.ListenPort != 443 || len(first.Current.Digest) != 64 {
		t.Fatalf("unexpected first draft: %+v", first)
	}
	if entryCheck(first, "fields").State != "pass" || entryCheck(first, "site_verified").State != "fail" || entryCheck(first, "agents_enrolled").State != "pass" ||
		entryCheck(first, "agents_connected").State != "fail" || entryCheck(first, "certificate_paths").State != "pass" ||
		entryCheck(first, "syntax").State != "manual" || entryCheck(first, "syntax").Command != "nginx -t" || first.Ready {
		t.Fatalf("unexpected checks for an unverified site with a silent agent: %+v", first.Checks)
	}
	if len(first.Rollback) != 3 || first.Rollback[0].ID != "restore" || first.Rollback[0].Version != nil || first.Rollback[1].Command != "nginx -t" || first.Rollback[2].Command != "nginx -s reload" {
		t.Fatalf("unexpected rollback steps: %+v", first.Rollback)
	}

	b.exec(e.tenant, "UPDATE waf.sites SET verified_at = $1, verification_method = 'local_demo' WHERE id = $2", b.app.Now(), e.site.SiteID)
	b.exec(e.tenant, "UPDATE waf.agents SET last_seen_at = $1 WHERE id = $2", b.app.Now(), e.agent.AgentID)
	ready := entryExpect(t, "read after the agent connected", e.client.Do("GET", e.path+"?kind=nginx", nil), 200, "")
	if !ready.Ready || !ready.Verified || entryCheck(ready, "agents_connected").State != "pass" || entryCheck(ready, "site_verified").State != "pass" || ready.Changed || ready.Current.Version != 1 {
		t.Fatalf("draft should be ready once the site is verified and the agent is connected: %+v", ready)
	}

	same := entryExpect(t, "same settings again", e.client.Do("POST", e.path, entryBody("nginx", settings)), 200, "")
	if same.Changed || same.Current.Version != 1 || same.Previous != nil {
		t.Fatalf("an unchanged draft must not become a new version: %+v", same)
	}

	settings.ListenPort = 8443
	settings.BodyLimitBytes = 2 << 20
	second := entryExpect(t, "second draft", e.client.Do("POST", e.path, entryBody("nginx", settings)), 201, "")
	if second.Current.Version != 2 || !second.Changed || second.Previous == nil || second.Previous.Version != 1 || second.Previous.Content != first.Current.Content {
		t.Fatalf("unexpected second version: %+v", second)
	}
	for _, want := range []string{"--- version 1\n+++ version 2\n", "\n-  listen 443 ssl;\n+  listen 8443 ssl;\n", "\n-  client_max_body_size 1048576;\n+  client_max_body_size 2097152;\n"} {
		if !strings.Contains(second.Diff, want) {
			t.Fatalf("diff lacks %q:\n%s", want, second.Diff)
		}
	}
	if second.Rollback[0].Version == nil || *second.Rollback[0].Version != 1 {
		t.Fatalf("rollback should restore version 1: %+v", second.Rollback)
	}

	b.clock.Advance(5 * 60 * 1e9)
	silent := entryExpect(t, "read after the agent went silent", e.client.Do("GET", e.path, nil), 200, "")
	if silent.Ready || entryCheck(silent, "agents_connected").State != "fail" || entryCheck(silent, "agents_connected").Total != 1 {
		t.Fatalf("a silent agent must fail the connection check: %+v", silent.Checks)
	}

	apache := entryExpect(t, "apache draft", e.client.Do("POST", e.path, entryBody("apache", entrySettings("apache", e.agent.AgentID))), 201, "")
	if apache.Current.Version != 1 || apache.Kind != "apache" || !strings.Contains(apache.Current.Content, "<VirtualHost *:443>") || entryCheck(apache, "syntax").Command != "httpd -t" ||
		apache.Rollback[2].Command != "httpd -k graceful" {
		t.Fatalf("apache drafts must be versioned on their own: %+v", apache)
	}
	if again := entryExpect(t, "nginx after apache", e.client.Do("GET", e.path+"?kind=nginx", nil), 200, ""); again.Current.Version != 2 {
		t.Fatalf("nginx version changed after an apache draft: %+v", again.Current)
	}

	if got := b.count(e.tenant, "SELECT count(*) FROM waf.audit_log WHERE action = 'entry_draft.create' AND actor_id = $1 AND summary->>'site_id' = $2", e.tenant.UserID, e.site.SiteID); got != 3 {
		t.Fatalf("every stored version must leave one audit record, saw %d", got)
	}
}

func TestEntryDraftRefusesHostileInputAndStoresNothing(t *testing.T) {
	b := newEntryBench(t)
	e := b.estate("shop.example.com")
	other := b.estate("other.example.com")
	second := coretest.NewSite(t, b.app, e.tenant, "second.example.com")
	foreign := coretest.NewAgent(t, b.app, e.tenant, second)

	cases := []struct {
		field  string
		mutate func(s *entryconf.Settings)
	}{
		{"agents", func(s *entryconf.Settings) { s.Agents[0].Address = "agent:8444; server 203.0.113.9:80" }},
		{"agents", func(s *entryconf.Settings) { s.Agents[0].Address = "agent:8444\n  server 203.0.113.9:80" }},
		{"certificate_file", func(s *entryconf.Settings) { s.CertificateFile = "/etc/tls.crt; include /etc/passwd" }},
		{"certificate_key_file", func(s *entryconf.Settings) { s.CertificateKeyFile = "/etc/tls.key\";\nproxy_pass http://203.0.113.9" }},
		{"agent_ca_file", func(s *entryconf.Settings) { s.AgentCAFile = "/etc/${SECRET}" }},
		{"client_certificate_file", func(s *entryconf.Settings) { s.ClientCertificateFile = "../client.crt" }},
		{"agent_server_name", func(s *entryconf.Settings) { s.AgentServerName = "agent; proxy_ssl_verify off" }},
		{"listen_address", func(s *entryconf.Settings) { s.ListenAddress = "0.0.0.0 default_server" }},
		{"listen_port", func(s *entryconf.Settings) { s.ListenPort = 70000 }},
		{"trusted_proxies", func(s *entryconf.Settings) { s.TrustedProxies = []string{"0.0.0.0/0"} }},
		{"body_limit_bytes", func(s *entryconf.Settings) { s.BodyLimitBytes = 1 }},
		{"read_timeout_seconds", func(s *entryconf.Settings) { s.ReadTimeoutSeconds = 0 }},
	}
	for index, item := range cases {
		settings := entrySettings("nginx", e.agent.AgentID)
		item.mutate(&settings)
		reply := e.client.Do("POST", e.path, entryBody("nginx", settings))
		var body struct {
			Field string `json:"field"`
		}
		reply.JSON(t, &body)
		if reply.Status != 400 || reply.Code() != "ENTRY_SETTINGS_INVALID" || body.Field != item.field {
			t.Fatalf("case %d: expected %s to be refused, saw %d %s", index, item.field, reply.Status, reply.Body)
		}
	}
	good := entrySettings("nginx", e.agent.AgentID)
	entryExpect(t, "unknown kind", e.client.Do("POST", e.path, entryBody("haproxy", good)), 400, "ENTRY_KIND_INVALID")
	entryExpect(t, "unknown kind on read", e.client.Do("GET", e.path+"?kind=caddy", nil), 400, "ENTRY_KIND_INVALID")
	entryExpect(t, "missing settings", e.client.Do("POST", e.path, map[string]any{"kind": "nginx"}), 400, "ENTRY_SETTINGS_INVALID")
	entryExpect(t, "free text field", e.client.Do("POST", e.path, `{"kind":"nginx","settings":{"listen_port":443,"extra_directives":"proxy_pass http://203.0.113.9;"}}`), 400, "JSON_INVALID")
	entryExpect(t, "free text beside settings", e.client.Do("POST", e.path, `{"kind":"nginx","settings":{},"content":"server {}"}`), 400, "JSON_INVALID")
	entryExpect(t, "malformed site", e.client.Do("GET", "/api/v1/orgs/"+e.tenant.OrgID+"/sites/not-a-site/entry-drafts", nil), 404, "SITE_UNKNOWN")

	for what, agent := range map[string]string{"agent of another organization": other.agent.AgentID, "agent of another site": foreign.AgentID, "unknown agent": "44444444-4444-4444-8444-444444444449"} {
		entryExpect(t, what, e.client.Do("POST", e.path, entryBody("nginx", entrySettings("nginx", agent))), 409, "ENTRY_AGENT_NOT_ENROLLED")
	}
	b.exec(e.tenant, "UPDATE waf.agents SET status = 'revoked', revoked_at = $1 WHERE id = $2", b.app.Now(), e.agent.AgentID)
	entryExpect(t, "revoked agent", e.client.Do("POST", e.path, entryBody("nginx", good)), 409, "ENTRY_AGENT_NOT_ENROLLED")

	if got := b.count(e.tenant, "SELECT count(*) FROM waf.entry_drafts"); got != 0 {
		t.Fatalf("refused requests stored %d drafts", got)
	}
	if got := b.count(e.tenant, "SELECT count(*) FROM waf.audit_log WHERE action = 'entry_draft.create'"); got != 0 {
		t.Fatalf("refused requests left %d audit records", got)
	}
	if view := entryExpect(t, "read after refusals", e.client.Do("GET", e.path, nil), 200, ""); view.Current != nil || len(view.Agents) != 0 {
		t.Fatalf("unexpected view after refusals: %+v", view)
	}
}

func TestEntryDraftTenantIsolationAndPermissions(t *testing.T) {
	b := newEntryBench(t)
	a, other := b.estate("shop.example.com"), b.estate("shop.example.com")
	made := entryExpect(t, "draft of the first organization", a.client.Do("POST", a.path, entryBody("nginx", entrySettings("nginx", a.agent.AgentID))), 201, "")

	crossed := "/api/v1/orgs/" + other.tenant.OrgID + "/sites/" + a.site.SiteID + "/entry-drafts"
	entryExpect(t, "read through the own organization", other.client.Do("GET", crossed, nil), 404, "SITE_UNKNOWN")
	entryExpect(t, "write through the own organization", other.client.Do("POST", crossed, entryBody("nginx", entrySettings("nginx", other.agent.AgentID))), 404, "SITE_UNKNOWN")
	entryExpect(t, "read through the foreign organization", other.client.Do("GET", a.path, nil), 404, "ORGANIZATION_UNKNOWN")
	entryExpect(t, "write through the foreign organization", other.client.Do("POST", a.path, entryBody("nginx", entrySettings("nginx", a.agent.AgentID))), 404, "ORGANIZATION_UNKNOWN")
	if got := b.count(other.tenant, "SELECT count(*) FROM waf.entry_drafts"); got != 0 {
		t.Fatalf("row-level security showed %d drafts of another organization", got)
	}
	if got := b.count(a.tenant, "SELECT count(*) FROM waf.entry_drafts"); got != 1 {
		t.Fatalf("the owner should see exactly its own draft, saw %d", got)
	}
	ctx := context.Background()
	err := b.app.Tx(ctx, other.tenant.OrgID, other.tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO waf.entry_drafts (org_id, site_id, kind, version, settings, content, digest) VALUES ($1, $2, 'nginx', 9, '{}', 'x', $3)",
			a.tenant.OrgID, a.site.SiteID, strings.Repeat("a", 64))
		return err
	})
	if err == nil {
		t.Fatal("another organization could insert a draft for a foreign site")
	}
	err = b.app.Tx(ctx, a.tenant.OrgID, a.tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE waf.entry_drafts SET content = 'changed' WHERE site_id = $1", a.site.SiteID)
		return err
	})
	if err == nil {
		t.Fatal("a stored draft version could be rewritten")
	}
	mine := entryExpect(t, "own view of the second organization", other.client.Do("GET", other.path, nil), 200, "")
	if mine.Current != nil || mine.SiteID != other.site.SiteID {
		t.Fatalf("second organization sees a draft it never made: %+v", mine)
	}

	reader := coretest.Login(t, b.app, b.handler, coretest.NewMember(t, b.app, a.tenant, core.RoleReadOnly).UserID)
	seen := entryExpect(t, "read-only member reads", reader.Do("GET", a.path, nil), 200, "")
	if seen.Current == nil || seen.Current.Digest != made.Current.Digest {
		t.Fatalf("read-only member should see the stored draft: %+v", seen)
	}
	entryExpect(t, "read-only member writes", reader.Do("POST", a.path, entryBody("nginx", entrySettings("nginx", a.agent.AgentID))), 403, "PERMISSION_DENIED")

	developer := coretest.NewMember(t, b.app, a.tenant, core.RoleDeveloper)
	writer := coretest.Login(t, b.app, b.handler, developer.UserID)
	changed := entrySettings("nginx", a.agent.AgentID)
	changed.ListenPort = 8443
	entryExpect(t, "developer writes", writer.Do("POST", a.path, entryBody("nginx", changed)), 201, "")

	var elsewhere string
	err = b.app.Tx(ctx, a.tenant.OrgID, a.tenant.UserID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "INSERT INTO waf.environments (org_id, project_id, name, kind) VALUES ($1, $2, 'staging', 'staging') RETURNING id::text", a.tenant.OrgID, a.site.ProjectID).Scan(&elsewhere); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE waf.memberships SET environment_id = $1 WHERE org_id = $2 AND user_id = $3", elsewhere, a.tenant.OrgID, developer.UserID)
		return err
	})
	if err != nil {
		t.Fatalf("could not scope the member: %v", err)
	}
	entryExpect(t, "member of another environment reads", writer.Do("GET", a.path, nil), 404, "SITE_UNKNOWN")
	entryExpect(t, "member of another environment writes", writer.Do("POST", a.path, entryBody("nginx", entrySettings("nginx", a.agent.AgentID))), 404, "SITE_UNKNOWN")

	anonymous := &coretest.Client{T: t, Handler: b.handler}
	if reply := anonymous.Do("GET", a.path, nil); reply.Status != 401 {
		t.Fatalf("a request without a session was answered with %d", reply.Status)
	}
}

func TestEntryDraftKeepsABoundedHistoryAndLimitsGeneration(t *testing.T) {
	b := newEntryBench(t)
	e := b.estate("shop.example.com")
	b.exec(e.tenant, `INSERT INTO waf.entry_drafts (org_id, site_id, kind, version, settings, content, digest)
		SELECT $1, $2, 'nginx', n, '{}'::jsonb, 'draft ' || n, encode(sha256(convert_to('draft ' || n, 'UTF8')), 'hex') FROM generate_series(1, 50) n`, e.tenant.OrgID, e.site.SiteID)
	settings := entrySettings("nginx", e.agent.AgentID)
	next := entryExpect(t, "version after fifty", e.client.Do("POST", e.path, entryBody("nginx", settings)), 201, "")
	if next.Current.Version != 51 || next.Previous == nil || next.Previous.Version != 50 || !strings.Contains(next.Diff, "-draft 50\n") {
		t.Fatalf("unexpected version after a long history: %+v", next.Current)
	}
	if got := b.count(e.tenant, "SELECT count(*) FROM waf.entry_drafts WHERE site_id = $1 AND kind = 'nginx'", e.site.SiteID); got != 50 {
		t.Fatalf("history should keep fifty versions, saw %d", got)
	}
	if got := b.count(e.tenant, "SELECT min(version) FROM waf.entry_drafts WHERE site_id = $1 AND kind = 'nginx'", e.site.SiteID); got != 2 {
		t.Fatalf("the oldest version should have been dropped, oldest is %d", got)
	}
	limited := 0
	for attempt := range 40 {
		settings.ListenPort = 9000 + attempt
		reply := e.client.Do("POST", e.path, entryBody("nginx", settings))
		if reply.Status == 429 {
			if reply.Code() != "ENTRY_DRAFT_RATE_LIMITED" {
				t.Fatalf("unexpected refusal: %s", reply.Body)
			}
			limited++
			continue
		}
		if reply.Status != 201 || limited > 0 {
			t.Fatalf("attempt %d: unexpected answer %d %s", attempt, reply.Status, reply.Body)
		}
	}
	if limited != 11 {
		t.Fatalf("thirty generations per window expected, %d of 41 were refused", limited)
	}
	b.clock.Advance(11 * 60 * 1e9)
	settings.ListenPort = 9999
	entryExpect(t, "generation after the window", e.client.Do("POST", e.path, entryBody("nginx", settings)), 201, "")
}

func TestEntryDraftStartsWithTheListenerPortOfTheSite(t *testing.T) {
	b := newEntryBench(t)
	e := b.estate("shop.example.com")
	b.exec(e.tenant, "UPDATE waf.sites SET listener_port = 8443 WHERE id = $1", e.site.SiteID)
	view := entryExpect(t, "view of a site with its own listener port", e.client.Do("GET", e.path, nil), 200, "")
	if view.Defaults.ListenPort != 8443 {
		t.Fatalf("the draft form must start with the port clients use for this site, got %d", view.Defaults.ListenPort)
	}
	other := b.estate("other.example.com")
	plain := entryExpect(t, "view of a site on the default port", other.client.Do("GET", other.path, nil), 200, "")
	if plain.Defaults.ListenPort != 443 {
		t.Fatalf("a site on the default port starts with 443, got %d", plain.Defaults.ListenPort)
	}
}

func (b *entryBench) publish(e entryEstate, routes []map[string]string) {
	b.t.Helper()
	bundle, err := json.Marshal(map[string]any{"routes": routes})
	if err != nil {
		b.t.Fatal(err)
	}
	ctx := context.Background()
	err = b.app.Tx(ctx, e.tenant.OrgID, e.tenant.UserID, func(tx pgx.Tx) error {
		id := ""
		err := tx.QueryRow(ctx, `INSERT INTO waf.policy_versions (org_id, site_id, serial, label, bundle, envelope, checksum, state, source, created_by, created_at)
			VALUES ($1, $2, 1, 'rev-1', $3, $4, $5, 'active', 'draft', $6, $7) RETURNING id::text`,
			e.tenant.OrgID, e.site.SiteID, bundle, []byte("envelope"), strings.Repeat("ab", 32), e.tenant.UserID, b.app.Now()).Scan(&id)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO waf.policy_rollout (site_id, org_id, active_version, updated_at) VALUES ($1, $2, $3, $4)`, e.site.SiteID, e.tenant.OrgID, id, b.app.Now())
		return err
	})
	if err != nil {
		b.t.Fatalf("could not publish a policy: %v", err)
	}
}

func TestEntryDraftStartsWithTheStreamRoutesOfThePublishedPolicy(t *testing.T) {
	b := newEntryBench(t)
	bare := b.estate("plain.example.com")
	plain := entryExpect(t, "view of a site without a policy", bare.client.Do("GET", bare.path, nil), 200, "")
	if plain.Defaults.StreamPaths == nil || len(plain.Defaults.StreamPaths) != 0 || plain.Defaults.StreamTimeoutSeconds != 3600 {
		t.Fatalf("a site without a policy starts without stream paths: %+v", plain.Defaults)
	}
	old := entryExpect(t, "settings without stream fields", bare.client.Do("POST", bare.path, `{"kind":"nginx","settings":{"listen_address":"","listen_port":443,"agents":[{"agent_id":"`+bare.agent.AgentID+`","address":"agent:8444"}],
		"agent_server_name":"agent","certificate_file":"/etc/waf/entry/tls.crt","certificate_key_file":"/etc/waf/entry/tls.key","agent_ca_file":"/etc/waf/entry/agents-ca.crt",
		"client_certificate_file":"/etc/waf/entry/client.crt","client_certificate_key_file":"/etc/waf/entry/client.key","body_limit_bytes":1048576,"connect_timeout_seconds":1,"read_timeout_seconds":30,"trusted_proxies":[]}}`), 201, "")
	if strings.Contains(old.Current.Content, "pgrade") || old.Current.Settings.StreamTimeoutSeconds != 3600 || len(old.Rollback) != 3 || entryCheck(old, "stream_routes").ID != "" {
		t.Fatalf("a request without stream fields must build the draft it built before: %+v", old)
	}

	e := b.estate("shop.example.com")
	b.publish(e, []map[string]string{
		{"id": "chat", "method": "GET", "path": "/ws/{room}", "stream": "websocket"},
		{"id": "feed", "method": "GET", "path": "/events", "stream": "sse"},
		{"id": "tenant", "method": "GET", "path": "/{tenant}/live", "stream": "sse"},
		{"id": "pay", "method": "POST", "path": "/checkout"},
	})
	want := []entryconf.StreamPath{{Path: "/ws/", Kind: "websocket", Match: "prefix"}, {Path: "/events", Kind: "sse", Match: "exact"}}
	for _, kind := range entryconf.Kinds {
		view := entryExpect(t, "first view of "+kind, e.client.Do("GET", e.path+"?kind="+kind, nil), 200, "")
		if !reflect.DeepEqual(view.Defaults.StreamPaths, want) || view.Defaults.StreamTimeoutSeconds != 3600 || len(view.Checks) != 0 {
			t.Fatalf("%s: the form must start with the stream routes of the published policy: %+v", kind, view.Defaults)
		}
	}

	settings := entrySettings("nginx", e.agent.AgentID)
	first := entryExpect(t, "draft without stream paths", e.client.Do("POST", e.path, entryBody("nginx", settings)), 201, "")
	if check := entryCheck(first, "stream_routes"); check.State != "manual" || check.Count != 0 || check.Total != 3 || !reflect.DeepEqual(check.Items, []string{"/ws/{room}", "/events", "/{tenant}/live"}) {
		t.Fatalf("a draft that covers no stream route must name them: %+v", first.Checks)
	}
	settings.StreamPaths = want
	settings.StreamTimeoutSeconds = 900
	second := entryExpect(t, "draft with stream paths", e.client.Do("POST", e.path, entryBody("nginx", settings)), 201, "")
	if !strings.Contains(second.Current.Content, "  location /ws/ {\n    proxy_http_version 1.1;\n    proxy_set_header Upgrade $http_upgrade;\n") ||
		!strings.Contains(second.Current.Content, "  location = /events {\n    proxy_buffering off;\n") || !strings.Contains(second.Current.Content, "    proxy_read_timeout 900s;\n") ||
		!reflect.DeepEqual(second.Current.Settings.StreamPaths, want) || second.Current.Settings.StreamTimeoutSeconds != 900 {
		t.Fatalf("unexpected draft with stream paths: %+v", second.Current)
	}
	if !strings.Contains(second.Diff, "\n+  location /ws/ {\n") || !strings.Contains(second.Diff, "\n+  location = /events {\n") {
		t.Fatalf("the diff does not show the stream locations:\n%s", second.Diff)
	}
	if check := entryCheck(second, "stream_routes"); check.State != "manual" || check.Count != 2 || check.Total != 3 || !reflect.DeepEqual(check.Items, []string{"/{tenant}/live"}) {
		t.Fatalf("the route that cannot be written must be named in the check list: %+v", second.Checks)
	}
	if second.Checks[len(second.Checks)-1].ID != "syntax" || len(second.Rollback) != 4 || second.Rollback[3].ID != "streams" {
		t.Fatalf("unexpected order of checks or rollback steps: %+v %+v", second.Checks, second.Rollback)
	}
	again := entryExpect(t, "read of the stored draft", e.client.Do("GET", e.path, nil), 200, "")
	if !reflect.DeepEqual(again.Current.Settings.StreamPaths, want) || !reflect.DeepEqual(again.Defaults.StreamPaths, want) || len(again.Rollback) != 4 {
		t.Fatalf("stream paths were not stored with the version: %+v", again.Current)
	}

	apache := entrySettings("apache", e.agent.AgentID)
	apache.StreamPaths = want
	built := entryExpect(t, "apache draft with stream paths", e.client.Do("POST", e.path, entryBody("apache", apache)), 201, "")
	if !strings.Contains(built.Current.Content, `upgrade=websocket`) || !strings.Contains(built.Current.Content, `  ProxyPass "/events" "balancer://waf_events_`) ||
		entryCheck(built, "stream_modules").Command != "httpd -M" || entryCheck(built, "stream_version").Items[0] != "2.4.47" {
		t.Fatalf("unexpected apache draft with stream paths: %+v", built)
	}

	stored := b.count(e.tenant, "SELECT count(*) FROM waf.entry_drafts WHERE site_id = $1", e.site.SiteID)
	cases := []struct {
		field  string
		mutate func(s *entryconf.Settings)
	}{
		{"stream_paths", func(s *entryconf.Settings) { s.StreamPaths[0].Path = "/ws/ { proxy_pass http://203.0.113.9; }" }},
		{"stream_paths", func(s *entryconf.Settings) { s.StreamPaths[0].Path = "/ws/\";\nProxyPass / http://203.0.113.9/" }},
		{"stream_paths", func(s *entryconf.Settings) { s.StreamPaths[1].Path = "/../events" }},
		{"stream_paths", func(s *entryconf.Settings) { s.StreamPaths[1].Kind = "upgrade=h2c" }},
		{"stream_paths", func(s *entryconf.Settings) { s.StreamPaths[1].Match = "~*" }},
		{"stream_paths", func(s *entryconf.Settings) { s.StreamPaths[1].Path = s.StreamPaths[0].Path }},
		{"stream_timeout_seconds", func(s *entryconf.Settings) { s.StreamTimeoutSeconds = 999999 }},
	}
	for index, item := range cases {
		for _, kind := range entryconf.Kinds {
			hostile := entrySettings(kind, e.agent.AgentID)
			hostile.StreamPaths = slices.Clone(want)
			item.mutate(&hostile)
			reply := e.client.Do("POST", e.path, entryBody(kind, hostile))
			var body struct {
				Field string `json:"field"`
			}
			reply.JSON(t, &body)
			if reply.Status != 400 || reply.Code() != "ENTRY_SETTINGS_INVALID" || body.Field != item.field {
				t.Fatalf("case %d for %s: expected %s to be refused, saw %d %s", index, kind, item.field, reply.Status, reply.Body)
			}
		}
	}
	free := `{"kind":"nginx","settings":{"listen_port":443,"stream_paths":[{"path":"/ws/","kind":"websocket","match":"prefix","directives":"proxy_ssl_verify off;"}]}}`
	entryExpect(t, "free text in a stream path", e.client.Do("POST", e.path, free), 400, "JSON_INVALID")
	if got := b.count(e.tenant, "SELECT count(*) FROM waf.entry_drafts WHERE site_id = $1", e.site.SiteID); got != stored {
		t.Fatalf("refused stream settings stored %d drafts", got-stored)
	}
}

package coretest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/ids"
)

const PublicURL = "https://panel.test.invalid"

const PanelOrigin = "https://console.test.invalid"

const Password = "correct horse battery staple 42"

type Clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

var (
	poolOnce sync.Once
	pool     *pgxpool.Pool
	poolErr  error
	counter  atomic.Int64
	hashOnce sync.Once
	hash     string
)

func connect() {
	host, database := os.Getenv("PGHOST"), os.Getenv("PGDATABASE")
	if host == "" || database == "" {
		poolErr = fmt.Errorf("PGHOST and PGDATABASE are not set, these tests run in the tester container")
		return
	}
	password, err := os.ReadFile(filepath.Join(os.Getenv("SECRETS_DIR"), "app_password"))
	if err != nil {
		poolErr = err
		return
	}
	cfg, err := pgxpool.ParseConfig("")
	if err != nil {
		poolErr = err
		return
	}
	cfg.ConnConfig.Host, cfg.ConnConfig.Port, cfg.ConnConfig.Database = host, 5432, database
	cfg.ConnConfig.User, cfg.ConnConfig.Password = "waf_app", strings.TrimRight(string(password), "\r\n")
	cfg.ConnConfig.TLSConfig, cfg.ConnConfig.Fallbacks = nil, nil
	cfg.MaxConns = 8
	pool, poolErr = pgxpool.NewWithConfig(context.Background(), cfg)
}

func New(t testing.TB) (*core.App, *Clock) {
	t.Helper()
	poolOnce.Do(connect)
	if poolErr != nil {
		t.Fatalf("INFRA-ERROR could not connect to the database: %v", poolErr)
	}
	clock := &Clock{now: time.Now().UTC().Truncate(time.Second)}
	app, err := core.New(pool, core.Config{PublicURL: PublicURL, Origins: []string{PanelOrigin}, Product: "wafvox", Demo: true, Signup: true, MFAKey: bytes.Repeat([]byte{42}, 32)}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	return app, clock
}

func Unique(prefix string) string {
	return fmt.Sprintf("%s-%s-%d", prefix, strings.ToLower(ids.New("")[14:]), counter.Add(1))
}

func Email(prefix string) string {
	return Unique(prefix) + "@example.com"
}

func PasswordHash(t testing.TB) string {
	t.Helper()
	hashOnce.Do(func() { hash, _ = authn.HashPassword(Password) })
	return hash
}

type Tenant struct {
	OrgID  string
	UserID string
	Email  string
}

func NewTenant(t testing.TB, app *core.App) Tenant {
	t.Helper()
	tenant := Tenant{Email: Email("owner")}
	err := app.System(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), "SELECT user_id::text, org_id::text FROM waf.signup($1, $2, $3, $4, $5, true)",
			tenant.Email, "Test Owner", PasswordHash(t), "Test Organization", Unique("organization")).Scan(&tenant.UserID, &tenant.OrgID)
	})
	if err != nil {
		t.Fatalf("could not create organization: %v", err)
	}
	return tenant
}

func NewMember(t testing.TB, app *core.App, tenant Tenant, role string) Tenant {
	t.Helper()
	member := Tenant{OrgID: tenant.OrgID, Email: Email(strings.ReplaceAll(role, "_", ""))}
	token, digest, err := authn.Token("inv_")
	if err != nil {
		t.Fatal(err)
	}
	_ = token
	ctx := context.Background()
	err = app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO waf.invitations (org_id, email, role, token_hash, invited_by, expires_at) VALUES ($1, $2, $3, $4, $5, $6)",
			tenant.OrgID, member.Email, role, digest, tenant.UserID, app.Now().Add(time.Hour))
		return err
	})
	if err != nil {
		t.Fatalf("could not create invitation: %v", err)
	}
	err = app.System(ctx, func(tx pgx.Tx) error {
		var org string
		return tx.QueryRow(ctx, "SELECT user_id::text, org_id::text FROM waf.invitation_register($1, $2, $3, $4)", app.Now(), digest, "Test Member", PasswordHash(t)).Scan(&member.UserID, &org)
	})
	if err != nil {
		t.Fatalf("could not create member: %v", err)
	}
	return member
}

type Client struct {
	T       testing.TB
	Handler http.Handler
	Cookie  string
	CSRF    string
	Bearer  string
	Origin  string
	Remote  string
	Serial  string
}

type Result struct {
	Status int
	Header http.Header
	Body   []byte
}

func (r Result) JSON(t testing.TB, into any) {
	t.Helper()
	if err := json.Unmarshal(r.Body, into); err != nil {
		t.Fatalf("response is not JSON (status %d): %s", r.Status, r.Body)
	}
}

func (r Result) Code() string {
	var body struct {
		Code string `json:"code"`
	}
	json.Unmarshal(r.Body, &body)
	return body.Code
}

func (c *Client) Do(method, path string, body any) Result {
	c.T.Helper()
	var reader *bytes.Reader
	req := httptest.NewRequest(method, path, nil)
	if body != nil {
		var data []byte
		switch typed := body.(type) {
		case string:
			data = []byte(typed)
		case []byte:
			data = typed
		default:
			encoded, err := json.Marshal(body)
			if err != nil {
				c.T.Fatal(err)
			}
			data = encoded
		}
		reader = bytes.NewReader(data)
		req = httptest.NewRequest(method, path, reader)
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Cookie != "" {
		req.AddCookie(&http.Cookie{Name: core.CookieName, Value: c.Cookie})
	}
	if c.Bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.Bearer)
	}
	if method != http.MethodGet && method != http.MethodHead {
		if c.CSRF != "" {
			req.Header.Set(core.CSRFHeader, c.CSRF)
		}
		origin := c.Origin
		if origin == "" {
			origin = PublicURL
		}
		req.Header.Set("Origin", origin)
	}
	if c.Serial != "" {
		number, ok := new(big.Int).SetString(c.Serial, 16)
		if !ok {
			c.T.Fatalf("invalid serial number: %q", c.Serial)
		}
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{SerialNumber: number}}}}
	}
	req.RemoteAddr = "192.0.2.10:40000"
	if c.Remote != "" {
		req.RemoteAddr = c.Remote
	}
	rec := httptest.NewRecorder()
	c.Handler.ServeHTTP(rec, req)
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == core.CookieName {
			c.Cookie = cookie.Value
			if cookie.MaxAge < 0 {
				c.Cookie = ""
			}
		}
	}
	return Result{Status: rec.Code, Header: rec.Header(), Body: rec.Body.Bytes()}
}

func Login(t testing.TB, app *core.App, handler http.Handler, userID string) *Client {
	t.Helper()
	token, digest, err := authn.Token("ses_")
	if err != nil {
		t.Fatal(err)
	}
	csrf, csrfDigest, err := authn.Token("csrf_")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	err = app.System(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT waf.session_create($1, $2, $3, $4, false, $5::interval, $6::interval, '192.0.2.10', 'test')",
			app.Now(), userID, digest, csrfDigest, app.Config.SessionIdle.String(), app.Config.SessionTTL.String())
		return err
	})
	if err != nil {
		t.Fatalf("could not create session: %v", err)
	}
	return &Client{T: t, Handler: handler, Cookie: token, CSRF: csrf}
}

type Site struct {
	ProjectID     string
	EnvironmentID string
	SiteID        string
	Hostname      string
}

func NewSite(t testing.TB, app *core.App, tenant Tenant, hostname string) Site {
	t.Helper()
	site := Site{Hostname: hostname}
	ctx := context.Background()
	err := app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "INSERT INTO waf.projects (org_id, name) VALUES ($1, $2) RETURNING id::text", tenant.OrgID, Unique("project")).Scan(&site.ProjectID); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "INSERT INTO waf.environments (org_id, project_id, name, kind) VALUES ($1, $2, 'test', 'test') RETURNING id::text", tenant.OrgID, site.ProjectID).Scan(&site.EnvironmentID); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "INSERT INTO waf.sites (org_id, environment_id, name, hostname, profile, origin_url, ownership_token) VALUES ($1, $2, 'shop', $3, 'inline', 'https://origin.internal:8443', $4) RETURNING id::text",
			tenant.OrgID, site.EnvironmentID, hostname, Unique("ownership")).Scan(&site.SiteID)
	})
	if err != nil {
		t.Fatalf("could not create site: %v", err)
	}
	return site
}

func NewAgent(t testing.TB, app *core.App, tenant Tenant, site Site) core.AgentIdentity {
	t.Helper()
	agent := core.AgentIdentity{OrgID: tenant.OrgID, SiteID: site.SiteID, EnvironmentID: site.EnvironmentID, NotAfter: app.Now().Add(24 * time.Hour)}
	raw := ids.New("")
	serial := ""
	for _, c := range []byte(strings.ToLower(raw + raw)) {
		serial += fmt.Sprintf("%x", c%16)
	}
	agent.Serial = serial[:32]
	ctx := context.Background()
	err := app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "INSERT INTO waf.agents (org_id, site_id, name, enrolled_at) VALUES ($1, $2, $3, $4) RETURNING id::text", tenant.OrgID, site.SiteID, Unique("agent"), app.Now()).Scan(&agent.AgentID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO waf.agent_certificates (serial, org_id, agent_id, fingerprint, not_before, not_after) VALUES ($1, $2, $3, $4, $5, $6)",
			agent.Serial, tenant.OrgID, agent.AgentID, strings.Repeat("ab", 32), app.Now().Add(-time.Minute), agent.NotAfter)
		return err
	})
	if err != nil {
		t.Fatalf("could not create agent: %v", err)
	}
	return agent
}

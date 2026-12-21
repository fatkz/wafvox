package custom_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/custom"
	"wafcore/internal/waf/custom/customfake"
	"wafcore/internal/waf/egress"
	"wafcore/internal/waf/vault"
)

const apiHost = "waf.example.com"

var bearerSecret = strings.Join([]string{"tok", "bearer", "SECRET", "7f3a91"}, "-")

var epoch = time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)

type clock struct {
	mu sync.Mutex
	at time.Time
}

func newClock() *clock {
	return &clock{at: epoch}
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

type names struct {
	mu    sync.Mutex
	calls int
}

func (n *names) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls++
	if !strings.HasSuffix(host, ".example.com") {
		return nil, errors.New("test: unknown name")
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

type site struct {
	server *httptest.Server
	port   string
	hits   atomic.Int64
}

func listen(t *testing.T, handler http.Handler, clients *x509.CertPool) *site {
	t.Helper()
	out := &site{}
	out.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out.hits.Add(1)
		handler.ServeHTTP(w, r)
	}))
	if clients != nil {
		out.server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients}
	}
	out.server.Config.ErrorLog = nil
	out.server.StartTLS()
	t.Cleanup(out.server.Close)
	out.port = strconv.Itoa(out.server.Listener.Addr().(*net.TCPAddr).Port)
	return out
}

func (s *site) url(host string) string {
	return "https://" + host + ":" + s.port
}

func roots(sites ...*site) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, s := range sites {
		pool.AddCert(s.server.Certificate())
	}
	return pool
}

type tenant struct {
	t     *testing.T
	clock *clock
	dir   string
	vault *vault.Vault
}

func newTenant(t *testing.T, c *clock) *tenant {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("vault directory could not be prepared: %v", err)
	}
	v, err := vault.Open(dir)
	if err != nil {
		t.Fatalf("vault could not be opened: %v", err)
	}
	return &tenant{t: t, clock: c, dir: dir, vault: v}
}

func (tn *tenant) secret(name, value string) {
	tn.t.Helper()
	path := filepath.Join(tn.dir, name)
	if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
		tn.t.Fatalf("secret could not be written: %v", err)
	}
}

func (tn *tenant) drop(name string) {
	os.Remove(filepath.Join(tn.dir, name))
}

func (tn *tenant) client(pool *x509.CertPool, allow ...string) *http.Client {
	tn.t.Helper()
	client, err := egress.Client(egress.Policy{
		Allow:        allow,
		AllowPrivate: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		Roots:        pool,
		Resolver:     &names{},
		Timeout:      5 * time.Second,
	})
	if err != nil {
		tn.t.Fatalf("egress client could not be built: %v", err)
	}
	return client
}

func (tn *tenant) deps(pool *x509.CertPool, allow ...string) waf.Deps {
	return waf.Deps{HTTP: tn.client(pool, allow...), Secrets: tn.vault, Now: tn.clock.Now, Owner: "wafvox:demo/test"}
}

func example(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "custom-waf.json"))
	if err != nil {
		t.Fatalf("sample template could not be read: %v", err)
	}
	var out map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&out); err != nil {
		t.Fatalf("sample template could not be decoded: %v", err)
	}
	return out
}

func encode(t *testing.T, value any) []byte {
	t.Helper()
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		t.Fatalf("JSON could not be written: %v", err)
	}
	return buffer.Bytes()
}

func at(m map[string]any, keys ...string) map[string]any {
	for _, key := range keys {
		next, ok := m[key].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[key] = next
		}
		m = next
	}
	return m
}

func liveTemplate(t *testing.T, base string, edit func(map[string]any)) []byte {
	t.Helper()
	m := example(t)
	m["base_url"] = base
	m["mode"] = waf.ModeLive
	if edit != nil {
		edit(m)
	}
	return encode(t, m)
}

func scope() waf.Scope {
	return waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"}
}

func config(template []byte, mode string) waf.Config {
	return waf.Config{ID: "custom-main", Version: 1, Provider: custom.ProviderREST, Name: "Custom WAF / test", Mode: mode, Scope: scope(), Template: template}
}

func member(c *clock) waf.Member {
	return waf.Member{
		ActionID:    "act_demo_000001",
		OperationID: "act_demo_000001-ban",
		IP:          netip.MustParseAddr("192.0.2.25"),
		Scope:       scope(),
		ReasonCode:  "REPEATED_VERIFIED_HIGH",
		RequestedAt: c.Now(),
		ExpiresAt:   c.Now().Add(600 * time.Second),
	}
}

func held(m waf.Member, status waf.Status) waf.Member {
	m.RemoteRef = status.RemoteRef
	m.Pending = status.Operation
	m.Claimed = status.Owner == waf.OwnerOurs
	return m
}

type rig struct {
	t      *testing.T
	clock  *clock
	tenant *tenant
	fake   *customfake.Server
	site   *site
	base   string
	conn   waf.Connector
}

func setup(t *testing.T, edit func(map[string]any), options ...customfake.Option) *rig {
	t.Helper()
	c := newClock()
	if len(options) == 0 {
		options = []customfake.Option{customfake.WithBearer(bearerSecret)}
	}
	fake := customfake.New(c.Now, options...)
	s := listen(t, fake.Handler(), nil)
	tn := newTenant(t, c)
	tn.secret("custom-waf-demo", bearerSecret)
	r := &rig{t: t, clock: c, tenant: tn, fake: fake, site: s, base: s.url(apiHost)}
	r.conn = r.connect(edit)
	return r
}

func (r *rig) connect(edit func(map[string]any)) waf.Connector {
	r.t.Helper()
	conn, err := custom.New(config(liveTemplate(r.t, r.base, edit), waf.ModeLive), r.tenant.deps(roots(r.site), apiHost+":"+r.site.port))
	if err != nil {
		r.t.Fatalf("connector could not be built: %v", err)
	}
	return conn
}

func (r *rig) add() (waf.Member, waf.Status) {
	r.t.Helper()
	m := member(r.clock)
	status, err := r.conn.Add(context.Background(), m)
	if err != nil {
		r.t.Fatalf("add failed: %v", err)
	}
	return held(m, status), status
}

func want(t *testing.T, err error, kind waf.Kind, code string) {
	t.Helper()
	if err == nil || waf.KindOf(err) != kind || waf.CodeOf(err) != code {
		t.Fatalf("%s/%s was expected: %v", kind, code, err)
	}
	var failure *waf.Error
	if !errors.As(err, &failure) {
		t.Fatalf("error carries no stable code: %v", err)
	}
}

func empty(t *testing.T, status waf.Status) {
	t.Helper()
	if status != (waf.Status{}) {
		t.Fatalf("a status was reported together with an error: %+v", status)
	}
}

func leaks(haystack string, secrets ...string) bool {
	for _, secret := range secrets {
		if secret != "" && strings.Contains(haystack, secret) {
			return true
		}
	}
	return false
}

func seenText(requests []customfake.Seen) string {
	var out strings.Builder
	for _, request := range requests {
		out.WriteString(request.Method + " " + request.Path + "\n")
		for name, values := range request.Header {
			out.WriteString(name + ": " + strings.Join(values, ",") + "\n")
		}
		out.Write(request.Body)
		out.WriteString("\n")
	}
	return out.String()
}

type refuse struct {
	t *testing.T
}

func (r refuse) RoundTrip(req *http.Request) (*http.Response, error) {
	r.t.Errorf("a network call was made during preview: %s %s", req.Method, req.URL.Host)
	return nil, errors.New("test: network closed")
}

type sealed struct {
	t *testing.T
}

func (s sealed) Resolve(ctx context.Context, ref string) ([]byte, error) {
	s.t.Errorf("vault was read during preview: %s", ref)
	return nil, errors.New("test: vault closed")
}

func offline(t *testing.T, c *clock) waf.Deps {
	return waf.Deps{HTTP: &http.Client{Transport: refuse{t}}, Secrets: sealed{t}, Now: c.Now, Owner: "wafvox:demo/test"}
}

package nginxplus

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/nginxplus/nginxplusfake"
)

const (
	zoneName    = "wafvox_block"
	owner       = "wafvox:demo/test"
	identityRef = "agent://secret/nginx-agent"
	zonePath    = "/api/9/http/keyvals/" + zoneName
	marker      = owner + " act_01KCA0010099"
)

var (
	start = time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)
	pki   = sync.OnceValues(nginxplusfake.NewPKI)
)

type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

type vault struct {
	mu     sync.Mutex
	values map[string][]byte
	calls  int
	gone   bool
}

func (v *vault) Resolve(_ context.Context, ref string) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls++
	value, ok := v.values[ref]
	if !ok || v.gone {
		return nil, errors.New("no vault entry")
	}
	return append([]byte(nil), value...), nil
}

func (v *vault) count() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.calls
}

func scope() waf.Scope {
	return waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"}
}

func settings() map[string]string {
	return map[string]string{"cluster_id": "edge-a", "api_version": "9", "zone_name": zoneName, "location_id": "search", "agent_identity_ref": identityRef}
}

func config() waf.Config {
	return waf.Config{ID: "nginx_demo_search", Version: 1, Provider: "nginx_plus", Name: "NGINX Plus / test", Mode: waf.ModeDryRun, Scope: scope(), Settings: settings()}
}

func member(ip string) waf.Member {
	return waf.Member{
		ActionID: "act_01KCA0010099", OperationID: "act_01KCA0010099-add", IP: netip.MustParseAddr(ip), Scope: scope(),
		ReasonCode: "RATE_ABUSE", RequestedAt: start, ExpiresAt: start.Add(10 * time.Minute),
	}
}

func claimed(ip string) waf.Member {
	m := member(ip)
	m.Claimed, m.RemoteRef = true, waf.Prefix(m.IP)
	return m
}

type cluster struct {
	t       *testing.T
	clock   *clock
	vault   *vault
	fakes   []*nginxplusfake.Server
	servers []*httptest.Server
	cfg     waf.Config
	deps    waf.Deps
	conn    waf.Connector
}

func build(t *testing.T, replicas int, spec nginxplusfake.Zone, mutate func(*waf.Config, *waf.Deps)) *cluster {
	t.Helper()
	authority, err := pki()
	if err != nil {
		t.Fatalf("test certificates could not be generated: %v", err)
	}
	pem, err := authority.Client("wafvox-agent")
	if err != nil {
		t.Fatalf("client identity could not be generated: %v", err)
	}
	c := &cluster{t: t, clock: &clock{at: start}, vault: &vault{values: map[string][]byte{identityRef: pem}}, cfg: config()}
	bases := []string{}
	for range replicas {
		fake := nginxplusfake.New(c.clock.Now)
		fake.AddZone(zoneName, spec)
		server := httptest.NewUnstartedServer(fake.Handler())
		server.TLS = authority.ServerTLS()
		server.Config.ErrorLog = nil
		server.StartTLS()
		t.Cleanup(server.Close)
		c.fakes, c.servers = append(c.fakes, fake), append(c.servers, server)
		bases = append(bases, server.URL)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: authority.Roots(), MinVersion: tls.VersionTLS12}}
	t.Cleanup(transport.CloseIdleConnections)
	c.deps = waf.Deps{
		HTTP:    &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Secrets: c.vault, Now: c.clock.Now, Endpoint: strings.Join(bases, ","), Owner: owner,
	}
	if mutate != nil {
		mutate(&c.cfg, &c.deps)
	}
	c.conn, err = New(c.cfg, c.deps)
	if err != nil {
		t.Fatalf("connector could not be created: %v", err)
	}
	return c
}

func (c *cluster) writes() int {
	total := 0
	for _, fake := range c.fakes {
		total += fake.Writes()
	}
	return total
}

func (c *cluster) calls() int {
	total := 0
	for _, fake := range c.fakes {
		total += len(fake.Calls())
	}
	return total
}

func (c *cluster) noZoneDelete() {
	c.t.Helper()
	for i, fake := range c.fakes {
		if fake.ZoneDeletes() != 0 {
			c.t.Fatalf("replica %d received a call that deletes the whole zone", i)
		}
		for _, call := range fake.Calls() {
			if call.Method == http.MethodDelete {
				c.t.Fatalf("replica %d received DELETE: %s", i, call.Path)
			}
		}
	}
}

func want(t *testing.T, got waf.Status, err error, presence waf.Presence, own waf.Owner, evidence string) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Presence != presence || got.Owner != own || got.Evidence != evidence {
		t.Fatalf("unexpected status: %+v", got)
	}
}

func fails(t *testing.T, err error, kind waf.Kind, code string) {
	t.Helper()
	if waf.KindOf(err) != kind || waf.CodeOf(err) != code {
		t.Fatalf("unexpected error class: %v (%s/%s), want %s/%s", err, waf.KindOf(err), waf.CodeOf(err), kind, code)
	}
}

func methods(fake *nginxplusfake.Server) string {
	out := []string{}
	for _, call := range fake.Calls() {
		out = append(out, call.Method+" "+call.Path)
	}
	return strings.Join(out, ", ")
}

func TestLocalProtocolRejectsMalformedRequests(t *testing.T) {
	c := build(t, 1, nginxplusfake.Zone{}, nil)
	fake, base := c.fakes[0], c.servers[0].URL
	authority, _ := pki()
	anonymous := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: authority.Roots()}}}
	res, err := anonymous.Get(base + zonePath)
	if err != nil {
		t.Fatalf("request without certificate could not be sent: %v", err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(page), "No required SSL certificate was sent") {
		t.Fatalf("request without certificate must be rejected: %d %s", res.StatusCode, page)
	}
	direct := c.conn.(*connector)
	ctx := context.Background()
	exchange := func(method, path string, body any) (int, string) {
		t.Helper()
		out, err := direct.send(ctx, base, method, path, body)
		if err != nil {
			t.Fatalf("%s %s could not be sent: %v", method, path, err)
		}
		var problem struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		json.Unmarshal(out.body, &problem)
		return out.status, problem.Error.Code
	}
	cases := []struct {
		name, method, path string
		body               any
		status             int
		code               string
	}{
		{"unknown version", http.MethodGet, "/api/42/http/keyvals/" + zoneName, nil, 404, "UnknownVersion"},
		{"unknown zone", http.MethodGet, "/api/9/http/keyvals/missing", nil, 404, "KeyvalNotFound"},
		{"first entry", http.MethodPost, zonePath, map[string]string{"192.0.2.1": "1"}, 201, ""},
		{"same key", http.MethodPost, zonePath, map[string]string{"192.0.2.1": "2"}, 409, "KeyvalKeyExists"},
		{"two keys into a populated zone", http.MethodPost, zonePath, map[string]string{"192.0.2.2": "1", "192.0.2.3": "1"}, 400, "KeyvalFormatError"},
		{"body without key", http.MethodPost, zonePath, map[string]string{}, 400, "KeyvalFormatError"},
		{"array body", http.MethodPost, zonePath, []string{"192.0.2.2"}, 400, "KeyvalFormatError"},
		{"expire while timeout is off", http.MethodPost, zonePath, map[string]any{"192.0.2.4": map[string]any{"value": "1", "expire": 1000}}, 400, "KeyvalFormatError"},
		{"delete a missing key", http.MethodPatch, zonePath, map[string]any{"192.0.2.9": nil}, 404, "KeyvalKeyNotFound"},
		{"change two keys", http.MethodPatch, zonePath, map[string]any{"192.0.2.1": nil, "192.0.2.2": nil}, 400, "KeyvalFormatError"},
		{"delete a single key", http.MethodPatch, zonePath, map[string]any{"192.0.2.1": nil}, 204, ""},
		{"unknown path", http.MethodGet, "/api/9/http/upstreams/x", nil, 404, "PathNotFound"},
	}
	for _, tc := range cases {
		if status, code := exchange(tc.method, tc.path, tc.body); status != tc.status || code != tc.code {
			t.Errorf("%s: %d %q", tc.name, status, code)
		}
	}
	pem, _ := authority.Client("raw-client")
	pair, err := tls.X509KeyPair(pem, pem)
	if err != nil {
		t.Fatalf("raw client identity could not be read: %v", err)
	}
	raw := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: authority.Roots(), Certificates: []tls.Certificate{pair}}}}
	req, _ := http.NewRequest(http.MethodPost, base+zonePath, bytes.NewReader([]byte(`{"192.0.2.7":"1"}`)))
	req.Header.Set("Content-Type", "text/plain")
	res, err = raw.Do(req)
	if err != nil {
		t.Fatalf("raw request could not be sent: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("non-JSON content type was accepted: %d", res.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, base+zonePath, bytes.NewReader([]byte(`{"192.0.2.7":"1"} trailing`)))
	req.Header.Set("Content-Type", "application/json")
	res, err = raw.Do(req)
	if err != nil {
		t.Fatalf("raw request could not be sent: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("body carrying trailing data was accepted: %d", res.StatusCode)
	}
	fake.SetWrite(false)
	if status, code := exchange(http.MethodPost, zonePath, map[string]string{"192.0.2.8": "1"}); status != 405 || code != "MethodDisabled" {
		t.Fatalf("entry was accepted while writes are disabled: %d %q", status, code)
	}
	if len(fake.Entries(zoneName)) != 0 {
		t.Fatalf("rejected requests left a trace: %v", fake.Entries(zoneName))
	}
}

func TestSettingsAreValidatedStrictly(t *testing.T) {
	c := build(t, 1, nginxplusfake.Zone{}, nil)
	if c.conn.Provider() != "nginx_plus" || c.conn.Account() != "nginx_plus:edge-a" {
		t.Fatalf("unexpected provider or lane: %s %s", c.conn.Provider(), c.conn.Account())
	}
	registered := false
	for _, name := range waf.Providers() {
		registered = registered || name == "nginx_plus"
	}
	if !registered {
		t.Fatal("provider was not registered")
	}
	bad := map[string]func(*waf.Config, *waf.Deps){
		"missing setting": func(cfg *waf.Config, _ *waf.Deps) { delete(cfg.Settings, "zone_name") },
		"extra setting":   func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["base_url"] = "https://nginx.example.com" },
		"version":         func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["api_version"] = "v9" },
		"zero version":    func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["api_version"] = "0" },
		"zone name":       func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["zone_name"] = "a/b" },
		"cluster name":    func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["cluster_id"] = "edge a" },
		"location name":   func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["location_id"] = "a b" },
		"plain identity": func(cfg *waf.Config, _ *waf.Deps) {
			cfg.Settings["agent_identity_ref"] = "-----BEGIN " + "PRIVATE KEY-----"
		},
		"wrong attestation":              func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["scope_attested"] = "POST shop.example.com/search" },
		"another provider":               func(cfg *waf.Config, _ *waf.Deps) { cfg.Provider = "haproxy" },
		"owner marker":                   func(_ *waf.Config, deps *waf.Deps) { deps.Owner = "" },
		"clock":                          func(_ *waf.Config, deps *waf.Deps) { deps.Now = nil },
		"unencrypted remote replica":     func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "http://203.0.113.9:8080" },
		"address carrying credentials":   func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "https://user:password@127.0.0.1:8443" },
		"address carrying a query":       func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "https://127.0.0.1:8443/?a=1" },
		"empty replica":                  func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "https://127.0.0.1:8443,," },
		"repeated replica":               func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "https://127.0.0.1:8443,https://127.0.0.1:8443/" },
		"unknown scheme":                 func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "ftp://127.0.0.1" },
		"endpoint carrying a line break": func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "https://127.0.0.1:8443\r\nX: 1" },
		"too many replicas": func(_ *waf.Config, deps *waf.Deps) {
			deps.Endpoint = strings.Repeat("https://127.0.0.1:1,", 40) + "https://127.0.0.1:2"
		},
		"vault dependency missing": func(_ *waf.Config, deps *waf.Deps) { deps.Secrets = nil },
	}
	for name, mutate := range bad {
		cfg, deps := config(), c.deps
		mutate(&cfg, &deps)
		if _, err := New(cfg, deps); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	good := config()
	good.Settings["scope_attested"] = "GET shop.example.com/search"
	if _, err := New(good, c.deps); err != nil {
		t.Fatalf("valid operator attestation was rejected: %v", err)
	}
	if c.vault.count() != 0 || c.calls() != 0 {
		t.Fatalf("vault or network was used during setup: %d %d", c.vault.count(), c.calls())
	}
}

func TestAddStatusRemoveOnOneNode(t *testing.T) {
	for _, address := range []string{"192.0.2.25", "2001:db8::25"} {
		t.Run(address, func(t *testing.T) {
			c := build(t, 1, nginxplusfake.Zone{Type: "ip"}, nil)
			fake, ctx, m := c.fakes[0], context.Background(), member(address)
			added, err := c.conn.Add(ctx, m)
			want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
			if added.RemoteRef != waf.Prefix(m.IP) || !added.CheckedAt.Equal(start) || added.Operation != "" || !added.ProviderExpiry.IsZero() {
				t.Fatalf("unexpected add response: %+v", added)
			}
			if entries := fake.Entries(zoneName); len(entries) != 1 || entries[address] != marker {
				t.Fatalf("the key must be a bare address and the value the owner marker: %v", entries)
			}
			if got := methods(fake); got != "GET "+zonePath+", POST "+zonePath+", GET "+zonePath {
				t.Fatalf("unexpected add calls: %s", got)
			}
			if body := fake.Calls()[1].Body; body != `{"`+address+`":"`+marker+`"}` {
				t.Fatalf("POST body must carry a single key: %s", body)
			}
			again, err := c.conn.Add(ctx, m)
			want(t, again, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
			if fake.Writes() != 1 {
				t.Fatalf("repeated add wrote again: %d", fake.Writes())
			}
			seen, err := c.conn.Status(ctx, claimed(address))
			want(t, seen, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
			fake.ResetCalls()
			removed, err := c.conn.Remove(ctx, claimed(address))
			want(t, removed, err, waf.Absent, waf.OwnerOurs, waf.EvidenceRemoval)
			if got := methods(fake); got != "GET "+zonePath+", PATCH "+zonePath+", GET "+zonePath {
				t.Fatalf("unexpected removal calls: %s", got)
			}
			if body := fake.Calls()[1].Body; body != `{"`+address+`":null}` {
				t.Fatalf("removal must set a single key to null: %s", body)
			}
			if len(fake.Entries(zoneName)) != 0 {
				t.Fatalf("entry was not removed: %v", fake.Entries(zoneName))
			}
			gone, err := c.conn.Status(ctx, claimed(address))
			want(t, gone, err, waf.Absent, waf.OwnerUnknown, waf.EvidenceMembership)
			twice, err := c.conn.Remove(ctx, claimed(address))
			want(t, twice, err, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
			if fake.Writes() != 2 {
				t.Fatalf("unexpected write count: %d", fake.Writes())
			}
			c.noZoneDelete()
		})
	}
}

func TestThreeReplicasWithOneFailedReplica(t *testing.T) {
	c := build(t, 3, nginxplusfake.Zone{}, nil)
	ctx, m := context.Background(), member("192.0.2.25")
	c.fakes[2].FailWrite(http.StatusServiceUnavailable)
	partial, err := c.conn.Add(ctx, m)
	want(t, partial, err, waf.Pending, waf.OwnerOurs, waf.EvidenceAccepted)
	if partial.Operation != "REPLICA_MISMATCH" || partial.RemoteRef != waf.Prefix(m.IP) {
		t.Fatalf("missing replica must be reported with REPLICA_MISMATCH: %+v", partial)
	}
	if len(c.fakes[0].Entries(zoneName)) != 1 || len(c.fakes[1].Entries(zoneName)) != 1 || len(c.fakes[2].Entries(zoneName)) != 0 {
		t.Fatal("healthy replicas must be written and the failing replica must stay empty")
	}
	pending := claimed("192.0.2.25")
	pending.Pending = partial.Operation
	seen, err := c.conn.Status(ctx, pending)
	want(t, seen, err, waf.Pending, waf.OwnerOurs, waf.EvidenceAccepted)
	if seen.Operation != "REPLICA_MISMATCH" {
		t.Fatalf("status must show the mismatch: %+v", seen)
	}
	before := c.writes()
	repaired, err := c.conn.Add(ctx, claimed("192.0.2.25"))
	want(t, repaired, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if c.writes() != before+1 || c.fakes[2].Entries(zoneName)["192.0.2.25"] != marker {
		t.Fatalf("only the missing replica must be written: %d → %d", before, c.writes())
	}
	seen, err = c.conn.Status(ctx, claimed("192.0.2.25"))
	want(t, seen, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	c.servers[1].Close()
	if _, err := c.conn.Remove(ctx, claimed("192.0.2.25")); waf.KindOf(err) != waf.Temporary {
		t.Fatalf("an unreachable replica must not show the removal as completed: %v", err)
	}
	if len(c.fakes[0].Entries(zoneName)) != 0 || len(c.fakes[2].Entries(zoneName)) != 0 || len(c.fakes[1].Entries(zoneName)) != 1 {
		t.Fatal("reachable replicas must be cleaned and the unreachable one left as is")
	}
	half, err := c.conn.Status(ctx, claimed("192.0.2.25"))
	if err == nil && half.Presence == waf.Absent {
		t.Fatalf("absence cannot be claimed while a replica is unreadable: %+v", half)
	}
	c.noZoneDelete()
}

func TestSyncedZoneToleratesLaggingReplica(t *testing.T) {
	c := build(t, 3, nginxplusfake.Zone{Sync: true, Timeout: true}, nil)
	nginxplusfake.Link(c.fakes...)
	ctx := context.Background()
	c.fakes[0].HoldSync()
	c.fakes[1].HoldSync()
	c.fakes[2].FailWrite(http.StatusServiceUnavailable)
	lagging, err := c.conn.Add(ctx, member("192.0.2.25"))
	want(t, lagging, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if len(c.fakes[2].Entries(zoneName)) != 0 {
		t.Fatal("the lagging replica must not have received the entry yet")
	}
	c.fakes[0].ReleaseSync()
	c.fakes[1].ReleaseSync()
	if c.fakes[2].Entries(zoneName)["192.0.2.25"] != marker {
		t.Fatal("synchronization must carry the entry to the lagging replica")
	}
	second, err := c.conn.Add(ctx, member("192.0.2.26"))
	want(t, second, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if c.fakes[0].Writes() != 2 || c.fakes[1].Writes() != 1 || c.fakes[2].Writes() != 0 {
		t.Fatalf("a synchronized entry must be met with 409 and not rewritten: %d %d %d", c.fakes[0].Writes(), c.fakes[1].Writes(), c.fakes[2].Writes())
	}
	removed, err := c.conn.Remove(ctx, claimed("192.0.2.26"))
	want(t, removed, err, waf.Absent, waf.OwnerOurs, waf.EvidenceRemoval)
	for i, fake := range c.fakes {
		if _, still := fake.Entries(zoneName)["192.0.2.26"]; still {
			t.Fatalf("in a synchronized zone the removal must go to every replica separately: replica %d", i)
		}
	}
	c.noZoneDelete()
}

func TestRestartLosesUnsyncedZoneAndStatusShowsIt(t *testing.T) {
	c := build(t, 3, nginxplusfake.Zone{}, nil)
	ctx := context.Background()
	added, err := c.conn.Add(ctx, member("192.0.2.25"))
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	c.fakes[1].Restart()
	seen, err := c.conn.Status(ctx, claimed("192.0.2.25"))
	want(t, seen, err, waf.Pending, waf.OwnerOurs, waf.EvidenceAccepted)
	if seen.Operation != "REPLICA_MISMATCH" {
		t.Fatalf("a restarted replica must appear as a mismatch: %+v", seen)
	}
	c.fakes[0].Restart()
	c.fakes[2].Restart()
	seen, err = c.conn.Status(ctx, claimed("192.0.2.25"))
	want(t, seen, err, waf.Absent, waf.OwnerUnknown, waf.EvidenceMembership)
	kept := build(t, 1, nginxplusfake.Zone{State: true}, nil)
	added, err = kept.conn.Add(ctx, member("192.0.2.25"))
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	kept.fakes[0].Restart()
	seen, err = kept.conn.Status(ctx, claimed("192.0.2.25"))
	want(t, seen, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
}

func TestZoneWideDeleteCanNeverBeEmitted(t *testing.T) {
	c := build(t, 2, nginxplusfake.Zone{}, nil)
	ctx := context.Background()
	c.fakes[0].Seed(zoneName, "198.51.100.7", "1")
	direct := c.conn.(*connector)
	for _, method := range []string{http.MethodDelete, http.MethodPut, "delete", "DELETE "} {
		_, err := direct.send(ctx, c.servers[0].URL, method, zonePath, nil)
		fails(t, err, waf.Unsupported, "METHOD_NOT_ALLOWED")
	}
	if c.calls() != 0 {
		t.Fatalf("forbidden method reached the network: %d", c.calls())
	}
	for _, address := range []string{"192.0.2.25", "192.0.2.26", "2001:db8::1"} {
		if _, err := c.conn.Add(ctx, member(address)); err != nil {
			t.Fatalf("add: %v", err)
		}
	}
	if _, err := c.conn.Members(ctx); err != nil {
		t.Fatalf("member listing: %v", err)
	}
	for _, address := range []string{"192.0.2.25", "192.0.2.26", "2001:db8::1", "192.0.2.99"} {
		if _, err := c.conn.Remove(ctx, claimed(address)); err != nil {
			t.Fatalf("removal: %v", err)
		}
	}
	for _, operation := range []string{waf.OpAdd, waf.OpStatus, waf.OpRemove} {
		steps, err := c.conn.Preview(operation, member("192.0.2.25"))
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		for _, step := range steps {
			if step.Method != http.MethodGet && step.Method != http.MethodPost && step.Method != http.MethodPatch {
				t.Fatalf("preview contains a forbidden method: %s", step.Method)
			}
		}
	}
	c.noZoneDelete()
	if entries := c.fakes[0].Entries(zoneName); len(entries) != 1 || entries["198.51.100.7"] != "1" {
		t.Fatalf("the customer entry must be kept and ours deleted one by one: %v", entries)
	}
}

func TestCustomerEntryIsNeverClaimedOrRemoved(t *testing.T) {
	cases := []struct{ name, key, address string }{
		{"same address", "192.0.2.25", "192.0.2.25"},
		{"prefixed notation", "192.0.2.25/32", "192.0.2.25"},
		{"wide range", "192.0.2.0/24", "192.0.2.25"},
		{"uppercase IPv6", "2001:DB8::25", "2001:db8::25"},
		{"wide IPv6 range", "2001:db8::/32", "2001:db8::25"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := build(t, 2, nginxplusfake.Zone{Type: "ip"}, nil)
			ctx := context.Background()
			c.fakes[1].Seed(zoneName, tc.key, "1")
			added, err := c.conn.Add(ctx, member(tc.address))
			want(t, added, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
			if added.RemoteRef != "" || c.writes() != 0 {
				t.Fatalf("customer entry was claimed or written: %+v %d", added, c.writes())
			}
			seen, err := c.conn.Status(ctx, claimed(tc.address))
			want(t, seen, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
			removed, err := c.conn.Remove(ctx, claimed(tc.address))
			want(t, removed, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
			if c.writes() != 0 || c.fakes[1].Entries(zoneName)[tc.key] != "1" {
				t.Fatalf("customer entry was touched: %v", c.fakes[1].Entries(zoneName))
			}
			members, err := c.conn.Members(ctx)
			if err != nil || len(members) != 0 {
				t.Fatalf("customer entry entered the member listing: %v %v", members, err)
			}
			c.noZoneDelete()
		})
	}
	c := build(t, 1, nginxplusfake.Zone{Type: "ip"}, nil)
	ctx := context.Background()
	if _, err := c.conn.Add(ctx, member("192.0.2.25")); err != nil {
		t.Fatalf("add: %v", err)
	}
	c.fakes[0].Seed(zoneName, "192.0.2.0/24", "customer")
	unclaimed, err := c.conn.Remove(ctx, member("192.0.2.25"))
	want(t, unclaimed, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	if c.fakes[0].Entries(zoneName)["192.0.2.25"] != marker {
		t.Fatal("unclaimed membership must not delete")
	}
	removed, err := c.conn.Remove(ctx, claimed("192.0.2.25"))
	want(t, removed, err, waf.Absent, waf.OwnerOurs, waf.EvidenceRemoval)
	if entries := c.fakes[0].Entries(zoneName); len(entries) != 1 || entries["192.0.2.0/24"] != "customer" {
		t.Fatalf("only our own entry must be removed: %v", entries)
	}
	after, err := c.conn.Remove(ctx, claimed("192.0.2.25"))
	want(t, after, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
}

func TestRevokedOrBrokenIdentityIsAnAuthFailure(t *testing.T) {
	ctx := context.Background()
	revoked := build(t, 1, nginxplusfake.Zone{}, nil)
	revoked.fakes[0].Revoke()
	_, err := revoked.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Auth, "CLIENT_CERT_REJECTED")
	if revoked.writes() != 0 {
		t.Fatal("wrote with a revoked identity")
	}
	stranger := build(t, 1, nginxplusfake.Zone{}, nil)
	pem, err := nginxplusfake.Stranger("foreign-agent")
	if err != nil {
		t.Fatalf("foreign identity could not be generated: %v", err)
	}
	stranger.vault.values[identityRef] = pem
	_, err = stranger.conn.Add(ctx, member("192.0.2.25"))
	if waf.KindOf(err) != waf.Auth || stranger.writes() != 0 {
		t.Fatalf("an unrecognized certificate must be a credential error: %v", err)
	}
	missing := build(t, 1, nginxplusfake.Zone{}, nil)
	missing.vault.gone = true
	_, err = missing.conn.Status(ctx, claimed("192.0.2.25"))
	fails(t, err, waf.Auth, "IDENTITY_UNAVAILABLE")
	rotated := build(t, 1, nginxplusfake.Zone{}, nil)
	if _, err := rotated.conn.Add(ctx, member("192.0.2.25")); err != nil {
		t.Fatalf("add: %v", err)
	}
	trusted := rotated.vault.values[identityRef]
	rotated.vault.values[identityRef] = pem
	if _, err := rotated.conn.Status(ctx, claimed("192.0.2.25")); waf.KindOf(err) != waf.Auth {
		t.Fatalf("the old certificate must not stay in use once the identity in the vault changes: %v", err)
	}
	rotated.vault.values[identityRef] = trusted
	seen, err := rotated.conn.Status(ctx, claimed("192.0.2.25"))
	want(t, seen, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	garbage := build(t, 1, nginxplusfake.Zone{}, nil)
	garbage.vault.values[identityRef] = []byte("-----BEGIN CERTIFICATE-----\nbroken\n-----END CERTIFICATE-----\n")
	_, err = garbage.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Auth, "IDENTITY_INVALID")
	if missing.calls() != 0 || garbage.calls() != 0 {
		t.Fatal("network was reached before the credential was resolved")
	}
	if err != nil && strings.Contains(err.Error(), "malformed") {
		t.Fatal("error carries secret content")
	}
}

func TestConnectionRefusedIsTemporaryAndLostResponseIsUnknown(t *testing.T) {
	ctx := context.Background()
	refused := build(t, 1, nginxplusfake.Zone{}, nil)
	refused.servers[0].Close()
	_, err := refused.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Temporary, "CONNECT_FAILED")
	_, err = refused.conn.Status(ctx, claimed("192.0.2.25"))
	fails(t, err, waf.Temporary, "CONNECT_FAILED")

	lost := build(t, 1, nginxplusfake.Zone{}, nil)
	lost.fakes[0].DropResponse(true)
	_, err = lost.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Unknown, "RESPONSE_LOST")
	if lost.fakes[0].Entries(zoneName)["192.0.2.25"] != marker || lost.fakes[0].Writes() != 1 {
		t.Fatal("the write whose response was lost must have been applied on the server")
	}
	lost.fakes[0].Revive()
	retried, err := lost.conn.Add(ctx, member("192.0.2.25"))
	want(t, retried, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if lost.fakes[0].Writes() != 1 {
		t.Fatalf("retry wrote a second time: %d", lost.fakes[0].Writes())
	}
	lost.fakes[0].DropResponse(true)
	_, err = lost.conn.Remove(ctx, claimed("192.0.2.25"))
	fails(t, err, waf.Unknown, "RESPONSE_LOST")
	lost.fakes[0].Revive()
	removed, err := lost.conn.Remove(ctx, claimed("192.0.2.25"))
	want(t, removed, err, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)

	healed := build(t, 1, nginxplusfake.Zone{}, nil)
	healed.fakes[0].DropResponse(false)
	added, err := healed.conn.Add(ctx, member("192.0.2.25"))
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if healed.fakes[0].Writes() != 1 {
		t.Fatalf("response loss must be resolved by reading again, without rewriting: %d", healed.fakes[0].Writes())
	}
}

func TestProviderFailuresMapToErrorKinds(t *testing.T) {
	ctx := context.Background()
	c := build(t, 1, nginxplusfake.Zone{}, nil)
	fake := c.fakes[0]
	fake.FailNext(http.StatusTooManyRequests, "7")
	_, err := c.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.RateLimited, "RATE_LIMITED")
	var failure *waf.Error
	if !errors.As(err, &failure) || failure.RetryAfter != 7*time.Second {
		t.Fatalf("Retry-After must be preserved: %+v", failure)
	}
	fake.FailNext(http.StatusServiceUnavailable, "")
	_, err = c.conn.Status(ctx, claimed("192.0.2.25"))
	fails(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	fake.FailNext(http.StatusForbidden, "")
	_, err = c.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Auth, "AUTH_REJECTED")
	fake.Garble()
	_, err = c.conn.Status(ctx, claimed("192.0.2.25"))
	fails(t, err, waf.Temporary, "MALFORMED_RESPONSE")
	fake.Pad(2 << 20)
	_, err = c.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Rejected, "RESPONSE_TOO_LARGE")
	fake.Pad(0)
	if fake.Writes() != 0 {
		t.Fatalf("wrote after a read error: %d", fake.Writes())
	}
	fake.SetWrite(false)
	_, err = c.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Rejected, "WRITE_DISABLED")
	fake.SetWrite(true)
	fake.FailWrite(http.StatusInsufficientStorage)
	_, err = c.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	fake.RemoveZone(zoneName)
	_, err = c.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Rejected, "ZONE_NOT_FOUND")
	fake.SetVersions(8)
	_, err = c.conn.Status(ctx, claimed("192.0.2.25"))
	fails(t, err, waf.Rejected, "API_VERSION_NOT_SUPPORTED")
	fake.SetOpenSource(true)
	_, err = c.conn.Members(ctx)
	fails(t, err, waf.Unsupported, "LICENCE_REQUIRED")
	if err == nil || strings.Contains(err.Error(), "nginx") || strings.Contains(err.Error(), "<html>") {
		t.Fatalf("the error must not carry the provider response text: %v", err)
	}
}

func issueCodes(report waf.Report) string {
	codes := []string{}
	for _, issue := range report.ScopeIssues {
		codes = append(codes, issue.Code)
	}
	return strings.Join(codes, ",")
}

func limitCodes(capabilities waf.Capabilities) string {
	codes := []string{}
	for _, limit := range capabilities.Limits {
		codes = append(codes, limit.Code)
	}
	return strings.Join(codes, ",")
}

func TestTestReportsWhatCannotBeProven(t *testing.T) {
	ctx := context.Background()
	c := build(t, 2, nginxplusfake.Zone{}, nil)
	report, err := c.conn.Test(ctx, scope())
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if !report.Reachable || !report.Authorized || report.ScopeOK || issueCodes(report) != "SCOPE_NOT_VERIFIABLE" || report.Plan != "nginx-plus-r36" || !report.CheckedAt.Equal(start) {
		t.Fatalf("the scope must be reported as unprovable: %+v", report)
	}
	if strings.Join(report.Granted, ",") != "api:read,keyval:read" || len(report.Missing) != 0 {
		t.Fatalf("unexpected proven permissions: %v %v", report.Granted, report.Missing)
	}
	capabilities := c.conn.Capabilities()
	if !capabilities.Block || !capabilities.Remove || !capabilities.ReadMembership || !capabilities.LocalExpiry || capabilities.ProviderExpiry || !capabilities.IPv4 || !capabilities.IPv6 || capabilities.PublishList || capabilities.NotifyOnly {
		t.Fatalf("unexpected capabilities: %+v", capabilities)
	}
	if codes := limitCodes(capabilities); !strings.Contains(codes, "LICENCE_REQUIRED") || !strings.Contains(codes, "SCOPE_NOT_VERIFIABLE") {
		t.Fatalf("limits must be visible: %s", codes)
	}
	if len(capabilities.Permissions) == 0 {
		t.Fatal("the minimum permission set must be reported")
	}
	if capabilities.RouteScope {
		t.Fatal("a route scope that cannot be read back must not be reported as a provable capability")
	}
	if c.writes() != 0 {
		t.Fatalf("probe wrote: %d", c.writes())
	}
	for _, fake := range c.fakes {
		for _, call := range fake.Calls() {
			if call.Method != http.MethodGet {
				t.Fatalf("probe must be read-only: %s %s", call.Method, call.Path)
			}
		}
	}

	attested := build(t, 1, nginxplusfake.Zone{}, func(cfg *waf.Config, _ *waf.Deps) {
		cfg.Settings["scope_attested"] = "GET shop.example.com/search"
	})
	report, err = attested.conn.Test(ctx, scope())
	if err != nil || !report.ScopeOK || len(report.ScopeIssues) != 0 {
		t.Fatalf("operator attestation must make the scope accepted: %+v %v", report, err)
	}
	if codes := limitCodes(attested.conn.Capabilities()); !strings.Contains(codes, "SCOPE_OPERATOR_ATTESTED") || strings.Contains(codes, "SCOPE_NOT_VERIFIABLE") {
		t.Fatalf("the attestation must appear as a limit: %s", codes)
	}
	if !attested.conn.Capabilities().RouteScope {
		t.Fatal("an attested scope must be reported as a route scope")
	}
	other := scope()
	other.Path = "/checkout"
	report, err = attested.conn.Test(ctx, other)
	if err != nil || report.ScopeOK || issueCodes(report) != "SCOPE_MISMATCH" {
		t.Fatalf("another scope must not match the attestation: %+v %v", report, err)
	}

	broken := build(t, 2, nginxplusfake.Zone{}, nil)
	broken.fakes[1].RemoveZone(zoneName)
	report, _ = broken.conn.Test(ctx, scope())
	if report.ScopeOK || !strings.Contains(issueCodes(report), "ZONE_NOT_FOUND") || !report.Reachable {
		t.Fatalf("missing zone must be reported: %+v", report)
	}
	old := build(t, 1, nginxplusfake.Zone{}, nil)
	old.fakes[0].SetVersions(8)
	report, _ = old.conn.Test(ctx, scope())
	if !strings.Contains(issueCodes(report), "API_VERSION_NOT_SUPPORTED") {
		t.Fatalf("unsupported version must be reported: %+v", report)
	}
	open := build(t, 1, nginxplusfake.Zone{}, nil)
	open.fakes[0].SetOpenSource(true)
	report, _ = open.conn.Test(ctx, scope())
	if report.ScopeOK || !strings.Contains(issueCodes(report), "LICENCE_REQUIRED") || report.Plan != "" {
		t.Fatalf("unlicensed build must be reported: %+v", report)
	}
	fork := build(t, 1, nginxplusfake.Zone{}, nil)
	fork.fakes[0].SetBuild("nginx <script>")
	report, _ = fork.conn.Test(ctx, scope())
	if report.Plan != "" || !strings.Contains(issueCodes(report), "LICENCE_REQUIRED") {
		t.Fatalf("an unrecognized build name must not be passed through: %+v", report)
	}
	down := build(t, 2, nginxplusfake.Zone{}, nil)
	down.servers[1].Close()
	report, _ = down.conn.Test(ctx, scope())
	if report.Reachable || report.ScopeOK || !strings.Contains(issueCodes(report), "REPLICA_UNREACHABLE") {
		t.Fatalf("unreachable replica must be reported: %+v", report)
	}
	denied := build(t, 1, nginxplusfake.Zone{}, nil)
	denied.fakes[0].Revoke()
	report, _ = denied.conn.Test(ctx, scope())
	if !report.Reachable || report.Authorized || report.ScopeOK {
		t.Fatalf("rejected identity must be reported: %+v", report)
	}
}

func TestPreviewUsesNoNetworkAndNoSecrets(t *testing.T) {
	c := build(t, 2, nginxplusfake.Zone{}, nil)
	m := member("192.0.2.25")
	add, err := c.conn.Preview(waf.OpAdd, m)
	if err != nil || len(add) != 6 {
		t.Fatalf("add preview must have three steps per replica: %d %v", len(add), err)
	}
	if add[1].Method != http.MethodPost || add[1].URL != c.servers[0].URL+zonePath || add[1].Operation != waf.OpAdd {
		t.Fatalf("unexpected write step: %+v", add[1])
	}
	body, _ := json.Marshal(add[1].Body)
	if string(body) != `{"192.0.2.25":"`+marker+`"}` {
		t.Fatalf("preview body must equal the body to be sent: %s", body)
	}
	remove, err := c.conn.Preview(waf.OpRemove, m)
	if err != nil || len(remove) != 6 || remove[1].Method != http.MethodPatch {
		t.Fatalf("unexpected removal preview: %v %v", remove, err)
	}
	body, _ = json.Marshal(remove[1].Body)
	if string(body) != `{"192.0.2.25":null}` {
		t.Fatalf("removal preview must set a single key to null: %s", body)
	}
	status, err := c.conn.Preview(waf.OpStatus, m)
	if err != nil || len(status) != 2 || status[0].Method != http.MethodGet {
		t.Fatalf("unexpected status preview: %v %v", status, err)
	}
	if _, err := c.conn.Preview("purge", m); waf.CodeOf(err) != "OPERATION_UNKNOWN" {
		t.Fatalf("unknown operation must be rejected: %v", err)
	}
	all, _ := json.Marshal([][]waf.Step{add, remove, status})
	if bytes.Contains(all, []byte("PRIVATE KEY")) || bytes.Contains(all, []byte(identityRef)) {
		t.Fatal("preview carries credentials")
	}
	if c.calls() != 0 || c.vault.count() != 0 {
		t.Fatalf("preview used the network or the vault: %d %d", c.calls(), c.vault.count())
	}
	detached, err := New(config(), waf.Deps{HTTP: c.deps.HTTP, Secrets: c.vault, Now: c.clock.Now, Owner: owner})
	if err != nil {
		t.Fatalf("must be constructible without an endpoint address: %v", err)
	}
	steps, err := detached.Preview(waf.OpAdd, m)
	if err != nil || len(steps) != 3 || !strings.HasPrefix(steps[0].URL, "https://edge-a.invalid/") {
		t.Fatalf("a placeholder must be used when there is no endpoint address: %v %v", steps, err)
	}
	_, err = detached.Add(context.Background(), m)
	fails(t, err, waf.Rejected, "ENDPOINT_NOT_CONFIGURED")
}

func TestMembersListsOnlyOurEntries(t *testing.T) {
	c := build(t, 3, nginxplusfake.Zone{Type: "ip"}, nil)
	ctx := context.Background()
	for _, address := range []string{"192.0.2.25", "2001:db8::25"} {
		if _, err := c.conn.Add(ctx, member(address)); err != nil {
			t.Fatalf("add: %v", err)
		}
	}
	c.fakes[1].Seed(zoneName, "198.51.100.0/24", "customer")
	c.fakes[1].Seed(zoneName, "198.51.100.9", "1")
	c.fakes[2].Seed(zoneName, "not-an-address", owner+" act_x")
	c.fakes[2].Drop(zoneName, "192.0.2.25")
	members, err := c.conn.Members(ctx)
	if err != nil || len(members) != 2 {
		t.Fatalf("only our own entries must be listed: %v %v", members, err)
	}
	if members[0].IP != netip.MustParseAddr("192.0.2.25") || members[0].RemoteRef != "192.0.2.25/32" || members[0].Owner != waf.OwnerOurs || members[1].RemoteRef != "2001:db8::25/128" {
		t.Fatalf("unexpected member listing: %+v", members)
	}
	c.servers[0].Close()
	if _, err := c.conn.Members(ctx); waf.KindOf(err) != waf.Temporary {
		t.Fatalf("an unreadable replica must be an error, not a partial listing: %v", err)
	}
}

func TestInvalidMembersNeverReachTheNetwork(t *testing.T) {
	c := build(t, 1, nginxplusfake.Zone{}, nil)
	ctx := context.Background()
	zoned := member("192.0.2.25")
	zoned.IP = netip.MustParseAddr("fe80::1%eth0")
	short := member("192.0.2.25")
	short.ActionID = "short"
	spaced := member("192.0.2.25")
	spaced.ActionID = "act_01KCA0010099 extra"
	expired := member("192.0.2.25")
	expired.ExpiresAt = start
	elsewhere := member("192.0.2.25")
	elsewhere.Scope.Path = "/checkout"
	for name, m := range map[string]waf.Member{"zoned address": zoned, "loopback": member("127.0.0.1"), "short id": short, "identity with space": spaced, "expired": expired} {
		_, err := c.conn.Add(ctx, m)
		if waf.KindOf(err) != waf.Rejected || waf.CodeOf(err) != "MEMBER_INVALID" {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := c.conn.Add(ctx, elsewhere)
	fails(t, err, waf.Rejected, "SCOPE_MISMATCH")
	late := member("192.0.2.25")
	late.RequestedAt, late.ExpiresAt = start.Add(-20*time.Minute), start.Add(-10*time.Minute)
	_, err = c.conn.Add(ctx, late)
	fails(t, err, waf.Rejected, "MEMBER_EXPIRED")
	_, err = c.conn.Remove(ctx, zoned)
	fails(t, err, waf.Rejected, "MEMBER_INVALID")
	_, err = c.conn.Status(ctx, zoned)
	fails(t, err, waf.Rejected, "MEMBER_INVALID")
	if c.calls() != 0 || c.vault.count() != 0 {
		t.Fatalf("invalid membership reached the network or the vault: %d %d", c.calls(), c.vault.count())
	}
	mapped := member("192.0.2.25")
	mapped.IP = netip.MustParseAddr("::ffff:192.0.2.25")
	added, err := c.conn.Add(ctx, mapped)
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if c.fakes[0].Entries(zoneName)["192.0.2.25"] != marker || added.RemoteRef != "192.0.2.25/32" {
		t.Fatalf("mapped address must be reduced to IPv4 form: %v", c.fakes[0].Entries(zoneName))
	}
}

func TestLoopbackPlainHTTPNeedsNoCertificate(t *testing.T) {
	clk := &clock{at: start}
	fake := nginxplusfake.New(clk.Now, nginxplusfake.Plain(), nginxplusfake.WithPrefix("/sim/nginx"))
	fake.AddZone(zoneName, nginxplusfake.Zone{})
	server := httptest.NewServer(fake.Handler())
	t.Cleanup(server.Close)
	secrets := &vault{values: map[string][]byte{}}
	conn, err := New(config(), waf.Deps{HTTP: server.Client(), Secrets: secrets, Now: clk.Now, Endpoint: server.URL + "/sim/nginx/", Owner: owner})
	if err != nil {
		t.Fatalf("connector could not be created: %v", err)
	}
	added, err := conn.Add(context.Background(), member("192.0.2.25"))
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if secrets.count() != 0 || fake.Entries(zoneName)["192.0.2.25"] != marker {
		t.Fatalf("local plain HTTP must not resolve the identity and must work behind a prefix: %d %v", secrets.count(), fake.Entries(zoneName))
	}
	if calls := fake.Calls(); len(calls) != 3 || calls[0].Path != zonePath {
		t.Fatalf("the path must stay the same after the prefix is stripped: %+v", calls)
	}
}

func TestDocumentationNeverCountsUnlicensedOrLocalRunsAsLive(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docs", "providers", "nginx_plus.md"))
	if err != nil {
		t.Fatalf("provider document could not be read: %v", err)
	}
	statuses := 0
	for _, text := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(text, "Status:") {
			continue
		}
		statuses++
		if text != "Status: local contract passed" {
			t.Fatalf("status line cannot claim live verification: %q", text)
		}
	}
	if statuses != 1 {
		t.Fatalf("the document must have a single status line: %d", statuses)
	}
	if !strings.Contains(string(raw), "An unlicensed product cannot be considered live-tested") {
		t.Fatal("the document must say that an unlicensed product cannot be considered live-tested")
	}
}

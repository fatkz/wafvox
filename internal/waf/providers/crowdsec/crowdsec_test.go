package crowdsec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/crowdsec/crowdsecfake"
)

const (
	owner       = "wafvox:demo/test"
	lapiRef     = "agent://secret/lapi-main"
	identityRef = "agent://secret/crowdsec-machine"
	machineID   = "wafvox-worker-01"
	password    = "s3cr3t-machine-" + "password"
	marker      = owner + " act_01KCA0010099"
)

var start = time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)

type clock struct {
	mu sync.Mutex
	at time.Time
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

func config() waf.Config {
	return waf.Config{
		ID: "crowdsec_demo_search", Version: 1, Provider: "crowdsec", Name: "CrowdSec / test", Mode: waf.ModeDryRun, Scope: scope(),
		Settings: map[string]string{"lapi_ref": lapiRef, "bouncer_scope": "ip_wide_acknowledged", "identity_ref": identityRef},
	}
}

func member(ip string) waf.Member {
	return waf.Member{
		ActionID: "act_01KCA0010099", OperationID: "act_01KCA0010099-add", IP: netip.MustParseAddr(ip), Scope: scope(),
		ReasonCode: "RATE_ABUSE", RequestedAt: start, ExpiresAt: start.Add(10 * time.Minute),
	}
}

func claimed(ip, ref string) waf.Member {
	m := member(ip)
	m.Claimed, m.RemoteRef = true, ref
	return m
}

type lapi struct {
	t      *testing.T
	clock  *clock
	vault  *vault
	fake   *crowdsecfake.Server
	server *httptest.Server
	cfg    waf.Config
	deps   waf.Deps
	conn   waf.Connector
}

func build(t *testing.T, mutate func(*waf.Config, *waf.Deps)) *lapi {
	t.Helper()
	l := &lapi{t: t, clock: &clock{at: start}, cfg: config()}
	l.fake = crowdsecfake.New(l.clock.Now)
	l.fake.AddMachine(machineID, password)
	l.server = httptest.NewServer(l.fake.Handler())
	t.Cleanup(l.server.Close)
	identity, _ := json.Marshal(map[string]string{"machine_id": machineID, "password": password})
	l.vault = &vault{values: map[string][]byte{identityRef: identity}}
	l.deps = waf.Deps{HTTP: l.server.Client(), Secrets: l.vault, Now: l.clock.Now, Endpoint: l.server.URL, Owner: owner}
	if mutate != nil {
		mutate(&l.cfg, &l.deps)
	}
	var err error
	l.conn, err = New(l.cfg, l.deps)
	if err != nil {
		t.Fatalf("connector could not be created: %v", err)
	}
	return l
}

func (l *lapi) count(method, path string) int {
	total := 0
	for _, call := range l.fake.Calls() {
		if call.Method == method && (call.Path == path || strings.HasPrefix(call.Path, path+"/")) {
			total++
		}
	}
	return total
}

func (l *lapi) noBulkDelete() {
	l.t.Helper()
	if l.fake.BulkDeletes() != 0 {
		l.t.Fatal("a bulk delete by IP, range or alert was sent")
	}
	for _, call := range l.fake.Calls() {
		if call.Method != http.MethodDelete {
			continue
		}
		id := strings.TrimPrefix(call.Path, "/v1/decisions/")
		if _, err := strconv.ParseInt(id, 10, 64); err != nil || call.Query != "" || id == call.Path {
			l.t.Fatalf("deletion must be made only by decision ID: %s?%s", call.Path, call.Query)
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

func (l *lapi) raw(method, path, token, contentType, body string) (int, string) {
	l.t.Helper()
	req, _ := http.NewRequest(method, l.server.URL+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	res, err := l.server.Client().Do(req)
	if err != nil {
		l.t.Fatalf("raw request could not be sent: %v", err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

const validAlert = `[{"scenario":"s","scenario_hash":"","scenario_version":"","message":"m","events_count":1,"start_at":"2027-02-03T10:00:00Z","stop_at":"2027-02-03T10:00:00Z","capacity":0,"leakspeed":"0","simulated":false,"events":[],"source":{"scope":"Ip","value":"192.0.2.1"},"decisions":[{"origin":"x","type":"ban","scope":"Ip","value":"192.0.2.1","duration":"60s","scenario":"s"}]}]`

func TestLocalProtocolRejectsMalformedRequests(t *testing.T) {
	l := build(t, nil)
	login := `{"machine_id":"` + machineID + `","password":"` + password + `"}`
	if status, _ := l.raw(http.MethodPost, "/v1/watchers/login", "", "application/json", `{"machine_id":"`+machineID+`","password":"wrong"}`); status != http.StatusForbidden {
		t.Fatalf("wrong password was accepted: %d", status)
	}
	if status, _ := l.raw(http.MethodPost, "/v1/watchers/login", "", "application/json", `{"machine_id":"`+machineID+`","password":"`+password+`","role":"admin"}`); status != http.StatusBadRequest {
		t.Fatalf("login with an unknown field was accepted: %d", status)
	}
	if status, _ := l.raw(http.MethodPost, "/v1/watchers/login", "", "text/plain", login); status != http.StatusBadRequest {
		t.Fatalf("non-JSON login was accepted: %d", status)
	}
	status, body := l.raw(http.MethodPost, "/v1/watchers/login", "", "application/json", login)
	var session struct {
		Code   int    `json:"code"`
		Expire string `json:"expire"`
		Token  string `json:"token"`
	}
	if status != http.StatusOK || json.Unmarshal([]byte(body), &session) != nil || session.Token == "" || session.Expire != "2027-02-03T11:00:00Z" {
		t.Fatalf("unexpected login response: %d %s", status, body)
	}
	token := session.Token
	cases := []struct {
		name, method, path, token, contentType, body string
		status                                       int
	}{
		{"read without token", http.MethodGet, "/v1/alerts", "", "", "", 401},
		{"malformed token", http.MethodGet, "/v1/alerts", token + "x", "", "", 401},
		{"decision read with machine token", http.MethodGet, "/v1/decisions?ip=192.0.2.1", token, "", "", 403},
		{"unknown query", http.MethodGet, "/v1/alerts?address=192.0.2.1", token, "", "", 400},
		{"non-numeric limit", http.MethodGet, "/v1/alerts?limit=many", token, "", "", 400},
		{"malformed address", http.MethodGet, "/v1/alerts?ip=192.0.2", token, "", "", 400},
		{"valid read", http.MethodGet, "/v1/alerts?ip=192.0.2.1&has_active_decision=true&limit=100", token, "", "", 200},
		{"non-array alert", http.MethodPost, "/v1/alerts", token, "application/json", `{"scenario":"s"}`, 400},
		{"empty array", http.MethodPost, "/v1/alerts", token, "application/json", `[]`, 400},
		{"required field missing", http.MethodPost, "/v1/alerts", token, "application/json", strings.Replace(validAlert, `"events":[],`, ``, 1), 400},
		{"source missing", http.MethodPost, "/v1/alerts", token, "application/json", strings.Replace(validAlert, `"source":{"scope":"Ip","value":"192.0.2.1"},`, ``, 1), 400},
		{"decision without duration", http.MethodPost, "/v1/alerts", token, "application/json", strings.Replace(validAlert, `"duration":"60s",`, ``, 1), 400},
		{"zero duration", http.MethodPost, "/v1/alerts", token, "application/json", strings.Replace(validAlert, `"60s"`, `"0s"`, 1), 400},
		{"unknown field", http.MethodPost, "/v1/alerts", token, "application/json", strings.Replace(validAlert, `"capacity":0,`, `"capacity":0,"ttl":60,`, 1), 400},
		{"IP decision carrying a range value", http.MethodPost, "/v1/alerts", token, "application/json", strings.Replace(validAlert, `"scope":"Ip","value":"192.0.2.1","duration"`, `"scope":"Ip","value":"192.0.2.0/24","duration"`, 1), 400},
		{"plain text body", http.MethodPost, "/v1/alerts", token, "text/plain", validAlert, 400},
		{"valid alert", http.MethodPost, "/v1/alerts", token, "application/json", validAlert, 201},
		{"non-numeric decision id", http.MethodDelete, "/v1/decisions/abc", token, "", "", 400},
		{"missing decision", http.MethodDelete, "/v1/decisions/999", token, "", "", 404},
		{"deletion without token", http.MethodDelete, "/v1/decisions/1", "", "", "", 401},
		{"valid deletion", http.MethodDelete, "/v1/decisions/1", token, "", "", 200},
		{"second deletion", http.MethodDelete, "/v1/decisions/1", token, "", "", 404},
		{"unknown path", http.MethodGet, "/v1/heartbeat", token, "", "", 404},
	}
	for _, tc := range cases {
		if status, body := l.raw(tc.method, tc.path, tc.token, tc.contentType, tc.body); status != tc.status {
			t.Errorf("%s: %d %s", tc.name, status, body)
		}
	}
	if decisions := l.fake.Decisions(); len(decisions) != 1 || decisions[0].Until.After(start) {
		t.Fatalf("rejected requests left a trace or the deletion was not applied: %+v", decisions)
	}
}

func TestSettingsAreValidatedStrictly(t *testing.T) {
	l := build(t, nil)
	if l.conn.Provider() != "crowdsec" || l.conn.Account() != "crowdsec:"+lapiRef {
		t.Fatalf("unexpected provider or lane: %s %s", l.conn.Provider(), l.conn.Account())
	}
	registered := false
	for _, name := range waf.Providers() {
		registered = registered || name == "crowdsec"
	}
	if !registered {
		t.Fatal("provider was not registered")
	}
	bad := map[string]func(*waf.Config, *waf.Deps){
		"missing setting":              func(cfg *waf.Config, _ *waf.Deps) { delete(cfg.Settings, "bouncer_scope") },
		"extra setting":                func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["api_key"] = "abc" },
		"unknown scope":                func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["bouncer_scope"] = "ip_wide" },
		"uppercase scope":              func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["bouncer_scope"] = "IP_WIDE_ACKNOWLEDGED" },
		"plain address":                func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["lapi_ref"] = "http://127.0.0.1:8080" },
		"plain password":               func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["identity_ref"] = password },
		"another provider":             func(cfg *waf.Config, _ *waf.Deps) { cfg.Provider = "haproxy" },
		"owner marker":                 func(_ *waf.Config, deps *waf.Deps) { deps.Owner = "wafvox demo" },
		"clock":                        func(_ *waf.Config, deps *waf.Deps) { deps.Now = nil },
		"network client":               func(_ *waf.Config, deps *waf.Deps) { deps.HTTP = nil },
		"unencrypted remote LAPI":      func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "http://203.0.113.9:8080" },
		"address carrying credentials": func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "https://machine:password@lapi.example.com" },
		"address carrying a query":     func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "https://lapi.example.com/?x=1" },
		"list-shaped address":          func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "https://a.example.com,https://b.example.com" },
		"unknown scheme":               func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "unix:/run/crowdsec.sock" },
	}
	for name, mutate := range bad {
		cfg, deps := config(), l.deps
		mutate(&cfg, &deps)
		if _, err := New(cfg, deps); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	remote := l.deps
	remote.Endpoint = "https://lapi.example.com:8443/crowdsec/"
	if _, err := New(config(), remote); err != nil {
		t.Fatalf("encrypted remote LAPI was rejected: %v", err)
	}
	if l.vault.count() != 0 || len(l.fake.Calls()) != 0 {
		t.Fatalf("vault or network was used during setup: %d %d", l.vault.count(), len(l.fake.Calls()))
	}
}

func TestLocalServerWorksBehindAPathPrefix(t *testing.T) {
	clk := &clock{at: start}
	fake := crowdsecfake.New(clk.Now, crowdsecfake.WithPrefix("/sim/crowdsec"))
	fake.AddMachine(machineID, password)
	server := httptest.NewServer(fake.Handler())
	t.Cleanup(server.Close)
	identity, _ := json.Marshal(map[string]string{"machine_id": machineID, "password": password})
	secrets := &vault{values: map[string][]byte{identityRef: identity}}
	conn, err := New(config(), waf.Deps{HTTP: server.Client(), Secrets: secrets, Now: clk.Now, Endpoint: server.URL + "/sim/crowdsec/", Owner: owner})
	if err != nil {
		t.Fatalf("connector could not be created: %v", err)
	}
	added, err := conn.Add(context.Background(), member("192.0.2.25"))
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if calls := fake.Calls(); len(calls) != 4 || calls[0].Path != "/v1/watchers/login" || calls[2].Path != "/v1/alerts" {
		t.Fatalf("paths must stay the same after the prefix is stripped: %+v", calls)
	}
	res, err := server.Client().Get(server.URL + "/v1/alerts")
	if err != nil {
		t.Fatalf("request without prefix could not be sent: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("a path outside the prefix must not be answered: %d", res.StatusCode)
	}
}

func TestAddStatusRemoveByDecisionID(t *testing.T) {
	for _, address := range []string{"192.0.2.25", "2001:db8::25"} {
		t.Run(address, func(t *testing.T) {
			l := build(t, nil)
			ctx := context.Background()
			added, err := l.conn.Add(ctx, member(address))
			want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
			if added.RemoteRef != "1" || !added.CheckedAt.Equal(start) || !added.ProviderExpiry.Equal(start.Add(10*time.Minute)) {
				t.Fatalf("unexpected add response: %+v", added)
			}
			calls := l.fake.Calls()
			if len(calls) != 4 || calls[0].Path != "/v1/watchers/login" || calls[1].Method != http.MethodGet || calls[2].Method != http.MethodPost || calls[2].Path != "/v1/alerts" || calls[3].Method != http.MethodGet {
				t.Fatalf("unexpected add calls: %+v", calls)
			}
			query := "decision_type=ban&has_active_decision=true&ip=" + strings.ReplaceAll(address, ":", "%3A") + "&limit=100"
			if calls[1].Query != query || calls[1].Path != "/v1/alerts" || calls[3].Query != query {
				t.Fatalf("unexpected read query: %s", calls[1].Query)
			}
			var pushed []map[string]any
			if err := json.Unmarshal([]byte(calls[2].Body), &pushed); err != nil || len(pushed) != 1 {
				t.Fatalf("a single alert must be sent: %s", calls[2].Body)
			}
			decisions, _ := pushed[0]["decisions"].([]any)
			if len(decisions) != 1 {
				t.Fatalf("the alert must carry a single decision: %s", calls[2].Body)
			}
			active := l.fake.Active()
			if len(active) != 1 || active[0].Origin != owner || active[0].Scenario != marker || active[0].Type != "ban" || active[0].Scope != "Ip" || active[0].Value != address || !active[0].Until.Equal(start.Add(10*time.Minute)) {
				t.Fatalf("unexpected decision: %+v", active)
			}
			again, err := l.conn.Add(ctx, member(address))
			want(t, again, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
			if again.RemoteRef != "1" || l.count(http.MethodPost, "/v1/alerts") != 1 {
				t.Fatalf("repeated add produced a second decision: %+v", again)
			}
			l.clock.Advance(4 * time.Minute)
			seen, err := l.conn.Status(ctx, claimed(address, "1"))
			want(t, seen, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
			if seen.RemoteRef != "1" || !seen.ProviderExpiry.Equal(start.Add(10*time.Minute)) || !seen.CheckedAt.Equal(start.Add(4*time.Minute)) {
				t.Fatalf("unexpected status response: %+v", seen)
			}
			removed, err := l.conn.Remove(ctx, claimed(address, "1"))
			want(t, removed, err, waf.Absent, waf.OwnerOurs, waf.EvidenceRemoval)
			if l.count(http.MethodDelete, "/v1/decisions") != 1 || len(l.fake.Active()) != 0 {
				t.Fatalf("expected a single deletion by decision ID: %+v", l.fake.Calls())
			}
			gone, err := l.conn.Status(ctx, claimed(address, "1"))
			want(t, gone, err, waf.Absent, waf.OwnerUnknown, waf.EvidenceMembership)
			twice, err := l.conn.Remove(ctx, claimed(address, "1"))
			want(t, twice, err, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
			if l.count(http.MethodDelete, "/v1/decisions") != 1 || l.fake.Logins() != 1 {
				t.Fatalf("repeated deletion or login: %d %d", l.count(http.MethodDelete, "/v1/decisions"), l.fake.Logins())
			}
			l.noBulkDelete()
		})
	}
}

func TestDurationNeverExceedsRemainingTime(t *testing.T) {
	l := build(t, nil)
	ctx := context.Background()
	odd := member("192.0.2.25")
	odd.ExpiresAt = start.Add(9*time.Minute + 59*time.Second + 900*time.Millisecond)
	added, err := l.conn.Add(ctx, odd)
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	active := l.fake.Active()
	if len(active) != 1 || !active[0].Until.Equal(start.Add(599*time.Second)) || active[0].Until.After(odd.ExpiresAt) || added.ProviderExpiry.After(odd.ExpiresAt) {
		t.Fatalf("duration must not exceed the remaining time and must be rounded down to the second: %+v", active)
	}
	if !strings.Contains(l.fake.Calls()[2].Body, `"duration":"599s"`) {
		t.Fatalf("duration must be sent in seconds: %s", l.fake.Calls()[2].Body)
	}
	l.clock.Advance(7 * time.Minute)
	later := member("192.0.2.26")
	later.ActionID, later.OperationID = "act_01KCA0010100", "act_01KCA0010100-add"
	if _, err := l.conn.Add(ctx, later); err != nil {
		t.Fatalf("add: %v", err)
	}
	for _, decision := range l.fake.Active() {
		if decision.Value == "192.0.2.26" && !decision.Until.Equal(start.Add(10*time.Minute)) {
			t.Fatalf("duration must be the remaining time at request time: %+v", decision)
		}
	}
	before, resolved := len(l.fake.Calls()), l.vault.count()
	brief := member("192.0.2.27")
	brief.ExpiresAt = l.clock.Now().Add(900 * time.Millisecond)
	_, err = l.conn.Add(ctx, brief)
	fails(t, err, waf.Rejected, "MEMBER_EXPIRED")
	l.clock.Advance(4 * time.Minute)
	_, err = l.conn.Add(ctx, member("192.0.2.28"))
	fails(t, err, waf.Rejected, "MEMBER_EXPIRED")
	if _, err := l.conn.Preview(waf.OpAdd, member("192.0.2.28")); waf.CodeOf(err) != "MEMBER_EXPIRED" {
		t.Fatalf("expired membership must also be rejected in preview: %v", err)
	}
	if len(l.fake.Calls()) != before || l.vault.count() != resolved {
		t.Fatal("network or vault was used for an expired membership")
	}
}

func TestRouteScopeIsNeverSentWithoutAcknowledgement(t *testing.T) {
	ctx := context.Background()
	strict := build(t, func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["bouncer_scope"] = "route_only" })
	_, err := strict.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Unsupported, "ROUTE_SCOPE_NOT_SUPPORTED")
	if len(strict.fake.Calls()) != 0 || strict.vault.count() != 0 {
		t.Fatal("IP-wide decision was sent without acknowledgement")
	}
	if steps, err := strict.conn.Preview(waf.OpAdd, member("192.0.2.25")); waf.CodeOf(err) != "ROUTE_SCOPE_NOT_SUPPORTED" || len(steps) != 0 {
		t.Fatalf("preview must not show a request that will not be sent either: %v %v", steps, err)
	}
	for name, l := range map[string]*lapi{"unacknowledged": strict, "acknowledged": build(t, nil)} {
		capabilities := l.conn.Capabilities()
		codes := []string{}
		for _, limit := range capabilities.Limits {
			codes = append(codes, limit.Code)
		}
		if capabilities.RouteScope || !strings.Contains(strings.Join(codes, ","), "ROUTE_SCOPE_NOT_SUPPORTED") || !capabilities.ProviderExpiry || !capabilities.IPv4 || !capabilities.IPv6 || !capabilities.ReadMembership || !capabilities.Remove {
			t.Fatalf("%s: capability limit must stay visible: %+v", name, capabilities)
		}
		if capabilities.Block != (name == "acknowledged") {
			t.Fatalf("%s: unexpected blocking capability", name)
		}
		report, err := l.conn.Test(ctx, scope())
		if err != nil || !report.Reachable || !report.Authorized || report.ScopeOK || report.Capabilities.RouteScope {
			t.Fatalf("%s: unexpected probe report: %+v %v", name, report, err)
		}
		found := false
		for _, issue := range report.ScopeIssues {
			found = found || issue.Code == "ROUTE_SCOPE_NOT_SUPPORTED"
		}
		if !found || strings.Join(report.Granted, ",") != "watchers:login,alerts:read" {
			t.Fatalf("%s: route scope issue must be reported: %+v", name, report)
		}
		for _, call := range l.fake.Calls() {
			if call.Method != http.MethodGet && call.Path != "/v1/watchers/login" {
				t.Fatalf("%s: probe must be read-only: %s %s", name, call.Method, call.Path)
			}
		}
	}
	down := build(t, nil)
	down.server.Close()
	report, _ := down.conn.Test(ctx, scope())
	if report.Reachable || report.Authorized || report.ScopeOK {
		t.Fatalf("unreachable LAPI must be reported: %+v", report)
	}
	denied := build(t, nil)
	denied.fake.RevokeMachine(machineID)
	report, _ = denied.conn.Test(ctx, scope())
	if !report.Reachable || report.Authorized {
		t.Fatalf("rejected machine must be reported: %+v", report)
	}
}

func TestForeignDecisionIsNeverClaimedOrRemoved(t *testing.T) {
	cases := []struct{ name, scope, value, address string }{
		{"same address", "Ip", "192.0.2.25", "192.0.2.25"},
		{"lowercase scope", "ip", "192.0.2.25", "192.0.2.25"},
		{"wide range", "Range", "192.0.2.0/24", "192.0.2.25"},
		{"uppercase IPv6", "Ip", "2001:DB8::25", "2001:db8::25"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := build(t, nil)
			ctx := context.Background()
			id := l.fake.Seed("cscli", "manual 'ban' from 'localhost'", tc.scope, tc.value, "ban", 4*time.Hour)
			added, err := l.conn.Add(ctx, member(tc.address))
			want(t, added, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
			if added.RemoteRef != "" || l.count(http.MethodPost, "/v1/alerts") != 0 {
				t.Fatalf("foreign decision was claimed or a new one was written: %+v", added)
			}
			seen, err := l.conn.Status(ctx, claimed(tc.address, ""))
			want(t, seen, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
			for _, ref := range []string{"", strconv.FormatInt(id, 10)} {
				removed, err := l.conn.Remove(ctx, claimed(tc.address, ref))
				want(t, removed, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
			}
			if active := l.fake.Active(); len(active) != 1 || active[0].ID != id || l.count(http.MethodDelete, "/v1/decisions") != 0 {
				t.Fatalf("foreign decision was touched: %+v", active)
			}
			l.noBulkDelete()
		})
	}
	l := build(t, nil)
	ctx := context.Background()
	l.fake.Seed("cscli", "captcha", "Ip", "192.0.2.25", "captcha", time.Hour)
	expired := l.fake.Seed("crowdsec", "crowdsecurity/ssh-bf", "Ip", "192.0.2.25", "ban", time.Hour)
	l.fake.Expire(expired)
	added, err := l.conn.Add(ctx, member("192.0.2.25"))
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if l.count(http.MethodPost, "/v1/alerts") != 1 {
		t.Fatal("a foreign decision that is not a ban or has expired must not stop the add")
	}
}

func TestOnlyOurDecisionIsDeletedWhileAnotherOriginSurvives(t *testing.T) {
	l := build(t, nil)
	ctx := context.Background()
	added, err := l.conn.Add(ctx, member("192.0.2.25"))
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	foreign := l.fake.Seed("crowdsec", "crowdsecurity/http-probing", "Ip", "192.0.2.25", "ban", 4*time.Hour)
	wrong := claimed("192.0.2.25", strconv.FormatInt(foreign, 10))
	kept, err := l.conn.Remove(ctx, wrong)
	want(t, kept, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	if len(l.fake.Active()) != 2 {
		t.Fatal("must not be deleted even when another source's decision ID is given")
	}
	unclaimed := member("192.0.2.25")
	unclaimed.RemoteRef = added.RemoteRef
	kept, err = l.conn.Remove(ctx, unclaimed)
	want(t, kept, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	if len(l.fake.Active()) != 2 {
		t.Fatal("unclaimed membership must not delete")
	}
	l.fake.ResetCalls()
	removed, err := l.conn.Remove(ctx, claimed("192.0.2.25", added.RemoteRef))
	want(t, removed, err, waf.Absent, waf.OwnerOurs, waf.EvidenceRemoval)
	deletes := []string{}
	for _, call := range l.fake.Calls() {
		if call.Method == http.MethodDelete {
			deletes = append(deletes, call.Path+"?"+call.Query)
		}
	}
	if len(deletes) != 1 || deletes[0] != "/v1/decisions/"+added.RemoteRef+"?" {
		t.Fatalf("only our own decision ID must be deleted: %v", deletes)
	}
	if active := l.fake.Active(); len(active) != 1 || active[0].ID != foreign || active[0].Origin != "crowdsec" {
		t.Fatalf("another source's decision must survive: %+v", active)
	}
	seen, err := l.conn.Status(ctx, claimed("192.0.2.25", added.RemoteRef))
	want(t, seen, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	after, err := l.conn.Remove(ctx, claimed("192.0.2.25", added.RemoteRef))
	want(t, after, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	if l.count(http.MethodDelete, "/v1/decisions") != 1 {
		t.Fatal("no deletion must be sent once our own decision is gone")
	}
	l.noBulkDelete()

	two := build(t, nil)
	first, err := two.conn.Add(ctx, member("192.0.2.25"))
	want(t, first, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	other := member("192.0.2.25")
	other.ActionID, other.OperationID, other.ExpiresAt = "act_01KCA0010100", "act_01KCA0010100-add", start.Add(30*time.Minute)
	second, err := two.conn.Add(ctx, other)
	want(t, second, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if second.RemoteRef == first.RemoteRef || len(two.fake.Active()) != 2 || !second.ProviderExpiry.Equal(start.Add(30*time.Minute)) {
		t.Fatalf("each action must carry its own decision: %+v %+v", first, second)
	}
	removed, err = two.conn.Remove(ctx, claimed("192.0.2.25", first.RemoteRef))
	want(t, removed, err, waf.Absent, waf.OwnerOurs, waf.EvidenceRemoval)
	if active := two.fake.Active(); len(active) != 1 || strconv.FormatInt(active[0].ID, 10) != second.RemoteRef {
		t.Fatalf("the other action's decision must survive: %+v", active)
	}
	other.Claimed = true
	still, err := two.conn.Status(ctx, other)
	want(t, still, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	two.noBulkDelete()
}

func TestTokenIsCachedUntilExpiryAndRefreshedWhenStale(t *testing.T) {
	l := build(t, nil)
	ctx := context.Background()
	l.fake.SetTokenTTL(5 * time.Minute)
	for range 3 {
		if _, err := l.conn.Status(ctx, claimed("192.0.2.25", "")); err != nil {
			t.Fatalf("status: %v", err)
		}
	}
	if l.fake.Logins() != 1 || l.vault.count() != 1 {
		t.Fatalf("must not log in again until the token expires: %d %d", l.fake.Logins(), l.vault.count())
	}
	l.clock.Advance(4*time.Minute + 30*time.Second)
	if _, err := l.conn.Status(ctx, claimed("192.0.2.25", "")); err != nil || l.fake.Logins() != 2 {
		t.Fatalf("a token about to expire must be refreshed: %v %d", err, l.fake.Logins())
	}
	l.fake.InvalidateTokens()
	added, err := l.conn.Add(ctx, member("192.0.2.25"))
	if err != nil || added.Presence != waf.Present || l.fake.Logins() != 3 {
		t.Fatalf("a stale token must be refreshed once and the operation must continue: %+v %v %d", added, err, l.fake.Logins())
	}
	l.fake.RevokeMachine(machineID)
	_, err = l.conn.Status(ctx, claimed("192.0.2.25", added.RemoteRef))
	fails(t, err, waf.Auth, "AUTH_REJECTED")
	_, err = l.conn.Remove(ctx, claimed("192.0.2.25", added.RemoteRef))
	fails(t, err, waf.Auth, "AUTH_REJECTED")
	if len(l.fake.Active()) != 1 {
		t.Fatal("deleted with a revoked credential")
	}
	fresh := build(t, nil)
	fresh.fake.RevokeMachine(machineID)
	_, err = fresh.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Auth, "AUTH_REJECTED")
	missing := build(t, nil)
	missing.vault.gone = true
	_, err = missing.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Auth, "IDENTITY_UNAVAILABLE")
	garbage := build(t, nil)
	garbage.vault.values[identityRef] = []byte(`{"machine_id":"` + machineID + `","password":"` + password + `","api_key":"x"}`)
	_, err = garbage.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Auth, "IDENTITY_INVALID")
	if len(missing.fake.Calls()) != 0 || len(garbage.fake.Calls()) != 0 {
		t.Fatal("network was reached before the credential was resolved")
	}
	if strings.Contains(err.Error(), password) {
		t.Fatal("error carries secret content")
	}
}

func TestConnectionRefusedIsTemporaryAndLostResponseIsUnknown(t *testing.T) {
	ctx := context.Background()
	refused := build(t, nil)
	refused.server.Close()
	_, err := refused.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Temporary, "CONNECT_FAILED")

	lost := build(t, nil)
	lost.fake.DropResponse(true)
	_, err = lost.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Unknown, "RESPONSE_LOST")
	if len(lost.fake.Active()) != 1 {
		t.Fatal("the decision whose response was lost must have been created in LAPI")
	}
	lost.fake.Revive()
	retried, err := lost.conn.Add(ctx, member("192.0.2.25"))
	want(t, retried, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if lost.count(http.MethodPost, "/v1/alerts") != 1 || len(lost.fake.Active()) != 1 {
		t.Fatalf("retry produced a second decision: %d", lost.count(http.MethodPost, "/v1/alerts"))
	}
	lost.fake.DropResponse(true)
	_, err = lost.conn.Remove(ctx, claimed("192.0.2.25", retried.RemoteRef))
	fails(t, err, waf.Unknown, "RESPONSE_LOST")
	lost.fake.Revive()
	removed, err := lost.conn.Remove(ctx, claimed("192.0.2.25", retried.RemoteRef))
	want(t, removed, err, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)

	healed := build(t, nil)
	healed.fake.DropResponse(false)
	added, err := healed.conn.Add(ctx, member("192.0.2.25"))
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if healed.count(http.MethodPost, "/v1/alerts") != 1 || len(healed.fake.Active()) != 1 {
		t.Fatal("response loss must be resolved by reading again; no second decision must be produced")
	}
}

func TestProviderFailuresMapToErrorKinds(t *testing.T) {
	ctx := context.Background()
	l := build(t, nil)
	l.fake.FailNext(http.StatusTooManyRequests, "12")
	_, err := l.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.RateLimited, "RATE_LIMITED")
	var failure *waf.Error
	if !errors.As(err, &failure) || failure.RetryAfter != 12*time.Second {
		t.Fatalf("Retry-After must be preserved: %+v", failure)
	}
	l.fake.FailNext(http.StatusBadGateway, "")
	_, err = l.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	l.fake.FailNext(http.StatusUnauthorized, "")
	_, err = l.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Auth, "AUTH_REJECTED")
	if _, err := l.conn.Status(ctx, claimed("192.0.2.25", "")); err != nil {
		t.Fatalf("status: %v", err)
	}
	l.fake.FailNext(http.StatusBadRequest, "")
	_, err = l.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Rejected, "REQUEST_REJECTED")
	l.fake.CorruptDurations()
	l.fake.Seed("cscli", "manual", "Ip", "192.0.2.25", "ban", time.Hour)
	_, err = l.conn.Status(ctx, claimed("192.0.2.25", ""))
	fails(t, err, waf.Temporary, "MALFORMED_RESPONSE")
	if l.count(http.MethodPost, "/v1/alerts") != 0 {
		t.Fatal("wrote after a read error")
	}
	listed := build(t, nil)
	listed.fake.Allowlist("192.0.2.25")
	_, err = listed.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Rejected, "DECISION_NOT_CREATED")
	if listed.count(http.MethodPost, "/v1/alerts") != 1 || len(listed.fake.Active()) != 0 {
		t.Fatal("when LAPI drops the decision the add must not count as successful and must not be repeated")
	}
	crowded := build(t, nil)
	for i := range 100 {
		crowded.fake.Seed("lists", "list-"+strconv.Itoa(i), "Ip", "192.0.2.25", "ban", time.Hour)
	}
	_, err = crowded.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Rejected, "RESULT_TRUNCATED")
	_, err = crowded.conn.Status(ctx, claimed("192.0.2.25", ""))
	fails(t, err, waf.Rejected, "RESULT_TRUNCATED")
	if crowded.count(http.MethodPost, "/v1/alerts") != 0 {
		t.Fatal("truncated read was treated as absence and written")
	}
}

func TestPreviewMasksSecretsAndUsesNoNetwork(t *testing.T) {
	l := build(t, nil)
	m := member("192.0.2.25")
	add, err := l.conn.Preview(waf.OpAdd, m)
	if err != nil || len(add) != 4 {
		t.Fatalf("add preview must have four steps: %d %v", len(add), err)
	}
	if add[0].Method != http.MethodPost || add[0].URL != l.server.URL+"/v1/watchers/login" || add[2].URL != l.server.URL+"/v1/alerts" || add[2].Method != http.MethodPost {
		t.Fatalf("unexpected preview steps: %+v", add)
	}
	if add[1].Headers["Authorization"] != "Bearer [REDACTED]" || add[2].Headers["Authorization"] != "Bearer [REDACTED]" {
		t.Fatalf("token must be masked: %v", add[1].Headers)
	}
	body, _ := json.Marshal(add[2].Body)
	if !bytes.Contains(body, []byte(`"duration":"600s"`)) || !bytes.Contains(body, []byte(`"origin":"`+owner+`"`)) || !bytes.Contains(body, []byte(`"scenario":"`+marker+`"`)) || !bytes.Contains(body, []byte(`"type":"ban"`)) || !bytes.Contains(body, []byte(`"scope":"Ip"`)) {
		t.Fatalf("preview body must show the decision to be sent: %s", body)
	}
	remove, err := l.conn.Preview(waf.OpRemove, claimed("192.0.2.25", "42"))
	if err != nil || len(remove) != 4 || remove[2].Method != http.MethodDelete || remove[2].URL != l.server.URL+"/v1/decisions/42" {
		t.Fatalf("removal preview must use the decision ID: %+v %v", remove, err)
	}
	unknown, err := l.conn.Preview(waf.OpRemove, m)
	if err != nil || unknown[2].URL != l.server.URL+"/v1/decisions/{decision_id}" {
		t.Fatalf("a placeholder must be used when the ID is unknown: %+v %v", unknown, err)
	}
	hostile, err := l.conn.Preview(waf.OpRemove, claimed("192.0.2.25", "42?ip=192.0.2.25"))
	if err != nil || strings.Contains(hostile[2].URL, "?") || strings.Contains(hostile[2].URL, "192.0.2.25") {
		t.Fatalf("non-numeric reference must not be carried into the path: %+v %v", hostile, err)
	}
	status, err := l.conn.Preview(waf.OpStatus, m)
	if err != nil || len(status) != 2 || status[1].Method != http.MethodGet {
		t.Fatalf("unexpected status preview: %+v %v", status, err)
	}
	if _, err := l.conn.Preview("flush", m); waf.CodeOf(err) != "OPERATION_UNKNOWN" {
		t.Fatalf("unknown operation must be rejected: %v", err)
	}
	all, _ := json.Marshal([][]waf.Step{add, remove, unknown, status})
	if bytes.Contains(all, []byte(password)) || bytes.Contains(all, []byte(machineID)) {
		t.Fatalf("preview carries credentials: %s", all)
	}
	for _, step := range append(append(add, remove...), status...) {
		if step.Method == http.MethodDelete && !strings.HasPrefix(strings.TrimPrefix(step.URL, l.server.URL), "/v1/decisions/") {
			t.Fatalf("deletion must go only to the decision ID path: %s", step.URL)
		}
	}
	if len(l.fake.Calls()) != 0 || l.vault.count() != 0 {
		t.Fatalf("preview used the network or the vault: %d %d", len(l.fake.Calls()), l.vault.count())
	}
}

func TestMembersListsOnlyOurDecisions(t *testing.T) {
	l := build(t, nil)
	ctx := context.Background()
	for i, address := range []string{"2001:db8::25", "192.0.2.25"} {
		m := member(address)
		m.ActionID = "act_01KCA001010" + strconv.Itoa(i)
		if _, err := l.conn.Add(ctx, m); err != nil {
			t.Fatalf("add: %v", err)
		}
	}
	l.fake.Seed("cscli", "manual", "Ip", "198.51.100.9", "ban", time.Hour)
	l.fake.Seed(owner, "other-tool scenario", "Ip", "198.51.100.10", "ban", time.Hour)
	l.fake.Seed("cscli", owner+" act_fake", "Ip", "198.51.100.11", "ban", time.Hour)
	gone := l.fake.Seed(owner, owner+" act_01KCA0010999", "Ip", "198.51.100.12", "ban", time.Hour)
	l.fake.Expire(gone)
	l.fake.ResetCalls()
	members, err := l.conn.Members(ctx)
	if err != nil || len(members) != 2 {
		t.Fatalf("only active decisions carrying the origin and scenario marker must be listed: %+v %v", members, err)
	}
	if members[0].IP != netip.MustParseAddr("192.0.2.25") || members[0].RemoteRef != "2" || members[0].Owner != waf.OwnerOurs || members[1].RemoteRef != "1" {
		t.Fatalf("unexpected member listing: %+v", members)
	}
	calls := l.fake.Calls()
	if len(calls) != 1 || calls[0].Query != "decision_type=ban&has_active_decision=true&limit=500&origin=wafvox%3Ademo%2Ftest" {
		t.Fatalf("unexpected member query: %+v", calls)
	}
}

func TestInvalidMembersNeverReachTheNetwork(t *testing.T) {
	l := build(t, nil)
	ctx := context.Background()
	zoned := member("192.0.2.25")
	zoned.IP = netip.MustParseAddr("fe80::1%eth0")
	short := member("192.0.2.25")
	short.ActionID = "short"
	elsewhere := member("192.0.2.25")
	elsewhere.Scope.Method = "POST"
	for name, m := range map[string]waf.Member{"zoned address": zoned, "loopback": member("127.0.0.1"), "short id": short} {
		if _, err := l.conn.Add(ctx, m); waf.KindOf(err) != waf.Rejected || waf.CodeOf(err) != "MEMBER_INVALID" {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := l.conn.Add(ctx, elsewhere)
	fails(t, err, waf.Rejected, "SCOPE_MISMATCH")
	_, err = l.conn.Remove(ctx, zoned)
	fails(t, err, waf.Rejected, "MEMBER_INVALID")
	anonymous := waf.Member{IP: netip.MustParseAddr("192.0.2.25"), Claimed: true}
	_, err = l.conn.Remove(ctx, anonymous)
	fails(t, err, waf.Rejected, "MEMBER_INVALID")
	if len(l.fake.Calls()) != 0 || l.vault.count() != 0 {
		t.Fatalf("invalid membership reached the network or the vault: %d %d", len(l.fake.Calls()), l.vault.count())
	}
	mapped := member("192.0.2.25")
	mapped.IP = netip.MustParseAddr("::ffff:192.0.2.25")
	added, err := l.conn.Add(ctx, mapped)
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if active := l.fake.Active(); len(active) != 1 || active[0].Value != "192.0.2.25" {
		t.Fatalf("mapped address must be reduced to IPv4 form: %+v", active)
	}
	orphan := waf.Member{IP: netip.MustParseAddr("192.0.2.25"), Claimed: true, RemoteRef: added.RemoteRef}
	removed, err := l.conn.Remove(ctx, orphan)
	want(t, removed, err, waf.Absent, waf.OwnerOurs, waf.EvidenceRemoval)
}

func TestDocumentationNeverCountsUnlicensedOrLocalRunsAsLive(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docs", "providers", "crowdsec.md"))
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

package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"wafcore/internal/enforce"
	"wafcore/internal/offence"
)

type world struct {
	t        *testing.T
	guard    *Guard
	engine   *enforce.Engine
	cache    *enforce.Cache
	evidence *MemoryEvidence
	now      time.Time
	serial   int
	log      *bytes.Buffer
	store    *flaky
}

type flaky struct {
	enforce.Store
	down bool
}

func (f *flaky) Observe(ctx context.Context, in enforce.Observation) (enforce.Outcome, error) {
	if f.down {
		return enforce.Outcome{}, errors.New("store is down")
	}
	return f.Store.Observe(ctx, in)
}

func build(t *testing.T, automation bool, targets []string, protected []netip.Prefix) *world {
	t.Helper()
	w := &world{t: t, now: time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC), cache: enforce.NewCache(), evidence: NewMemoryEvidence(), log: &bytes.Buffer{}}
	w.store = &flaky{Store: enforce.NewMemoryStore()}
	clock := func() time.Time { return w.now }
	w.engine = enforce.New(w.store, enforce.Config{Now: clock})
	g, err := New(Config{Tenant: "demo", Environment: "test", Engine: w.engine, Cache: w.cache, Evidence: w.evidence, Automation: automation, Targets: targets, Protected: protected, Now: clock, Log: w.log})
	if err != nil {
		t.Fatal(err)
	}
	w.guard = g
	return w
}

func (w *world) block(session, ip string) offence.Event {
	w.serial++
	return offence.Event{EventID: fmt.Sprintf("evt_%04d", w.serial), RequestID: fmt.Sprintf("req_%04d", w.serial), DecisionID: fmt.Sprintf("dec_%04d", w.serial), At: w.now,
		Host: "shop.example.com", Method: "GET", Route: "/search", Family: "xss", Severity: "HIGH", Session: session, IP: ip, IPVerified: ip != "",
		Mode: "enforce", Origin: "security", Action: "block", Applied: "block"}
}

func (w *world) repeat(count int, session, ip string) {
	w.t.Helper()
	for range count {
		w.now = w.now.Add(time.Second)
		if got := w.guard.Report(context.Background(), w.block(session, ip)); got != offence.Counted {
			w.t.Fatalf("eligible rejection was not counted: %s", got)
		}
	}
}

func (w *world) restricted(route, session, ip string) (string, bool) {
	_, kind, ok := w.guard.Restricted("shop.example.com", "GET", route, session, ip, w.now)
	return kind, ok
}

var sessionA, sessionB = strings.Repeat("a1", 32), strings.Repeat("b2", 32)

func TestFifthEligibleBlockRestrictsOnlyThatSessionAndRoute(t *testing.T) {
	w := build(t, false, nil, nil)
	w.repeat(4, sessionA, "203.0.113.7")
	if _, ok := w.restricted("/search", sessionA, ""); ok {
		t.Fatal("restriction started after four rejections")
	}
	w.repeat(1, sessionA, "203.0.113.7")
	kind, ok := w.restricted("/search", sessionA, "")
	if !ok || kind != "session" {
		t.Fatalf("session was not restricted after the fifth rejection: %q %v", kind, ok)
	}
	for name, probe := range map[string][3]string{"other route": {"/orders", sessionA, ""}, "other session": {"/search", sessionB, ""}, "same address, no session": {"/search", "", "203.0.113.7"}} {
		if _, hit := w.restricted(probe[0], probe[1], probe[2]); hit {
			t.Errorf("restriction was also enforced for %s", name)
		}
	}
	started := w.now
	w.now = started.Add(600*time.Second - time.Millisecond)
	if _, ok := w.restricted("/search", sessionA, ""); !ok {
		t.Fatal("restriction was lifted before its expiry")
	}
	w.now = started.Add(600 * time.Second)
	if _, ok := w.restricted("/search", sessionA, ""); ok {
		t.Fatal("restriction is still active at the expiry instant")
	}
	if !strings.Contains(w.log.String(), "local restriction started") || !strings.Contains(w.log.String(), "incident opened") || strings.Contains(w.log.String(), sessionA) {
		t.Fatalf("unexpected log: %s", w.log.String())
	}
}

func TestIneligibleEventsAreExplainedWithoutTouchingTheStore(t *testing.T) {
	w := build(t, false, nil, nil)
	w.store.down = true
	cases := map[string]func(*offence.Event){
		"ORIGIN_NOT_SECURITY":   func(e *offence.Event) { e.Origin = "validation" },
		"NOT_ENFORCED":          func(e *offence.Event) { e.Mode = "observe"; e.Action = "allow"; e.Applied = "allow" },
		"ACTION_NOT_BLOCK":      func(e *offence.Event) { e.Origin = "security"; e.Action = "allow"; e.Applied = "allow" },
		"NOT_APPLIED":           func(e *offence.Event) { e.Applied = "failed" },
		"ACTIVE_RESTRICTION":    func(e *offence.Event) { e.Origin = "active_restriction" },
		"SEVERITY_NOT_ELIGIBLE": func(e *offence.Event) { e.Severity = "MEDIUM" },
	}
	for want, mutate := range cases {
		event := w.block(sessionA, "203.0.113.7")
		mutate(&event)
		if got := w.guard.Report(context.Background(), event); got != want {
			t.Errorf("want %s, got %s", want, got)
		}
	}
	if got := w.guard.Report(context.Background(), w.block(sessionA, "203.0.113.7")); got != offence.StoreUnavailable {
		t.Fatalf("eligible rejection returned %q while the store was down", got)
	}
	var out bytes.Buffer
	w.guard.WriteMetrics(&out)
	for _, line := range []string{`waf_enforcement_events_total{result="origin_not_security"} 1`, `waf_enforcement_events_total{result="store_unavailable"} 1`, `waf_enforcement_store_errors_total 1`, `waf_enforcement_restrictions_created_total{kind="session"} 0`} {
		if !strings.Contains(out.String(), line+"\n") {
			t.Errorf("metric line is missing: %s\n%s", line, out.String())
		}
	}
}

func TestAddressRestrictionNeedsEveryTrustCondition(t *testing.T) {
	public := "203.0.113.7"
	mark := func(w *world, dedicated bool) {
		if err := w.evidence.Put(context.Background(), "demo", "test", Evidence{IP: public, Dedicated: dedicated, Note: "Verified by analyst", By: "operator", At: w.now, Until: w.now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name       string
		automation bool
		targets    []string
		protected  []netip.Prefix
		prepare    func(*world)
		ip         string
		want       bool
	}{
		{"all conditions", true, []string{"waf-a", "waf-b"}, DefaultProtected, func(w *world) { mark(w, true) }, public, true},
		{"automation off", false, []string{"waf-a"}, DefaultProtected, func(w *world) { mark(w, true) }, public, false},
		{"no targets", true, nil, DefaultProtected, func(w *world) { mark(w, true) }, public, false},
		{"no independent evidence", true, []string{"waf-a"}, DefaultProtected, func(*world) {}, public, false},
		{"address may be shared", true, []string{"waf-a"}, DefaultProtected, func(w *world) { mark(w, false) }, public, false},
		{"protected address", true, []string{"waf-a"}, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, func(w *world) { mark(w, true) }, public, false},
		{"private network address", true, []string{"waf-a"}, DefaultProtected, func(w *world) {
			w.evidence.Put(context.Background(), "demo", "test", Evidence{IP: "10.1.2.3", Dedicated: true, Note: "Verified by analyst", By: "operator", At: w.now, Until: w.now.Add(time.Hour)})
		}, "10.1.2.3", false},
		{"expired evidence", true, []string{"waf-a"}, DefaultProtected, func(w *world) {
			w.evidence.Put(context.Background(), "demo", "test", Evidence{IP: public, Dedicated: true, Note: "Verified by analyst", By: "operator", At: w.now.Add(-2 * time.Hour), Until: w.now.Add(time.Second)})
		}, public, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := build(t, c.automation, c.targets, c.protected)
			c.prepare(w)
			w.repeat(5, "", c.ip)
			kind, hit := w.restricted("/search", sessionB, c.ip)
			if hit != c.want || hit && kind != "ip" {
				t.Fatalf("address restriction want %v, got %v (%s)", c.want, hit, kind)
			}
			jobs, err := w.engine.Jobs(context.Background(), "demo", "test", 100)
			if err != nil {
				t.Fatal(err)
			}
			wantJobs := 0
			if c.want {
				wantJobs = len(c.targets)
			}
			if len(jobs) != wantJobs {
				t.Fatalf("job count %d, want %d", len(jobs), wantJobs)
			}
		})
	}
}

func admin(t *testing.T, w *world, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	w.guard.Admin().ServeHTTP(rec, req)
	out := map[string]any{}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("response is not JSON: %s", rec.Body.String())
		}
	}
	return rec.Code, out
}

func TestAdminListsRevokesAndKeepsRevokedEventsFromRetriggering(t *testing.T) {
	w := build(t, false, nil, nil)
	w.repeat(5, sessionA, "")
	status, list := admin(t, w, "GET", "/internal/v1/enforcement/restrictions", "")
	items, _ := list["items"].([]any)
	if status != 200 || len(items) != 1 {
		t.Fatalf("restriction list: %d %v", status, list)
	}
	first := items[0].(map[string]any)
	id := first["id"].(string)
	if first["kind"] != "session" || first["state"] != "active" || first["route"] != "/search" || first["subject"] != sessionA {
		t.Fatalf("unexpected restriction entry: %v", first)
	}
	for name, body := range map[string]string{"no reason": `{}`, "short reason": `{"reason":"x"}`, "unknown field": `{"reason":"False alarm","force":true}`} {
		if status, _ := admin(t, w, "POST", "/internal/v1/enforcement/restrictions/"+id+"/revoke", body); status != 400 {
			t.Errorf("%s revoke was accepted: %d", name, status)
		}
	}
	if status, out := admin(t, w, "POST", "/internal/v1/enforcement/restrictions/rst_missing/revoke", `{"reason":"False alarm"}`); status != 404 || out["code"] != "RESTRICTION_NOT_ACTIVE" {
		t.Fatalf("unknown restriction: %d %v", status, out)
	}
	status, revoked := admin(t, w, "POST", "/internal/v1/enforcement/restrictions/"+id+"/revoke", `{"reason":"False alarm, customer verified"}`)
	if status != 200 || revoked["state"] != "revoked" || revoked["reason"] != "False alarm, customer verified" {
		t.Fatalf("revoke: %d %v", status, revoked)
	}
	if _, hit := w.restricted("/search", sessionA, ""); hit {
		t.Fatal("reverted restriction is still enforced")
	}
	if status, _ := admin(t, w, "POST", "/internal/v1/enforcement/restrictions/"+id+"/revoke", `{"reason":"Second attempt"}`); status != 404 {
		t.Fatalf("second revoke: %d", status)
	}
	w.repeat(4, sessionA, "")
	if _, hit := w.restricted("/search", sessionA, ""); hit {
		t.Fatal("old rejections produced a new restriction after the revert")
	}
	w.repeat(1, sessionA, "")
	if _, hit := w.restricted("/search", sessionA, ""); !hit {
		t.Fatal("five new rejections after the revert did not produce a restriction")
	}
	status, counts := admin(t, w, "GET", "/internal/v1/enforcement/counts?host=shop.example.com&method=GET&route=/search&family=xss&severity=HIGH&session="+sessionA, "")
	if status != 200 || counts["session"].(float64) != 10 || counts["ip"].(float64) != 0 {
		t.Fatalf("counter read: %d %v", status, counts)
	}
	if status, _ := admin(t, w, "GET", "/internal/v1/enforcement/counts?host=shop.example.com", ""); status != 400 {
		t.Fatalf("counter was read with an incomplete scope: %d", status)
	}
	if status, jobs := admin(t, w, "GET", "/internal/v1/enforcement/jobs", ""); status != 200 || len(jobs["items"].([]any)) != 0 {
		t.Fatalf("job list: %d %v", status, jobs)
	}
}

func TestEvidenceIsTimeLimitedAndValidated(t *testing.T) {
	w := build(t, true, []string{"waf-a"}, DefaultProtected)
	bad := map[string]string{
		"not an address": `{"ip":"example","dedicated":true,"ttl_seconds":600,"note":"Verified by analyst"}`,
		"short duration": `{"ip":"203.0.113.7","dedicated":true,"ttl_seconds":5,"note":"Verified by analyst"}`,
		"long duration":  `{"ip":"203.0.113.7","dedicated":true,"ttl_seconds":9999999,"note":"Verified by analyst"}`,
		"no note":        `{"ip":"203.0.113.7","dedicated":true,"ttl_seconds":600}`,
		"line break":     `{"ip":"203.0.113.7","dedicated":true,"ttl_seconds":600,"note":"a\nb\nc\nd"}`,
		"network range":  `{"ip":"203.0.113.0/24","dedicated":true,"ttl_seconds":600,"note":"Verified by analyst"}`,
		"extra field":    `{"ip":"203.0.113.7","dedicated":true,"ttl_seconds":600,"note":"Verified by analyst","by":"forged"}`,
	}
	for name, body := range bad {
		if status, _ := admin(t, w, "PUT", "/internal/v1/enforcement/evidence", body); status != 400 {
			t.Errorf("%s was accepted: %d", name, status)
		}
	}
	req := httptest.NewRequest("PUT", "/internal/v1/enforcement/evidence", strings.NewReader(`{"ip":"203.0.113.7","dedicated":true,"ttl_seconds":600,"note":"Verified by analyst"}`))
	rec := httptest.NewRecorder()
	w.guard.Admin().ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("anonymous call recorded evidence: %d %s", rec.Code, rec.Body.String())
	}
	if err := w.evidence.Put(context.Background(), "demo", "test", Evidence{IP: "203.0.113.7", Dedicated: true, Note: "Verified by analyst", By: "operator", At: w.now, Until: w.now.Add(10 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	status, list := admin(t, w, "GET", "/internal/v1/enforcement/evidence", "")
	if status != 200 || len(list["items"].([]any)) != 1 {
		t.Fatalf("evidence list: %d %v", status, list)
	}
	w.now = w.now.Add(10 * time.Minute)
	if _, list := admin(t, w, "GET", "/internal/v1/enforcement/evidence", ""); len(list["items"].([]any)) != 0 {
		t.Fatal("expired evidence was listed")
	}
	if status, _ := admin(t, w, "DELETE", "/internal/v1/enforcement/evidence/203.0.113.7", ""); status != 204 {
		t.Fatalf("evidence delete: %d", status)
	}
}

func TestParseProtected(t *testing.T) {
	if list, err := ParseProtected(""); err != nil || len(list) != len(DefaultProtected) {
		t.Fatalf("default list: %v %v", list, err)
	}
	if list, err := ParseProtected("none"); err != nil || len(list) != 0 {
		t.Fatalf("empty list: %v %v", list, err)
	}
	list, err := ParseProtected("default, 198.51.100.0/24, 2001:db8::1")
	if err != nil || len(list) != len(DefaultProtected)+2 || list[len(list)-1].Bits() != 128 {
		t.Fatalf("mixed list: %v %v", list, err)
	}
	for _, bad := range []string{"example", "198.51.100.0/40", "1.2.3"} {
		if _, err := ParseProtected(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestNewRequiresScopeEngineAndStores(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("incomplete configuration was accepted")
	}
}

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/events"
	"wafcore/internal/control/fleet"
	"wafcore/internal/control/manage"
	"wafcore/internal/control/org"
	"wafcore/internal/control/policies"
	ledger "wafcore/internal/control/usage"
)

func TestUsageLimitsDefaultToThePackageDefaults(t *testing.T) {
	limits, err := loadUsageLimits(environment(nil))
	if err != nil || limits != ledger.DefaultLimits() || limits.RequestsPerMinute < 1 || limits.InFlight < 1 || limits.StoredRows < 1 {
		t.Fatalf("defaults: %+v %v", limits, err)
	}
}

func TestUsageLimitsAreReadFromTheEnvironment(t *testing.T) {
	limits, err := loadUsageLimits(environment(map[string]string{
		"CONTROL_USAGE_REQUESTS_PER_MINUTE": "1200", "CONTROL_USAGE_IN_FLIGHT": "3", "CONTROL_USAGE_STORED_ROWS": "250000",
	}))
	if err != nil || limits != (ledger.Limits{RequestsPerMinute: 1200, InFlight: 3, StoredRows: 250000}) {
		t.Fatalf("overrides: %+v %v", limits, err)
	}
	one, err := loadUsageLimits(environment(map[string]string{"CONTROL_USAGE_IN_FLIGHT": " 16 "}))
	want := ledger.DefaultLimits()
	want.InFlight = 16
	if err != nil || one != want {
		t.Fatalf("a single override keeps the other defaults: %+v %v", one, err)
	}
}

func TestUsageLimitsAreValidated(t *testing.T) {
	for name, values := range map[string]map[string]string{
		"CONTROL_USAGE_REQUESTS_PER_MINUTE": {"a": "many", "b": "0", "c": "-5", "d": "1000001", "e": "12.5"},
		"CONTROL_USAGE_IN_FLIGHT":           {"a": "x", "b": "0", "c": "1025"},
		"CONTROL_USAGE_STORED_ROWS":         {"a": "none", "b": "999", "c": "10000000001", "d": "-1"},
	} {
		for _, value := range values {
			_, err := loadUsageLimits(environment(map[string]string{name: value}))
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("%s=%q was accepted or the refusal does not name the setting: %v", name, value, err)
			}
		}
	}
	for name, value := range map[string]string{"CONTROL_USAGE_REQUESTS_PER_MINUTE": "1000000", "CONTROL_USAGE_IN_FLIGHT": "1024", "CONTROL_USAGE_STORED_ROWS": "1000"} {
		if _, err := loadUsageLimits(environment(map[string]string{name: value})); err != nil {
			t.Fatalf("%s=%s is inside the bounds: %v", name, value, err)
		}
	}
}

func TestUsageSettleDefaultsAndIsValidated(t *testing.T) {
	settle, err := loadUsageSettle(environment(nil))
	if err != nil || settle != ledger.DefaultSettle {
		t.Fatalf("default settle time: %s %v", settle, err)
	}
	if ledger.DefaultSettle != 3*time.Minute {
		t.Fatalf("the package default changed: %s", ledger.DefaultSettle)
	}
	for text, want := range map[string]time.Duration{"3s": 3 * time.Second, " 45s ": 45 * time.Second, "1s": time.Second, "30m": 30 * time.Minute, "1m30s": 90 * time.Second} {
		got, err := loadUsageSettle(environment(map[string]string{"CONTROL_USAGE_SETTLE": text}))
		if err != nil || got != want {
			t.Fatalf("CONTROL_USAGE_SETTLE=%q: %s %v, expected %s", text, got, err, want)
		}
	}
	for _, text := range []string{"soon", "3", "0s", "999ms", "-5s", "30m1s", "2h"} {
		_, err := loadUsageSettle(environment(map[string]string{"CONTROL_USAGE_SETTLE": text}))
		if err == nil || !strings.Contains(err.Error(), "CONTROL_USAGE_SETTLE") {
			t.Fatalf("CONTROL_USAGE_SETTLE=%q was accepted or the refusal does not name the setting: %v", text, err)
		}
	}
}

func TestUsageRoutesMountBesideTheExistingRoutes(t *testing.T) {
	app := &core.App{Now: time.Now}
	var out bytes.Buffer
	reviews, err := newReview(app, aiConfig{workers: 2}, &out)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := loadUsageLimits(environment(nil))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := newUsage(app, limits, 3*time.Second, &out, nil)
	if err != nil {
		t.Fatalf("usage service could not be built: %v", err)
	}
	mux, agentMux := http.NewServeMux(), http.NewServeMux()
	org.Register(mux, app)
	fleet.Register(mux, agentMux, app, fleet.Deps{})
	events.Register(mux, agentMux, app)
	policies.Register(mux, agentMux, app, policies.Deps{Canary: 1, Assist: reviews})
	manage.Register(mux, agentMux, app, manage.Deps{})
	reviews.Register(mux, agentMux, app)
	svc.Register(mux, agentMux, app)
	const orgID = "0a000000-0000-4000-8000-00000000000a"
	for _, path := range []string{"/usage/summary", "/usage/routes", "/usage/gaps", "/usage/retention", "/traffic/summary", "/traffic/series", "/traffic/reasons", "/traffic/latency", "/events/summary"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+orgID+path, nil))
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "SESSION_REQUIRED") {
			t.Fatalf("GET %s without a session: %d %s", path, rec.Code, rec.Body)
		}
	}
	for method, path := range map[string]string{http.MethodPost: "/usage/reconcile", http.MethodPut: "/usage/retention"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, "/api/v1/orgs/"+orgID+path, strings.NewReader("{}")))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without a session: %d %s", method, path, rec.Code, rec.Body)
		}
	}
	rec := httptest.NewRecorder()
	agentMux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/agent/v1/usage", strings.NewReader(`{"minutes":[]}`)))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "AGENT_CERTIFICATE_REQUIRED") {
		t.Fatalf("intake without an agent certificate: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/agent/v1/usage", strings.NewReader(`{"minutes":[]}`)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("the intake route is reachable on the public listener: %d", rec.Code)
	}
}

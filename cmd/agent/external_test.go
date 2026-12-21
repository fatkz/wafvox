package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wafcore/internal/decisionapi"
	"wafcore/internal/engine"
	"wafcore/internal/waf"
	"wafcore/internal/waf/tasks"
)

type lookupStore struct {
	tasks.Store
	space   tasks.Space
	details map[string]tasks.Detail
}

func (s *lookupStore) Action(_ context.Context, space tasks.Space, id string, _ time.Time) (tasks.Detail, bool, error) {
	if space != s.space {
		return tasks.Detail{}, false, nil
	}
	found, ok := s.details[id]
	return found, ok, nil
}

func lookupService(t *testing.T, details ...tasks.Detail) http.Handler {
	t.Helper()
	store := &lookupStore{space: tasks.Space{Tenant: "demo", Environment: "test"}, details: map[string]tasks.Detail{}}
	for _, detail := range details {
		store.details[detail.ActionID] = detail
	}
	queue, err := tasks.New(tasks.Config{Store: store, Now: time.Now, Resolve: func(context.Context, string, string, string, int) (waf.Connector, error) {
		return nil, errors.New("no connector in this test")
	}})
	if err != nil {
		t.Fatal(err)
	}
	scope := decisionapi.Scope{Tenant: "demo", Environment: "test"}
	service, err := decisionapi.New(decisionapi.Config{
		Scope: scope, Snapshot: func() *engine.Snapshot { return nil }, Store: decisionapi.NewMemoryStore(nil),
		Managers: []string{"operator"}, Rate: 1000, External: &external{scope: scope, tasks: queue, now: time.Now, log: io.Discard},
	})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func lookupAction(t *testing.T, service http.Handler, id string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/actions/"+id, nil)
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: "operator"}}}}}
	rec := httptest.NewRecorder()
	service.ServeHTTP(rec, req)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not JSON: %s", rec.Body.Bytes())
	}
	return rec.Code, body
}

var lookupAllowed = map[string]bool{
	"action_id": true, "provider": true, "parent_id": true, "connector_id": true, "connector_version": true, "scope_digest": true, "verification_level": true,
	"reason_code": true, "route_id": true, "state": true, "expires_at": true, "checked_at": true, "error_code": true, "remote_ref": true,
}

func lookupShape(t *testing.T, body map[string]any) {
	t.Helper()
	for name := range body {
		if !lookupAllowed[name] {
			t.Fatalf("field %q is not part of the contract: %v", name, body)
		}
	}
	for _, name := range []string{"action_id", "provider", "route_id", "state", "expires_at"} {
		if text, _ := body[name].(string); text == "" {
			t.Fatalf("required field %q is missing: %v", name, body)
		}
	}
	if _, err := time.Parse(time.RFC3339Nano, body["expires_at"].(string)); err != nil {
		t.Fatalf("expires_at is not a date-time: %v", body["expires_at"])
	}
}

func TestConfirmedProviderActionCarriesCheckTimeAndLevel(t *testing.T) {
	checked := time.Date(2026, 12, 16, 13, 22, 4, 0, time.UTC)
	expires := time.Date(2026, 12, 16, 13, 32, 0, 0, time.UTC)
	service := lookupService(t, tasks.Detail{
		Action: tasks.Action{
			ActionID: "act_01KCA0010099", Provider: "cloudflare", ParentID: "rst_01KCA0010001", ConnectorID: "cf_demo_search", ConnectorVersion: 1,
			ScopeDigest: strings.Repeat("ab", 32), VerificationLevel: "membership_checked", ReasonCode: "REPEATED_ATTACKS", RouteID: "search-v1",
			State: "confirmed", ExpiresAt: expires, CheckedAt: &checked, RemoteRef: "list-item-77",
		},
		Tenant: "demo", Environment: "test", IP: "198.51.100.7", Account: "account-private", Mode: "live", RevokeReason: "never shown", Attempts: 3,
	})
	status, body := lookupAction(t, service, "act_01KCA0010099")
	if status != http.StatusOK {
		t.Fatalf("status %d: %v", status, body)
	}
	lookupShape(t, body)
	if body["state"] != "confirmed" || body["provider"] != "cloudflare" || body["connector_id"] != "cf_demo_search" || body["connector_version"] != float64(1) || body["route_id"] != "search-v1" {
		t.Fatalf("confirmed action: %v", body)
	}
	if body["verification_level"] != "membership_checked" || body["checked_at"] != "2026-12-16T13:22:04Z" || body["expires_at"] != "2026-12-16T13:32:00Z" {
		t.Fatalf("a confirmed action must carry its check time and level: %v", body)
	}
	if body["parent_id"] != "rst_01KCA0010001" || body["scope_digest"] != strings.Repeat("ab", 32) || body["remote_ref"] != "list-item-77" || body["reason_code"] != "REPEATED_ATTACKS" {
		t.Fatalf("mapped fields: %v", body)
	}
	if _, present := body["error_code"]; present {
		t.Fatalf("a confirmed action carries an error code: %v", body)
	}
}

func TestFailedProviderActionCarriesItsErrorCode(t *testing.T) {
	service := lookupService(t, tasks.Detail{
		Action: tasks.Action{
			ActionID: "act_01KCA0010100", Provider: "aws_waf", ConnectorID: "aws_demo", ConnectorVersion: 2, VerificationLevel: "none",
			RouteID: "search-v1", State: "failed", ExpiresAt: time.Date(2026, 12, 16, 13, 32, 0, 0, time.UTC), ErrorCode: "PROVIDER_REJECTED",
		},
		Tenant: "demo", Environment: "test",
	})
	status, body := lookupAction(t, service, "act_01KCA0010100")
	if status != http.StatusOK {
		t.Fatalf("status %d: %v", status, body)
	}
	lookupShape(t, body)
	if body["state"] != "failed" || body["error_code"] != "PROVIDER_REJECTED" || body["provider"] != "aws_waf" || body["verification_level"] != "none" {
		t.Fatalf("a failed action must carry its error code: %v", body)
	}
	if _, present := body["checked_at"]; present {
		t.Fatalf("an action that was never checked carries a check time: %v", body)
	}
}

func TestUnknownProviderActionIsReportedAsNotFound(t *testing.T) {
	service := lookupService(t)
	status, body := lookupAction(t, service, "act_01KCA0010101")
	if status != http.StatusNotFound || body["code"] != "ACTION_UNKNOWN" {
		t.Fatalf("unknown action: %d %v", status, body)
	}
}

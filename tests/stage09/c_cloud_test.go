package stage09

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"wafcore/tests/kit"
)

type preview struct {
	Local struct {
		Applicable bool     `json:"applicable"`
		Issues     []string `json:"issues"`
	} `json:"local"`
	Targets []struct {
		ConnectorID string   `json:"connector_id"`
		Provider    string   `json:"provider"`
		Mode        string   `json:"mode"`
		Applicable  bool     `json:"applicable"`
		Issues      []string `json:"issues"`
		Steps       []step   `json:"steps"`
		Rollback    []step   `json:"rollback"`
	} `json:"targets"`
}

type step struct {
	Operation string            `json:"operation"`
	Method    string            `json:"method"`
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers"`
	Body      json.RawMessage   `json:"body"`
	Note      string            `json:"note"`
}

func previewFor(t *testing.T, ip string, ttl int, connectors ...string) preview {
	t.Helper()
	refs := []kit.WafRef{}
	for _, id := range connectors {
		refs = append(refs, kit.WafRef{ID: id, Version: 1})
	}
	result, code := kit.WafCommand(t, "restriction.preview", map[string]any{"address": ip, "scope": kit.WafScope(), "route_id": "search-v1", "reason_code": "MANUAL_OPERATOR", "ttl_seconds": ttl, "connectors": refs})
	if code != "" {
		t.Fatalf("preview failed: %s", code)
	}
	var out preview
	if err := json.Unmarshal(result, &out); err != nil {
		t.Fatalf("preview is not valid JSON: %v %s", err, result)
	}
	return out
}

func secrets(t *testing.T, provider string) []string {
	t.Helper()
	out := []string{}
	for key, value := range kit.SimManifest(t)[provider].Settings {
		if strings.HasSuffix(key, "_ref") {
			out = append(out, value)
		}
	}
	return out
}

func cycle(t *testing.T, provider string, refresh bool) {
	t.Helper()
	fresh(t, provider)
	id := connector(provider)
	cycleWith(t, provider, id, kit.WafConfig(t, id, provider, "live"), refresh)
}

func cycleWith(t *testing.T, provider, id string, config map[string]any, refresh bool) {
	t.Helper()
	entry := kit.SimManifest(t)[provider]
	if _, code := kit.WafCommand(t, "connector.put", map[string]any{"config": config, "automation": map[string]any{"enabled": false}}); code != "" {
		t.Fatalf("connector was not stored: %s", code)
	}
	result, code := kit.WafCommand(t, "connector.test", map[string]any{"config": config})
	var out report
	if code == "" {
		if err := json.Unmarshal(result, &out); err != nil {
			t.Fatalf("test report is not valid JSON: %v %s", err, result)
		}
	}
	if code != "" || !out.Report.Reachable || !out.Report.Authorized || len(out.Report.Missing) != 0 {
		t.Fatalf("connection test failed: %q %+v", code, out.Report)
	}
	if out.Report.ScopeOK != entry.RouteScope || out.Report.Capabilities.RouteScope != entry.RouteScope {
		t.Fatalf("route scope proof is %v, the provider profile says %v: %+v", out.Report.ScopeOK, entry.RouteScope, out.Report)
	}
	if !entry.RouteScope && len(out.Report.ScopeIssues) == 0 && len(out.Report.Capabilities.Limits) == 0 {
		t.Fatalf("an unprovable route scope is not explained: %+v", out.Report)
	}
	if state := kit.SimState(t, provider); state.Writes != 0 {
		t.Fatalf("connection test wrote to the provider %d times", state.Writes)
	}
	ip := address()
	seen := previewFor(t, ip, 1200, id)
	if len(seen.Targets) != 1 || !seen.Targets[0].Applicable || len(seen.Targets[0].Steps) == 0 || len(seen.Targets[0].Rollback) == 0 {
		t.Fatalf("preview has no request and rollback plan: %+v", seen)
	}
	for _, planned := range append(seen.Targets[0].Steps, seen.Targets[0].Rollback...) {
		if planned.Method == "" || planned.Operation == "" {
			t.Fatalf("preview step is incomplete: %+v", planned)
		}
		for name, value := range planned.Headers {
			lower := strings.ToLower(name)
			if strings.Contains(lower, "idempotency") {
				continue
			}
			if (lower == "authorization" || lower == "cookie" || lower == "fastly-key" || strings.Contains(lower, "api-key") || strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "signature")) && !strings.Contains(value, "[REDACTED]") {
				t.Fatalf("preview shows a credential header in clear: %s", name)
			}
		}
	}
	if state := kit.SimState(t, provider); state.Writes != 0 || len(kit.SimMembers(t, provider, ip)) != 0 {
		t.Fatalf("preview reached the provider: %+v", state)
	}
	restriction, applied := kit.WafApply(t, ip, 20*time.Minute, id)
	action := single(t, applied)
	deadline := time.Now().Add(60 * time.Second)
	for {
		current := kit.WafAction1(t, action)
		if current.State == "confirmed" {
			break
		}
		if current.State == "failed" || time.Now().After(deadline) {
			t.Fatalf("membership was not confirmed: %+v", current)
		}
		if refresh {
			kit.SimTry(t, provider, "refresh", nil)
		}
		time.Sleep(200 * time.Millisecond)
	}
	done := kit.WafAction1(t, action)
	if done.VerificationLevel != entry.Evidence || done.CheckedAt == nil || done.Provider != provider {
		t.Fatalf("confirmed without %s evidence: %+v", entry.Evidence, done)
	}
	if len(kit.SimMembers(t, provider, ip)) < 1 {
		t.Fatalf("the provider does not hold the address after confirmation: %+v", kit.SimState(t, provider))
	}
	for _, member := range kit.SimMembers(t, provider, ip) {
		if member.Owner == "foreign" {
			t.Fatalf("own entry is reported as foreign: %+v", member)
		}
	}
	if code := kit.WafRevoke(t, restriction, "Operator ended the restriction"); code != "" {
		t.Fatalf("revoke failed: %s", code)
	}
	deadline = time.Now().Add(60 * time.Second)
	for {
		current := kit.WafAction1(t, action)
		if current.State == "revoked" && current.VerificationLevel == "removal_checked" && len(kit.SimMembers(t, provider, ip)) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("removal was not verified: %+v, provider state %+v", current, kit.SimState(t, provider))
		}
		if refresh {
			kit.SimTry(t, provider, "refresh", nil)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if stats := kit.WafStatus(t); stats.OverdueRemovals != 0 {
		t.Fatalf("a finished cycle left overdue removals: %+v", stats)
	}
}

func refused(t *testing.T, provider string, status int) {
	t.Helper()
	fresh(t, provider)
	id := connect(t, provider, "live", nil)
	kit.SimKnob(t, provider, "fail", map[string]int{"status": status, "count": 50})
	ip := address()
	_, applied := kit.WafApply(t, ip, 20*time.Minute, id)
	action := single(t, applied)
	done := kit.WafAwait(t, action, "a final refusal", 40*time.Second, func(a kit.WafAction) bool { return a.State == "failed" })
	if done.ErrorCode == "" || done.Owned {
		t.Fatalf("refused write has no error code or claims ownership: %+v", done)
	}
	calls := kit.SimState(t, provider).Calls
	time.Sleep(3 * time.Second)
	if later := kit.SimState(t, provider).Calls; later > calls+2 {
		t.Fatalf("the refused write keeps hitting the provider: %d -> %d calls", calls, later)
	}
	if len(kit.SimMembers(t, provider, ip)) != 0 {
		t.Fatalf("a refused write left an entry behind")
	}
}

func drifted(t *testing.T, provider string) {
	t.Helper()
	fresh(t, provider)
	id := connect(t, provider, "live", nil)
	kit.SimKnob(t, provider, "scope", map[string]string{"host": "lab.example.com", "method": "GET", "path": "/"})
	out, code := probe(t, id, provider, "live")
	if code != "" || out.Report.ScopeOK || len(out.Report.ScopeIssues) == 0 {
		t.Fatalf("a rule that no longer matches the route passed the scope check: %q %+v", code, out.Report)
	}
	time.Sleep(1500 * time.Millisecond)
	ip := address()
	_, applied := kit.WafApply(t, ip, 20*time.Minute, id)
	action := single(t, applied)
	done := kit.WafAwait(t, action, "a scope refusal", 40*time.Second, func(a kit.WafAction) bool { return a.State == "failed" })
	if done.ErrorCode != "SCOPE_NOT_PROVEN" {
		t.Fatalf("add was not refused for an unproven scope: %+v", done)
	}
	if state := kit.SimState(t, provider); state.Writes != 0 || len(kit.SimMembers(t, provider, ip)) != 0 {
		t.Fatalf("the effect was widened beyond the route: %+v", state)
	}
}

func TestCloudProvidersCompleteTheFullCycle(t *testing.T) {
	for _, provider := range []string{"google_cloud_armor", "azure_front_door", "fastly_edge_acl", "akamai_client_lists", "oci_waf", "tencent_edgeone"} {
		t.Run(provider, func(t *testing.T) { cycle(t, provider, false) })
	}
}

func TestCloudProvidersStopOnQuotaOrRejectedWrites(t *testing.T) {
	for _, provider := range []string{"google_cloud_armor", "azure_front_door", "fastly_edge_acl", "akamai_client_lists", "oci_waf", "tencent_edgeone"} {
		t.Run(provider, func(t *testing.T) { refused(t, provider, 400) })
	}
}

func TestCloudProvidersRefuseToWidenAnUnprovenScope(t *testing.T) {
	for _, provider := range []string{"google_cloud_armor", "azure_front_door", "fastly_edge_acl", "akamai_client_lists", "oci_waf", "tencent_edgeone"} {
		t.Run(provider, func(t *testing.T) { drifted(t, provider) })
	}
}

func TestCloudProvidersPauseOnLostAuthorisationWithoutARetryStorm(t *testing.T) {
	for _, provider := range []string{"google_cloud_armor", "azure_front_door", "fastly_edge_acl", "akamai_client_lists", "oci_waf", "tencent_edgeone"} {
		t.Run(provider, func(t *testing.T) {
			fresh(t, provider)
			id := connect(t, provider, "live", nil)
			kit.SimKnob(t, provider, "revoke", nil)
			time.Sleep(1500 * time.Millisecond)
			_, applied := kit.WafApply(t, address(), 20*time.Minute, id)
			action := single(t, applied)
			deadline := time.Now().Add(40 * time.Second)
			for {
				stats := kit.WafStatus(t)
				paused := false
				for _, item := range stats.PausedConnectors {
					paused = paused || item == id
				}
				if found, ok := alert(stats, "CONNECTOR_AUTH_FAILED"); paused && ok && found.Open && found.ConnectorID == id {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("lost authorisation did not pause the connector with an alert: %+v", stats)
				}
				time.Sleep(200 * time.Millisecond)
			}
			calls := kit.SimState(t, provider).Calls
			time.Sleep(4 * time.Second)
			if later := kit.SimState(t, provider).Calls; later > calls+2 {
				t.Fatalf("authorisation failure caused a retry storm: %d -> %d calls", calls, later)
			}
			if stuck := kit.WafAction1(t, action); stuck.State == "confirmed" || stuck.Owned {
				t.Fatalf("action succeeded without authorisation: %+v", stuck)
			}
		})
	}
}

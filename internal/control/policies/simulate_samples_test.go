package policies_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func TestTryRequestNeverReachesTheOrigin(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	var hits atomic.Int64
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	defer origin.Close()
	ctx := context.Background()
	err := h.app.Tx(ctx, k.tenant.OrgID, k.tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE waf.sites SET origin_url = $1 WHERE id = $2", origin.URL, k.site.SiteID)
		return err
	})
	if err != nil {
		t.Fatalf("could not point the site at the test origin: %v", err)
	}
	k.seed()
	k.activated()
	request := map[string]any{
		"method": "POST", "path": "/search", "query": []map[string]string{{"name": "q", "value": "<b>x</b>"}},
		"headers": map[string]string{"X-Forwarded-Host": "internal.example"}, "body": map[string]any{"note": "hello"},
	}
	results := k.simulate("both", request)
	if results[0].Draft == nil || results[0].Active == nil {
		t.Fatalf("both decisions expected: %+v", results[0])
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("a tried request reached the origin %d times", got)
	}
}

type trySampleView struct {
	ID         string `json:"id"`
	RouteID    string `json:"route_id"`
	At         string `json:"at"`
	Redactions int    `json:"redactions"`
	Truncated  bool   `json:"truncated"`
	Field      struct {
		Name     string `json:"name"`
		Location string `json:"location"`
	} `json:"field"`
	Request map[string]any `json:"request"`
}

func (k *kit) trySamples(client *coretest.Client, query string) []trySampleView {
	k.h.t.Helper()
	var out struct {
		Items []trySampleView `json:"items"`
	}
	expect(k.h.t, client.Do("GET", k.base+"/simulate/samples"+query, nil), 200, "", "recent samples").JSON(k.h.t, &out)
	return out.Items
}

func TestRecentSamplesAreReturnedAsSimulationRequests(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	k.put(searchRoute(t, 100))
	agent := k.agent()
	older := impactQuerySample("rev-1", "garden hose", nil)
	skipped := impactQuerySample("rev-1", "lamp", func(sample *aisample.Sample) {
		sample.Outline.Params = append(sample.Outline.Params, aisample.Shape{Name: "page", Location: "query", Type: "integer", Length: 1})
	})
	masked := impactQuerySample("rev-1", "call ***", func(sample *aisample.Sample) { sample.Redactions = 1 })
	impactSamples(k, agent, older, skipped, masked)
	sibling := k.sibling("test")
	impactSamples(sibling, sibling.agent(), impactQuerySample("rev-1", "sibling only", nil))
	other := h.tenant("test")
	impactSamples(other, other.agent(), impactQuerySample("rev-1", "foreign tenant", nil))

	items := k.trySamples(k.owner, "")
	if len(items) != 2 || items[0].ID != masked.ID || items[1].ID != older.ID {
		t.Fatalf("expected the two rebuildable samples of this site, newest first: %+v", items)
	}
	if items[0].Redactions != 1 || items[0].RouteID != "search-v1" || items[0].Field.Name != "q" || items[0].Field.Location != "query" || items[0].At == "" {
		t.Fatalf("sample metadata: %+v", items[0])
	}
	for _, item := range items {
		raw, err := json.Marshal(item.Request)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ToLower(string(raw))
		if strings.Contains(text, "sibling only") || strings.Contains(text, "foreign tenant") {
			t.Fatalf("samples of another site or organization leaked: %s", text)
		}
	}
	results := k.simulate("draft", items[1].Request)
	if results[0].Draft == nil || results[0].Draft.RouteID != "search-v1" || results[0].Draft.Action != "allow" {
		t.Fatalf("a returned sample should simulate against its route: %+v", results[0].Draft)
	}
	if limited := k.trySamples(k.owner, "?limit=1"); len(limited) != 1 || limited[0].ID != masked.ID {
		t.Fatalf("limit should keep the newest sample: %+v", limited)
	}
	for _, bad := range []string{"?limit=0", "?limit=x", "?limit=-3"} {
		expect(t, k.owner.Do("GET", k.base+"/simulate/samples"+bad, nil), 400, "LIMIT_INVALID", "limit "+bad)
	}
	if items := sibling.trySamples(sibling.owner, ""); len(items) != 1 {
		t.Fatalf("sibling site should see only its own sample: %+v", items)
	}
	expect(t, other.owner.Do("GET", other.org+"/sites/"+k.site.SiteID+"/policy/simulate/samples", nil), 404, "SITE_UNKNOWN", "another organization's site")
	expect(t, other.owner.Do("GET", k.base+"/simulate/samples", nil), 404, "ORGANIZATION_UNKNOWN", "another organization's path")
	for _, role := range core.Roles {
		client, _ := k.member(role)
		got := client.Do("GET", k.base+"/simulate/samples", nil)
		if core.Allowed(role, core.AuditRead) {
			if got.Status != 200 {
				t.Fatalf("role %s should read recent samples: %d %s", role, got.Status, got.Body)
			}
			continue
		}
		if got.Status != 403 || got.Code() != "PERMISSION_DENIED" || strings.Contains(string(got.Body), "garden") {
			t.Fatalf("role %s without audit.read should not read recent samples: %d %s", role, got.Status, got.Body)
		}
	}
	if count := h.count(k.tenant, "policy_tests"); count != 0 {
		t.Fatalf("reading and simulating samples must not store anything: %d tests", count)
	}
}

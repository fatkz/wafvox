package events

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

type side struct {
	tenant coretest.Tenant
	site   coretest.Site
	agent  core.AgentIdentity
	client *coretest.Client
	action string
	count  int
}

func newSide(t *testing.T, app *core.App, h http.Handler, hostname, action string, count int) *side {
	t.Helper()
	s := &side{tenant: coretest.NewTenant(t, app), action: action, count: count}
	s.site = coretest.NewSite(t, app, s.tenant, hostname)
	s.agent = coretest.NewAgent(t, app, s.tenant, s.site)
	s.client = coretest.Login(t, app, h, s.tenant.UserID)
	batch := make([]map[string]any, 0, count)
	for i := range count {
		batch = append(batch, with(sample(requestID(i), app.Now()), "action", action, "would_action", action))
	}
	mustIngest(t, h, s.agent, batch...)
	return s
}

func TestTenantsWithIdenticalDataStayIsolated(t *testing.T) {
	app, clock, h := setup(t, 0)
	hostname := coretest.Unique("shared") + ".example"
	a := newSide(t, app, h, hostname, "allow", 6)
	b := newSide(t, app, h, hostname, "block", 4)
	pairs := [][2]*side{{a, b}, {b, a}}

	queries := []string{
		"", "route_id=" + sharedRoute, "client_address=" + sharedClient, "subject_ref=" + sharedSubject, "session_ref=" + sharedSession, "origin=policy",
		"route_id=" + sharedRoute + "&client_address=" + sharedClient + "&subject_ref=" + sharedSubject,
		"from=" + app.Now().Add(-time.Hour).Format(time.RFC3339) + "&to=" + app.Now().Add(time.Hour).Format(time.RFC3339),
	}
	for _, pair := range pairs {
		own, other := pair[0], pair[1]
		for _, query := range queries {
			for _, extra := range []string{"", "&action=" + own.action, "&site=" + own.site.SiteID, "&environment=" + own.site.EnvironmentID} {
				p := list(t, own.client, own.tenant.OrgID, query+extra)
				if len(p.Items) != own.count {
					t.Fatalf("filter %q expected %d rows, got %d", query+extra, own.count, len(p.Items))
				}
				for _, item := range p.Items {
					if item.AgentID != own.agent.AgentID || item.SiteID != own.site.SiteID || item.Action != own.action {
						t.Fatalf("another tenant's row appeared in filter %q: %+v", query+extra, item)
					}
				}
			}
			for _, extra := range []string{"&action=" + other.action, "&site=" + other.site.SiteID, "&environment=" + other.site.EnvironmentID} {
				if p := list(t, own.client, own.tenant.OrgID, query+extra); len(p.Items) != 0 {
					t.Fatalf("filter %q returned %d rows belonging to another tenant", query+extra, len(p.Items))
				}
			}
		}
		foreign := list(t, other.client, other.tenant.OrgID, "limit=1").Items[0].ID
		if p := list(t, own.client, own.tenant.OrgID, "before="+jsonNumber(foreign)); len(p.Items) != 0 || p.NextBefore != nil {
			t.Fatalf("another tenant's cursor returned rows: %+v", p)
		}
		if got := own.client.Do("GET", "/api/v1/orgs/"+other.tenant.OrgID+"/events", nil); got.Status != 404 || got.Code() != "ORGANIZATION_UNKNOWN" {
			t.Fatalf("another organization's event list: %d %s", got.Status, got.Body)
		}
	}

	for _, pair := range pairs {
		own, other := pair[0], pair[1]
		created, file := export(t, own.client, app, own.tenant.OrgID, "csv", "")
		records, err := csv.NewReader(bytes.NewReader(file.Body)).ReadAll()
		if err != nil || created.RowCount != own.count || len(records) != own.count+1 {
			t.Fatalf("CSV export: %v rows=%d records=%d", err, created.RowCount, len(records))
		}
		for _, record := range records[1:] {
			if record[5] != own.agent.AgentID || record[11] != own.action {
				t.Fatalf("CSV contains another tenant's row: %v", record)
			}
		}
		if bytes.Contains(file.Body, []byte(other.agent.AgentID)) || bytes.Contains(file.Body, []byte(other.tenant.OrgID)) {
			t.Fatal("CSV contains another tenant's ID")
		}
		created, file = export(t, own.client, app, own.tenant.OrgID, "ndjson", "")
		lines := strings.Split(strings.TrimSuffix(string(file.Body), "\n"), "\n")
		if created.RowCount != own.count || len(lines) != own.count {
			t.Fatalf("NDJSON export: rows=%d records=%d", created.RowCount, len(lines))
		}
		for _, line := range lines {
			var item eventView
			if err := json.Unmarshal([]byte(line), &item); err != nil || item.AgentID != own.agent.AgentID || item.Action != own.action {
				t.Fatalf("NDJSON row belongs to another tenant or is malformed: %v %s", err, line)
			}
		}
		if got := other.client.Do("GET", "/api/v1/orgs/"+other.tenant.OrgID+"/exports/"+created.ID, nil); got.Status != 404 || got.Code() != "EXPORT_UNKNOWN" || bytes.Contains(got.Body, []byte(sharedRoute)) {
			t.Fatalf("another tenant's export could be downloaded: %d %s", got.Status, got.Body)
		}
		if got := other.client.Do("GET", "/api/v1/orgs/"+own.tenant.OrgID+"/exports/"+created.ID, nil); got.Status != 404 {
			t.Fatalf("export through another organization's path: %d", got.Status)
		}
	}

	check := func(s *side, cached bool) {
		t.Helper()
		got := summarize(t, s.client, s.tenant.OrgID, "window=15m")
		blocked := int64(0)
		if s.action == "block" {
			blocked = int64(s.count)
		}
		if got.Cached != cached || got.Total != int64(s.count) || got.ByAction[s.action] != int64(s.count) || got.ByOrigin["policy"] != int64(s.count) ||
			len(got.TopRoutes) != 1 || got.TopRoutes[0] != (routeTotal{RouteID: sharedRoute, Total: int64(s.count), Blocked: blocked}) || got.Window != "15m" {
			t.Fatalf("summary (cache expected %v): %+v", cached, got)
		}
		if len(got.ByAction) != 3 || got.To.Sub(got.From) != 15*time.Minute {
			t.Fatalf("summary shape: %+v", got)
		}
	}
	check(a, false)
	check(b, false)
	check(a, true)
	check(b, true)
	if got := summarize(t, a.client, a.tenant.OrgID, "window=1h"); got.Cached || got.Total != 6 {
		t.Fatalf("different window came from the cache: %+v", got)
	}
	if got := summarize(t, a.client, a.tenant.OrgID, "window=15m&environment="+b.site.EnvironmentID); got.Cached || got.Total != 0 {
		t.Fatalf("summary for another tenant's environment: %+v", got)
	}
	clock.Advance(6 * time.Second)
	check(a, false)
	check(b, false)
}

func jsonNumber(n int64) string {
	encoded, _ := json.Marshal(n)
	return string(encoded)
}

func TestCacheEvictsAndExpires(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cache := NewCache(5*time.Second, 2)
	one, two, three := cacheKey{org: "a", window: "15m"}, cacheKey{org: "b", window: "15m"}, cacheKey{org: "a", environment: "e", window: "15m"}
	cache.put(one, summaryView{Total: 1}, now)
	cache.put(two, summaryView{Total: 2}, now.Add(time.Second))
	if got, ok := cache.get(one, now.Add(4*time.Second)); !ok || got.Total != 1 {
		t.Fatalf("fresh entry not found: %+v %v", got, ok)
	}
	cache.put(three, summaryView{Total: 3}, now.Add(2*time.Second))
	if _, ok := cache.get(one, now.Add(2*time.Second)); ok {
		t.Fatal("oldest entry was not evicted when the limit was exceeded")
	}
	if got, ok := cache.get(two, now.Add(2*time.Second)); !ok || got.Total != 2 {
		t.Fatal("new entry was evicted by mistake")
	}
	if got, ok := cache.get(three, now.Add(3*time.Second)); !ok || got.Total != 3 {
		t.Fatal("environment-scoped entry not found")
	}
	if _, ok := cache.get(two, now.Add(6*time.Second)); ok {
		t.Fatal("expired entry was returned")
	}
}

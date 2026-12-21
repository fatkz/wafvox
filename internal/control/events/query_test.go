package events

import (
	"bytes"
	"context"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func TestListPaginatesAndFiltersExactly(t *testing.T) {
	app, _, h := setup(t, 0)
	tenant := coretest.NewTenant(t, app)
	site := coretest.NewSite(t, app, tenant, coretest.Unique("query")+".example")
	agent := coretest.NewAgent(t, app, tenant, site)
	owner := coretest.Login(t, app, h, tenant.UserID)
	now := app.Now()
	other := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	batch := []map[string]any{
		sample(requestID(0), now.Add(-6*time.Minute)),
		with(sample(requestID(1), now.Add(-time.Minute)), "route_id", "checkout2"),
		with(sample(requestID(2), now.Add(-3*time.Minute)), "action", "block", "would_action", "block", "origin", "security", "severity", "HIGH", "reason_code", "SECURITY_GENERIC", "http_status", 403),
		with(sample(requestID(3), now.Add(-2*time.Minute)), "client_address", "203.0.113.78"),
		with(sample(requestID(4), now.Add(-5*time.Minute)), "subject_ref", other),
		with(sample(requestID(5), now.Add(-4*time.Minute)), "session_ref", other),
		with(sample(requestID(6), now), "action", "rate_limit", "would_action", "rate_limit", "http_status", 429),
	}
	mustIngest(t, h, agent, batch...)
	wantOrder := []string{requestID(6), requestID(1), requestID(3), requestID(2), requestID(5), requestID(4), requestID(0)}

	var seen []string
	cursor, pages := "", 0
	for {
		p := list(t, owner, tenant.OrgID, "limit=3"+cursor)
		pages++
		for _, item := range p.Items {
			seen = append(seen, item.RequestID)
		}
		if p.NextBefore == nil {
			break
		}
		if len(p.Items) != 3 || *p.NextBefore != p.Items[2].ID {
			t.Fatalf("page shape: %+v", p)
		}
		cursor = "&before=" + strconv.FormatInt(*p.NextBefore, 10)
	}
	if pages != 3 || len(seen) != len(wantOrder) {
		t.Fatalf("pagination returned %d pages %d rows", pages, len(seen))
	}
	for i, want := range wantOrder {
		if seen[i] != want {
			t.Fatalf("position %d: expected %s, got %s (%v)", i, want, seen[i], seen)
		}
	}

	stamp := func(at time.Time) string { return url.QueryEscape(at.Format(time.RFC3339)) }
	cases := map[string][]string{
		"route_id=checkout":                        {requestID(6), requestID(3), requestID(2), requestID(5), requestID(4), requestID(0)},
		"route_id=checkout2":                       {requestID(1)},
		"route_id=check":                           {},
		"action=block":                             {requestID(2)},
		"action=rate_limit":                        {requestID(6)},
		"origin=security":                          {requestID(2)},
		"client_address=203.0.113.78":              {requestID(3)},
		"client_address=203.0.113.79":              {},
		"subject_ref=" + other:                     {requestID(4)},
		"session_ref=" + other:                     {requestID(5)},
		"action=allow&client_address=203.0.113.78": {requestID(3)},
		"action=block&client_address=203.0.113.78": {},
		"site=" + site.SiteID + "&action=block":    {requestID(2)},
		"from=" + stamp(now.Add(-3*time.Minute)) + "&to=" + stamp(now.Add(-time.Minute)): {requestID(3), requestID(2)},
		"from=" + stamp(now):                     {requestID(6)},
		"to=" + stamp(now.Add(-5*time.Minute)):   {requestID(0)},
		"limit=2&route_id=checkout&action=allow": {requestID(3), requestID(5)},
	}
	for query, want := range cases {
		p := list(t, owner, tenant.OrgID, query)
		if len(p.Items) != len(want) {
			t.Fatalf("%q: expected %d rows, got %d", query, len(want), len(p.Items))
		}
		for i, item := range p.Items {
			if item.RequestID != want[i] {
				t.Fatalf("%q: position %d expected %s, got %s", query, i, want[i], item.RequestID)
			}
		}
	}
	first := list(t, owner, tenant.OrgID, "action=block").Items[0]
	if first.HTTPStatus != 403 || first.Severity != "HIGH" || first.ReasonCode != "SECURITY_GENERIC" || first.ClientAddress != sharedClient || first.SubjectRef != sharedSubject ||
		!first.At.Equal(now.Add(-3*time.Minute)) || !first.ReceivedAt.Equal(now) || first.DecisionID != "dec-"+requestID(2) || first.Mode != "enforce" || first.PolicyVersion != "v1" {
		t.Fatalf("event fields: %+v", first)
	}

	for query, code := range map[string]string{
		"limit=0": "LIMIT_INVALID", "limit=abc": "LIMIT_INVALID", "before=abc": "CURSOR_INVALID", "before=-1": "CURSOR_INVALID", "action=drop": "FILTER_INVALID",
		"environment=x": "FILTER_INVALID", "site=1": "FILTER_INVALID", "client_address=x": "FILTER_INVALID", "subject_ref=abc": "FILTER_INVALID", "session_ref=abc": "FILTER_INVALID",
		"from=yesterday": "FILTER_INVALID", "to=tomorrow": "FILTER_INVALID", "origin=A%20B": "FILTER_INVALID",
		"from=" + stamp(now) + "&to=" + stamp(now.Add(-time.Minute)): "FILTER_INVALID",
	} {
		if got := owner.Do("GET", "/api/v1/orgs/"+tenant.OrgID+"/events?"+query, nil); got.Status != 400 || got.Code() != code {
			t.Fatalf("%q: %d %s", query, got.Status, got.Body)
		}
	}
	for _, query := range []string{"", "window=5m", "window=15m&environment=x"} {
		if got := owner.Do("GET", "/api/v1/orgs/"+tenant.OrgID+"/events/summary?"+query, nil); got.Status != 400 {
			t.Fatalf("summary %q: %d %s", query, got.Status, got.Body)
		}
	}
	short := summarize(t, owner, tenant.OrgID, "window=15m")
	if short.Total != 7 || short.ByAction["allow"] != 5 || short.ByAction["block"] != 1 || short.ByAction["rate_limit"] != 1 || short.ByOrigin["security"] != 1 || short.ByOrigin["policy"] != 6 ||
		len(short.TopRoutes) != 2 || short.TopRoutes[0] != (routeTotal{RouteID: "checkout", Total: 6, Blocked: 1}) || short.TopRoutes[1] != (routeTotal{RouteID: "checkout2", Total: 1}) {
		t.Fatalf("summary counts: %+v", short)
	}
}

func TestSummaryKeepsTopTenRoutesInsideWindow(t *testing.T) {
	app, _, h := setup(t, 0)
	tenant := coretest.NewTenant(t, app)
	site := coretest.NewSite(t, app, tenant, coretest.Unique("summary")+".example")
	agent := coretest.NewAgent(t, app, tenant, site)
	owner := coretest.Login(t, app, h, tenant.UserID)
	now := app.Now()
	var batch []map[string]any
	n := 0
	for route := range 12 {
		for range route + 1 {
			n++
			batch = append(batch, with(sample(requestID(n), now.Add(-time.Minute)), "route_id", "route-"+strconv.Itoa(route)))
		}
	}
	batch = append(batch, sample(requestID(900), now.Add(-30*time.Minute)), sample(requestID(901), now.Add(-2*time.Hour)))
	mustIngest(t, h, agent, batch...)
	got := summarize(t, owner, tenant.OrgID, "window=15m")
	if got.Total != 78 || len(got.TopRoutes) != 10 || got.TopRoutes[0] != (routeTotal{RouteID: "route-11", Total: 12}) || got.TopRoutes[9] != (routeTotal{RouteID: "route-2", Total: 3}) {
		t.Fatalf("15-minute summary: %+v", got)
	}
	if got := summarize(t, owner, tenant.OrgID, "window=1h"); got.Total != 79 {
		t.Fatalf("1-hour summary: %+v", got)
	}
	if got := summarize(t, owner, tenant.OrgID, "window=24h"); got.Total != 80 || got.To.Sub(got.From) != 24*time.Hour || !got.GeneratedAt.Equal(now) {
		t.Fatalf("24-hour summary: %+v", got)
	}
}

func TestEnvironmentBoundKeySeesOnlyItsEnvironment(t *testing.T) {
	app, _, h := setup(t, 0)
	tenant := coretest.NewTenant(t, app)
	first := coretest.NewSite(t, app, tenant, coretest.Unique("first")+".example")
	second := coretest.NewSite(t, app, tenant, coretest.Unique("second")+".example")
	firstAgent := coretest.NewAgent(t, app, tenant, first)
	secondAgent := coretest.NewAgent(t, app, tenant, second)
	owner := coretest.Login(t, app, h, tenant.UserID)
	now := app.Now()
	mustIngest(t, h, firstAgent, sample(requestID(1), now), sample(requestID(2), now))
	mustIngest(t, h, secondAgent, sample(requestID(1), now), sample(requestID(2), now), sample(requestID(3), now))

	token, digest, err := authn.Token("wafk_")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	err = app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO waf.api_keys (org_id, environment_id, name, prefix, key_hash, permissions, created_by, expires_at) VALUES ($1, $2, 'test', 'wafk_abcd1234', $3, $4, $5, $6)",
			tenant.OrgID, first.EnvironmentID, digest, []string{core.EventRead, core.EventExport}, tenant.UserID, app.Now().Add(time.Hour))
		return err
	})
	if err != nil {
		t.Fatalf("could not add key: %v", err)
	}
	key := &coretest.Client{T: t, Handler: h, Bearer: token}

	if n := len(list(t, owner, tenant.OrgID, "").Items); n != 5 {
		t.Fatalf("owner should have seen 5 rows: %d", n)
	}
	for _, query := range []string{"", "environment=" + second.EnvironmentID, "environment=" + first.EnvironmentID, "route_id=" + sharedRoute + "&environment=" + second.EnvironmentID} {
		p := list(t, key, tenant.OrgID, query)
		if len(p.Items) != 2 {
			t.Fatalf("%q: key saw %d rows", query, len(p.Items))
		}
		for _, item := range p.Items {
			if item.EnvironmentID != first.EnvironmentID {
				t.Fatalf("%q: key saw another environment: %+v", query, item)
			}
		}
	}
	if n := len(list(t, key, tenant.OrgID, "site="+second.SiteID).Items); n != 0 {
		t.Fatalf("key saw %d rows from another environment's site", n)
	}
	foreign := list(t, owner, tenant.OrgID, "environment="+second.EnvironmentID+"&limit=1").Items[0].ID
	for _, item := range list(t, key, tenant.OrgID, "before="+strconv.FormatInt(foreign+1000, 10)).Items {
		if item.EnvironmentID != first.EnvironmentID {
			t.Fatal("cursor exceeded the environment scope")
		}
	}

	if got := summarize(t, owner, tenant.OrgID, "window=15m"); got.Total != 5 || got.Cached {
		t.Fatalf("owner's summary: %+v", got)
	}
	if got := summarize(t, key, tenant.OrgID, "window=15m"); got.Total != 2 || got.Cached {
		t.Fatalf("key saw the owner's cache: %+v", got)
	}
	if got := summarize(t, key, tenant.OrgID, "window=15m&environment="+second.EnvironmentID); got.Total != 2 || !got.Cached {
		t.Fatalf("key requested another environment's summary: %+v", got)
	}
	if got := summarize(t, owner, tenant.OrgID, "window=15m&environment="+second.EnvironmentID); got.Total != 3 || got.Cached {
		t.Fatalf("owner's second environment summary: %+v", got)
	}

	created, file := export(t, key, app, tenant.OrgID, "ndjson", second.EnvironmentID)
	if created.RowCount != 2 || bytes.Contains(file.Body, []byte(second.EnvironmentID)) || !bytes.Contains(file.Body, []byte(first.EnvironmentID)) {
		t.Fatalf("key's export exceeded the environment scope: %d %s", created.RowCount, file.Body)
	}
	wide, _ := export(t, owner, app, tenant.OrgID, "ndjson", "")
	if got := key.Do("GET", "/api/v1/orgs/"+tenant.OrgID+"/exports/"+wide.ID, nil); wide.RowCount != 5 || got.Status != 404 || got.Code() != "EXPORT_UNKNOWN" {
		t.Fatalf("key downloaded an organization-wide export: %d %s", got.Status, got.Body)
	}
	narrow, _ := export(t, owner, app, tenant.OrgID, "csv", second.EnvironmentID)
	if got := key.Do("GET", "/api/v1/orgs/"+tenant.OrgID+"/exports/"+narrow.ID, nil); narrow.RowCount != 3 || got.Status != 404 {
		t.Fatalf("key downloaded another environment's export: %d", got.Status)
	}
	rows := audits(t, app, tenant, "event.export")
	if len(rows) != 3 || rows[0].ActorType != "api_key" || rows[1].ActorType != "user" || rows[1].ActorID != tenant.UserID {
		t.Fatalf("export audit records: %+v", rows)
	}
	if got := key.Do("GET", "/api/v1/orgs/"+tenant.OrgID+"/support-grants", nil); got.Status != 403 || got.Code() != "PERMISSION_DENIED" {
		t.Fatalf("key read the support grants: %d %s", got.Status, got.Body)
	}
}

package policies_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/policies"
	"wafcore/internal/policy"
)

type unseenItemView struct {
	Method    string       `json:"method"`
	Path      string       `json:"path"`
	Hits      uint64       `json:"hits"`
	Templates int          `json:"templates"`
	Wide      bool         `json:"wide"`
	Notes     []string     `json:"notes"`
	Route     policy.Route `json:"route"`
	Covered   bool         `json:"covered"`
}

type unseenListView struct {
	WindowDays int              `json:"window_days"`
	Templates  int              `json:"templates"`
	Items      []unseenItemView `json:"items"`
	Dropped    int64            `json:"dropped"`
	Overflow   int64            `json:"overflow"`
	Skipped    int64            `json:"skipped"`
}

func (k *kit) unseen() unseenListView {
	k.h.t.Helper()
	var out unseenListView
	expect(k.h.t, k.owner.Do("GET", k.base+"/unseen", nil), 200, "", "unseen routes").JSON(k.h.t, &out)
	return out
}

func ordersShape(hits int) map[string]any {
	return map[string]any{"method": "GET", "path": "/orders/{int}", "hits": hits, "body": "", "body_bytes": 0, "query": []map[string]any{
		{"name": "page", "kind": "integer", "length": 8, "seen": hits},
		{"name": "sort", "kind": "word", "length": 8, "values": []string{"asc", "desc"}, "seen": hits},
		{"name": "password", "kind": "word", "length": 16, "values": []string{"sunshine"}, "seen": 1},
		{"name": "q", "kind": "text", "length": 64, "values": []string{"jane"}, "seen": 1},
	}}
}

func TestUnseenShapesBecomeObserveModeSuggestions(t *testing.T) {
	h := setup(t)
	k := h.tenant("production")
	agent := h.as(k.agent())
	batch := map[string]any{"shapes": []any{ordersShape(3)}, "dropped": 2, "overflow": 0, "skipped": 1}
	expect(t, agent.Do("POST", "/agent/v1/policy/unseen", batch), 200, "", "first round")
	batch["shapes"] = []any{ordersShape(4)}
	expect(t, agent.Do("POST", "/agent/v1/policy/unseen", batch), 200, "", "second round")
	var stored string
	h.scalar(k.tenant, "SELECT shape::text FROM waf.unseen_requests WHERE site_id = $1", &stored, k.site.SiteID)
	for _, value := range []string{"sunshine", "jane"} {
		if strings.Contains(stored, value) {
			t.Fatalf("stored shape kept a value %q: %s", value, stored)
		}
	}
	list := k.unseen()
	if list.WindowDays != 7 || list.Templates != 1 || len(list.Items) != 1 || list.Dropped != 4 || list.Skipped != 2 {
		t.Fatalf("unexpected list: %+v", list)
	}
	item := list.Items[0]
	if item.Hits != 7 || item.Covered || item.Wide || item.Route.Mode != "observe" || item.Route.Path != "/orders/{order_id}" {
		t.Fatalf("unexpected suggestion: %+v", item)
	}
	for _, param := range item.Route.Query {
		if param.Name == "sort" && !slices.Equal(param.Enum, []string{"asc", "desc"}) {
			t.Fatalf("sort should become an enum after enough requests: %+v", param)
		}
		if param.Name == "password" && len(param.Enum) != 0 {
			t.Fatalf("a sensitive field must never get an enum: %+v", param)
		}
	}
	k.put(item.Route)
	again := k.unseen()
	if len(again.Items) != 1 || !again.Items[0].Covered || again.Items[0].Route.ID == item.Route.ID {
		t.Fatalf("an added suggestion should be reported as covered and the next ID must not collide: %+v", again.Items)
	}
	var versions int
	h.scalar(k.tenant, "SELECT count(*) FROM waf.policy_versions WHERE site_id = $1", &versions, k.site.SiteID)
	if versions != 0 {
		t.Fatalf("learning must never build or publish a version, found %d", versions)
	}
}

func TestUnseenIngestRefusesValuesAndBadShapes(t *testing.T) {
	h := setup(t)
	k := h.tenant("production")
	agent := h.as(k.agent())
	for name, shape := range map[string]map[string]any{
		"method":  {"method": "BREW", "path": "/", "hits": 1, "query": []any{}},
		"kind":    {"method": "GET", "path": "/", "hits": 1, "query": []any{map[string]any{"name": "a", "kind": "raw", "length": 1, "seen": 1}}},
		"seen":    {"method": "GET", "path": "/", "hits": 1, "query": []any{map[string]any{"name": "a", "kind": "text", "length": 1, "seen": 5}}},
		"path":    {"method": "GET", "path": "no-slash", "hits": 1, "query": []any{}},
		"hits":    {"method": "GET", "path": "/", "hits": 0, "query": []any{}},
		"unknown": {"method": "GET", "path": "/", "hits": 1, "query": []any{}, "client_address": "192.0.2.1"},
	} {
		expect(t, agent.Do("POST", "/agent/v1/policy/unseen", map[string]any{"shapes": []any{shape}}), 400, "", "bad shape "+name)
	}
	if rows := h.count(k.tenant, "unseen_requests"); rows != 0 {
		t.Fatalf("refused batches must not store anything, found %d rows", rows)
	}
	expect(t, k.owner.Do("POST", "/agent/v1/policy/unseen", map[string]any{"shapes": []any{}}), 401, "", "panel session on the agent endpoint")
}

func TestUnseenCapsTemplatesPerSiteAndExpires(t *testing.T) {
	h := setup(t)
	k := h.tenant("production")
	agent := h.as(k.agent())
	shapes := []any{}
	for index := range 500 {
		shapes = append(shapes, map[string]any{"method": "GET", "path": fmt.Sprintf("/scan/w%c%c", 'a'+index%26, 'a'+index/26), "hits": 3, "query": []any{}})
	}
	expect(t, agent.Do("POST", "/agent/v1/policy/unseen", map[string]any{"shapes": shapes}), 200, "", "full batch")
	flood := map[string]any{"shapes": []any{
		map[string]any{"method": "GET", "path": "/scan/wba", "hits": 3, "query": []any{}},
		map[string]any{"method": "GET", "path": "/scan/new", "hits": 9, "query": []any{}},
		map[string]any{"method": "GET", "path": "/scan/tie", "hits": 3, "query": []any{}},
		map[string]any{"method": "GET", "path": "/low", "hits": 2, "query": []any{}},
	}}
	expect(t, agent.Do("POST", "/agent/v1/policy/unseen", flood), 200, "", "batch beyond the cap")
	if rows := h.count(k.tenant, "unseen_requests"); rows != 500 {
		t.Fatalf("site should keep at most 500 templates, found %d", rows)
	}
	var strong, low, tie int
	h.scalar(k.tenant, "SELECT count(*) FROM waf.unseen_requests WHERE path = '/scan/new'", &strong)
	h.scalar(k.tenant, "SELECT count(*) FROM waf.unseen_requests WHERE path = '/low'", &low)
	h.scalar(k.tenant, "SELECT count(*) FROM waf.unseen_requests WHERE path = '/scan/tie'", &tie)
	if strong != 1 || low != 0 || tie != 0 {
		t.Fatalf("a full site keeps the template with more evidence and never stores one below three requests: new %d, low %d, tie %d", strong, low, tie)
	}
	list := k.unseen()
	if list.Overflow != 6 || list.Skipped != 2 || len(list.Items) != 1 || list.Items[0].Path != "/scan/{str}" || list.Items[0].Hits != 1509 || !list.Items[0].Wide || list.Items[0].Templates != 500 {
		t.Fatalf("expected one merged wildcard template with its evidence and the loss counts: %d items, overflow %d, skipped %d, first %+v", len(list.Items), list.Overflow, list.Skipped, list.Items[0])
	}
	tooMany := []any{}
	for range 501 {
		tooMany = append(tooMany, map[string]any{"method": "GET", "path": "/x", "hits": 1, "query": []any{}})
	}
	expect(t, agent.Do("POST", "/agent/v1/policy/unseen", map[string]any{"shapes": tooMany}), 400, "UNSEEN_INVALID", "oversized batch")
	h.clock.Advance(8 * 24 * time.Hour)
	k = k.with(k.login(k.tenant.UserID))
	agent = h.as(k.agent())
	if expired := k.unseen(); len(expired.Items) != 0 || expired.Overflow != 0 {
		t.Fatalf("shapes older than seven days must not be listed: %+v", expired)
	}
	expect(t, agent.Do("POST", "/agent/v1/policy/unseen", map[string]any{"shapes": []any{ordersShape(3)}}), 200, "", "round after expiry")
	if rows := h.count(k.tenant, "unseen_requests"); rows != 1 {
		t.Fatalf("expired shapes should be deleted on the next round, found %d rows", rows)
	}
}

func TestUnseenSweepRemovesStaleShapesWithoutAgentReports(t *testing.T) {
	h := setup(t)
	stale := h.tenant("production")
	other := h.tenant("production")
	batch := map[string]any{"shapes": []any{ordersShape(3)}, "dropped": 1, "overflow": 0, "skipped": 0}
	fresh := h.tenant("production")
	for _, tenant := range []*kit{stale, other, fresh} {
		expect(t, h.as(tenant.agent()).Do("POST", "/agent/v1/policy/unseen", batch), 200, "", "report")
	}
	ctx := context.Background()
	for _, tenant := range []*kit{stale, other} {
		err := h.app.Tx(ctx, tenant.tenant.OrgID, tenant.tenant.UserID, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "UPDATE waf.unseen_requests SET last_seen = last_seen - interval '8 days'"); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "UPDATE waf.unseen_losses SET since = since - interval '8 days'")
			return err
		})
		if err != nil {
			t.Fatalf("could not age the shapes: %v", err)
		}
	}
	var guarded int64
	err := h.app.Tx(ctx, stale.tenant.OrgID, stale.tenant.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.unseen_cleanup(now(), interval '7 days')").Scan(&guarded)
	})
	if err != nil || guarded != 0 || h.count(stale.tenant, "unseen_requests") != 1 {
		t.Fatalf("a tenant session must not run the sweep: removed %d, %v", guarded, err)
	}
	removed, err := policies.CleanupUnseen(ctx, h.app)
	if err != nil || removed < 2 {
		t.Fatalf("the sweep should delete stale shapes of every organisation: removed %d, %v", removed, err)
	}
	for _, tenant := range []*kit{stale, other} {
		if rows := h.count(tenant.tenant, "unseen_requests") + h.count(tenant.tenant, "unseen_losses"); rows != 0 {
			t.Fatalf("stale rows remain after the sweep: %d", rows)
		}
	}
	err = h.app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.unseen_cleanup('infinity', interval '7 days')").Scan(&guarded)
	})
	if err != nil || h.count(fresh.tenant, "unseen_requests") != 1 {
		t.Fatalf("a future time must not widen the sweep: %v", err)
	}
	if rows := h.count(fresh.tenant, "unseen_requests"); rows != 1 {
		t.Fatalf("recent shapes must survive the sweep, found %d", rows)
	}
}

func TestUnseenStaysInsideItsSiteAndOrganisation(t *testing.T) {
	h := setup(t)
	k := h.tenant("production")
	stranger := h.tenant("production")
	expect(t, h.as(stranger.agent()).Do("POST", "/agent/v1/policy/unseen", map[string]any{"shapes": []any{ordersShape(3)}}), 200, "", "stranger agent")
	if list := k.unseen(); len(list.Items) != 0 {
		t.Fatalf("another organisation's shapes leaked: %+v", list.Items)
	}
	if list := stranger.unseen(); len(list.Items) != 1 {
		t.Fatalf("stranger should see its own shape: %+v", list.Items)
	}
	expect(t, k.owner.Do("GET", "/api/v1/orgs/"+k.tenant.OrgID+"/sites/"+stranger.site.SiteID+"/policy/unseen", nil), 404, "SITE_UNKNOWN", "foreign site through own organisation")
	expect(t, k.owner.Do("GET", stranger.base+"/unseen", nil), 404, "ORGANIZATION_UNKNOWN", "foreign organisation")
	limited := h.as(k.agent())
	for range 30 {
		expect(t, limited.Do("POST", "/agent/v1/policy/unseen", map[string]any{"shapes": []any{}}), 200, "", "round within the limit")
	}
	expect(t, limited.Do("POST", "/agent/v1/policy/unseen", map[string]any{"shapes": []any{}}), 429, "UNSEEN_RATE_LIMITED", "round beyond the limit")
}

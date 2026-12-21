package policies_test

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/policy"
)

type bulkView struct {
	Changed int       `json:"changed"`
	Draft   draftView `json:"draft"`
}

func bulkBody(revision int64, mode string, routes ...string) map[string]any {
	return map[string]any{"revision": revision, "mode": mode, "routes": routes}
}

func enforced(route policy.Route) policy.Route {
	route.Mode = "enforce"
	return route
}

func (k *kit) bulkSeed() draftView {
	k.h.t.Helper()
	k.put(enforced(searchRoute(k.h.t, 100)))
	k.put(enforced(starterRoute(k.h.t, "catalog-v1")))
	return k.put(itemsRoute("items-v1", "id"))
}

func modes(d draftView) map[string]string {
	out := map[string]string{}
	for _, route := range d.Routes {
		out[route.ID] = route.Mode
	}
	return out
}

func withoutModes(d draftView) []policy.Route {
	out := make([]policy.Route, len(d.Routes))
	for index, route := range d.Routes {
		route.Mode = ""
		out[index] = route
	}
	return out
}

func TestBulkModeChangesSelectedRoutesInOneDraftRevision(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	before := k.bulkSeed()
	audited := len(actions(h.audit(k.tenant), "policy.draft_update"))
	var got bulkView
	expect(t, k.owner.Do("POST", k.base+"/draft/modes", bulkBody(before.Revision, "observe", "search-v1", "items-v1")), 200, "", "bulk observe").JSON(t, &got)
	if got.Changed != 2 || got.Draft.Revision != before.Revision+1 {
		t.Fatalf("bulk change should report two changed routes in one new revision: %+v", got)
	}
	want := map[string]string{"search-v1": "observe", "catalog-v1": "enforce", "items-v1": "observe"}
	if !reflect.DeepEqual(modes(got.Draft), want) {
		t.Fatalf("bulk change response modes: %+v", modes(got.Draft))
	}
	stored := k.draft()
	if stored.Revision != got.Draft.Revision || !reflect.DeepEqual(modes(stored), want) {
		t.Fatalf("stored draft does not reflect the bulk change: %+v", stored)
	}
	if !reflect.DeepEqual(withoutModes(stored), withoutModes(before)) {
		t.Fatalf("bulk change altered more than the mode of the routes: %+v -> %+v", before.Routes, stored.Routes)
	}
	rows := actions(h.audit(k.tenant), "policy.draft_update")
	if len(rows) != audited+1 {
		t.Fatalf("one bulk change should leave exactly one audit row, saw %d new", len(rows)-audited)
	}
	last := rows[len(rows)-1]
	var summary struct {
		Change   string   `json:"change"`
		Mode     string   `json:"mode"`
		Changed  int      `json:"changed"`
		Revision int64    `json:"revision"`
		RouteIDs []string `json:"route_ids"`
	}
	if err := json.Unmarshal([]byte(last.Summary), &summary); err != nil {
		t.Fatalf("audit summary is not JSON: %v %s", err, last.Summary)
	}
	if summary.Change != "bulk_mode" || summary.Mode != "observe" || summary.Changed != 2 || summary.Revision != got.Draft.Revision ||
		!reflect.DeepEqual(summary.RouteIDs, []string{"search-v1", "items-v1"}) || last.TargetID != k.site.SiteID || last.ActorID != k.tenant.UserID {
		t.Fatalf("audit row does not describe the bulk change: %+v", last)
	}
	if count := h.count(k.tenant, "policy_versions"); count != 0 {
		t.Fatalf("bulk change must not build or publish a version, found %d", count)
	}
	expect(t, k.owner.Do("POST", k.base+"/draft/modes", bulkBody(got.Draft.Revision, "observe", "search-v1", "catalog-v1")), 200, "", "partly unchanged bulk").JSON(t, &got)
	if got.Changed != 1 || got.Draft.Revision != stored.Revision+1 || modes(got.Draft)["catalog-v1"] != "observe" {
		t.Fatalf("a route already in the mode should not count as changed: %+v", got)
	}
	settled := got.Draft.Revision
	expect(t, k.owner.Do("POST", k.base+"/draft/modes", bulkBody(settled, "observe", "search-v1", "items-v1")), 200, "", "no-op bulk").JSON(t, &got)
	if got.Changed != 0 || got.Draft.Revision != settled || k.draft().Revision != settled {
		t.Fatalf("a bulk change without effect should not write a revision: %+v", got)
	}
	if rows := actions(h.audit(k.tenant), "policy.draft_update"); len(rows) != audited+2 {
		t.Fatalf("a bulk change without effect should not leave an audit row: %d", len(rows)-audited)
	}
	expect(t, k.owner.Do("POST", k.base+"/draft/modes", bulkBody(settled, "enforce", "search-v1", "catalog-v1", "items-v1")), 200, "", "bulk enforce").JSON(t, &got)
	if got.Changed != 3 || !reflect.DeepEqual(modes(got.Draft), map[string]string{"search-v1": "enforce", "catalog-v1": "enforce", "items-v1": "enforce"}) {
		t.Fatalf("bulk enforce: %+v", got)
	}
}

func TestBulkModeFailsAsAWholeAndValidatesInput(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	before := k.bulkSeed()
	audited := h.count(k.tenant, "audit_log")
	unknown := expect(t, k.owner.Do("POST", k.base+"/draft/modes", bulkBody(before.Revision, "observe", "search-v1", "missing-v1")), 404, "ROUTE_UNKNOWN", "unknown route in the list")
	var missing struct {
		RouteID string `json:"route_id"`
	}
	unknown.JSON(t, &missing)
	if missing.RouteID != "missing-v1" {
		t.Fatalf("refusal should name the unknown route: %s", unknown.Body)
	}
	stale := expect(t, k.owner.Do("POST", k.base+"/draft/modes", bulkBody(before.Revision-1, "observe", "search-v1")), 409, "DRAFT_CHANGED", "stale revision")
	if current := problemOf(t, stale).Revision; current == nil || *current != before.Revision {
		t.Fatalf("conflict should carry the current revision: %s", stale.Body)
	}
	many := make([]string, 2001)
	for index := range many {
		many[index] = "route-" + strconv.Itoa(index)
	}
	cases := []struct {
		name string
		body any
		code string
	}{
		{"invalid mode", bulkBody(before.Revision, "block", "search-v1"), "MODE_INVALID"},
		{"missing mode", map[string]any{"revision": before.Revision, "routes": []string{"search-v1"}}, "MODE_INVALID"},
		{"empty list", bulkBody(before.Revision, "observe"), "ROUTES_INVALID"},
		{"duplicate route", bulkBody(before.Revision, "observe", "search-v1", "search-v1"), "ROUTES_INVALID"},
		{"malformed route", bulkBody(before.Revision, "observe", "Search V1!"), "ROUTES_INVALID"},
		{"too many routes", bulkBody(before.Revision, "observe", many...), "ROUTES_INVALID"},
		{"missing revision", map[string]any{"mode": "observe", "routes": []string{"search-v1"}}, "REVISION_INVALID"},
		{"negative revision", bulkBody(-1, "observe", "search-v1"), "REVISION_INVALID"},
		{"unknown field", `{"revision":3,"mode":"observe","routes":["search-v1"],"publish":true}`, "JSON_INVALID"},
	}
	for _, c := range cases {
		expect(t, k.owner.Do("POST", k.base+"/draft/modes", c.body), 400, c.code, c.name)
	}
	after := k.draft()
	if after.Revision != before.Revision || !reflect.DeepEqual(modes(after), modes(before)) {
		t.Fatalf("a refused bulk change must not change any route: %+v -> %+v", modes(before), modes(after))
	}
	if count := h.count(k.tenant, "audit_log"); count != audited {
		t.Fatalf("a refused bulk change must not leave audit rows: %d -> %d", audited, count)
	}
	if strings.Contains(string(unknown.Body), "catalog-v1") {
		t.Fatalf("refusal leaks unrelated draft content: %s", unknown.Body)
	}
}

func TestConcurrentBulkChangesWithSameRevision(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	before := k.bulkSeed()
	clients := []*coretest.Client{k.login(k.tenant.UserID), k.login(k.tenant.UserID)}
	targets := [][]string{{"search-v1"}, {"catalog-v1", "items-v1"}}
	results := make([]coretest.Result, len(clients))
	var wg sync.WaitGroup
	for index := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[index] = clients[index].Do("POST", k.base+"/draft/modes", bulkBody(before.Revision, "observe", targets[index]...))
		}()
	}
	wg.Wait()
	won, lost := -1, 0
	for index, got := range results {
		switch {
		case got.Status == 200:
			won = index
		case got.Status == 409 && got.Code() == "DRAFT_CHANGED":
			lost++
		default:
			t.Fatalf("unexpected response to a concurrent bulk change: %d %s", got.Status, got.Body)
		}
	}
	if won < 0 || lost != 1 {
		t.Fatalf("exactly one concurrent bulk change should win: %+v", results)
	}
	after := modes(k.draft())
	for index, ids := range targets {
		for _, id := range ids {
			if want := map[bool]string{true: "observe", false: "enforce"}[index == won]; after[id] != want {
				t.Fatalf("route %s after concurrent bulk changes is %s, expected %s", id, after[id], want)
			}
		}
	}
}

func TestBulkModeRespectsRolesTenantsAndEnvironments(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	outsider := h.tenant("test")
	for _, role := range core.Roles {
		client, _ := k.member(role)
		s := k.sibling("test")
		seeded := s.bulkSeed()
		before := h.count(k.tenant, "audit_log")
		got := client.Do("POST", s.base+"/draft/modes", bulkBody(seeded.Revision, "observe", "search-v1"))
		written := h.count(k.tenant, "audit_log") - before
		if core.Allowed(role, core.PolicyWrite) {
			if got.Status != 200 || written != 1 || modes(s.draft())["search-v1"] != "observe" {
				t.Fatalf("role %s should change modes in bulk: %d %s, %d audit rows", role, got.Status, got.Body, written)
			}
			continue
		}
		if got.Status != 403 || got.Code() != "PERMISSION_DENIED" || written != 0 || modes(s.draft())["search-v1"] != "enforce" {
			t.Fatalf("role %s should not change modes in bulk: %d %s, %d audit rows", role, got.Status, got.Body, written)
		}
	}
	seeded := k.bulkSeed()
	foreign := outsider.org + "/sites/" + k.site.SiteID + "/policy/draft/modes"
	expect(t, outsider.owner.Do("POST", foreign, bulkBody(seeded.Revision, "observe", "search-v1")), 404, "SITE_UNKNOWN", "another organization's site")
	expect(t, outsider.owner.Do("POST", k.base+"/draft/modes", bulkBody(seeded.Revision, "observe", "search-v1")), 404, "ORGANIZATION_UNKNOWN", "another organization's path")
	anonymous := &coretest.Client{T: t, Handler: h.handler}
	expect(t, anonymous.Do("POST", k.base+"/draft/modes", bulkBody(seeded.Revision, "observe", "search-v1")), 401, "SESSION_REQUIRED", "without session")
	elsewhere := k.sibling("staging")
	elsewhere.bulkSeed()
	scoped := h.apiKey(k.tenant, k.site.EnvironmentID, core.PolicyRead, core.PolicyWrite)
	expect(t, scoped.Do("POST", elsewhere.base+"/draft/modes", bulkBody(elsewhere.draft().Revision, "observe", "search-v1")), 404, "SITE_UNKNOWN", "out-of-scope environment")
	if modes(elsewhere.draft())["search-v1"] != "enforce" || modes(k.draft())["search-v1"] != "enforce" {
		t.Fatalf("refused bulk changes altered a draft")
	}
	var got bulkView
	expect(t, scoped.Do("POST", k.base+"/draft/modes", bulkBody(seeded.Revision, "observe", "search-v1")), 200, "", "own environment with a scoped key").JSON(t, &got)
	if got.Changed != 1 || got.Draft.UpdatedBy == nil || *got.Draft.UpdatedBy != k.tenant.UserID {
		t.Fatalf("bulk change with a key should be attributed to the key's creator: %+v", got)
	}
}

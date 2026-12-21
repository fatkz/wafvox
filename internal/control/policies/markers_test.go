package policies_test

import (
	"bytes"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

type markerView struct {
	At            time.Time `json:"at"`
	Kind          string    `json:"kind"`
	SiteID        string    `json:"site_id"`
	EnvironmentID string    `json:"environment_id"`
	VersionID     string    `json:"version_id"`
	VersionLabel  string    `json:"version_label"`
	Serial        int64     `json:"serial"`
	ActorType     string    `json:"actor_type"`
	RestoredLabel *string   `json:"restored_label"`
}

type markersView struct {
	From          time.Time    `json:"from"`
	To            time.Time    `json:"to"`
	SiteID        *string      `json:"site_id"`
	EnvironmentID *string      `json:"environment_id"`
	Items         []markerView `json:"items"`
	Truncated     bool         `json:"truncated"`
}

func markerQuery(from, to time.Time, extra ...string) string {
	values := url.Values{"from": {from.UTC().Format(time.RFC3339)}, "to": {to.UTC().Format(time.RFC3339)}}
	for index := 0; index+1 < len(extra); index += 2 {
		values.Set(extra[index], extra[index+1])
	}
	return values.Encode()
}

func (k *kit) markers(client *coretest.Client, query string) (markersView, coretest.Result) {
	k.h.t.Helper()
	var out markersView
	got := expect(k.h.t, client.Do("GET", k.org+"/traffic/markers?"+query, nil), 200, "", "deployment markers")
	got.JSON(k.h.t, &out)
	return out, got
}

func brief(items []markerView) string {
	out := []string{}
	for _, item := range items {
		entry := item.Kind + " " + item.VersionLabel + " " + item.ActorType
		if item.RestoredLabel != nil {
			entry += " <" + *item.RestoredLabel
		}
		out = append(out, entry)
	}
	return strings.Join(out, "; ")
}

func TestDeploymentMarkersFollowPolicyActions(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	start := h.clock.Now()
	wide := markerQuery(start.Add(-time.Hour), start.Add(time.Hour))
	if empty, got := k.markers(k.owner, wide); empty.Items == nil || len(empty.Items) != 0 || empty.Truncated || empty.SiteID != nil || empty.EnvironmentID != nil {
		t.Fatalf("organisation without policy actions: %s", got.Body)
	}
	k.seed()
	agent := k.agent()
	h.heartbeat(agent)
	first := k.tested()
	h.clock.Advance(time.Minute)
	k.full(first.ID)
	h.sync(agent, 1, 0, "")
	h.clock.Advance(time.Minute)
	k.put(searchRoute(t, 5))
	second := k.tested()
	h.clock.Advance(time.Minute)
	k.act(second.ID, "observe", nil)
	h.clock.Advance(time.Minute)
	k.canary(second.ID)
	h.clock.Advance(time.Minute)
	k.cancel(second.ID)
	h.clock.Advance(time.Minute)
	k.put(searchRoute(t, 7))
	fourth := k.activated()
	h.clock.Advance(time.Minute)
	reason := "Page limit blocked paying customers"
	var restored versionView
	expect(t, k.owner.Do("POST", k.base+"/rollback", map[string]string{"reason": reason}), 201, "", "rollback").JSON(t, &restored)
	h.clock.Advance(time.Minute)
	k.put(searchRoute(t, 9))
	writer := h.apiKey(k.tenant, "", core.PolicyWrite, core.PolicyRead)
	var scripted versionView
	expect(t, writer.Do("POST", k.base+"/versions", nil), 201, "", "version creation with a key").JSON(t, &scripted)

	view, got := k.markers(k.owner, wide)
	want := "publish rev-6 api_key; rollback rev-5 user <rev-3; rollout rev-4 user; publish rev-4 user; cancel_canary rev-2 user <rev-3; canary rev-2 user; observe rev-2 user; publish rev-2 user; rollout rev-1 user; publish rev-1 user"
	if brief(view.Items) != want || view.Truncated {
		t.Fatalf("markers:\n got %s\nwant %s", brief(view.Items), want)
	}
	if !sort.SliceIsSorted(view.Items, func(i, j int) bool { return view.Items[i].At.After(view.Items[j].At) }) {
		t.Fatalf("markers are not ordered newest first: %s", got.Body)
	}
	head, rollback, rollout, oldest := view.Items[0], view.Items[1], view.Items[2], view.Items[9]
	if head.VersionID != scripted.ID || head.Serial != 6 || !head.At.Equal(start.Add(8*time.Minute)) || head.SiteID != k.site.SiteID || head.EnvironmentID != k.site.EnvironmentID {
		t.Fatalf("newest marker: %+v", head)
	}
	if rollback.VersionID != restored.ID || !rollback.At.Equal(start.Add(7*time.Minute)) || rollout.VersionID != fourth.ID || !rollout.At.Equal(start.Add(6*time.Minute)) || oldest.VersionID != first.ID || !oldest.At.Equal(start) {
		t.Fatalf("marker times and versions: %s", got.Body)
	}
	if !view.From.Equal(start.Add(-time.Hour)) || !view.To.Equal(start.Add(time.Hour)) {
		t.Fatalf("range echo: %s %s", view.From, view.To)
	}
	var raw struct {
		Items []json.RawMessage `json:"items"`
	}
	got.JSON(t, &raw)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw.Items[1], &fields); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "actor_type,at,environment_id,kind,restored_label,serial,site_id,version_id,version_label" {
		t.Fatalf("marker fields: %v", names)
	}
	for _, hidden := range []string{k.tenant.UserID, reason, k.tenant.Email, "checksum", "bundle", "note"} {
		if bytes.Contains(got.Body, []byte(hidden)) {
			t.Fatalf("markers expose %q: %s", hidden, got.Body)
		}
	}

	narrow, _ := k.markers(k.owner, markerQuery(start.Add(3*time.Minute), start.Add(6*time.Minute)))
	if brief(narrow.Items) != "cancel_canary rev-2 user <rev-3; canary rev-2 user; observe rev-2 user" {
		t.Fatalf("range filter: %s", brief(narrow.Items))
	}
	limited, _ := k.markers(k.owner, wide+"&limit=3")
	if len(limited.Items) != 3 || !limited.Truncated || limited.Items[2].Kind != "rollout" {
		t.Fatalf("limit: %s truncated=%v", brief(limited.Items), limited.Truncated)
	}
	capped, _ := k.markers(k.owner, wide+"&limit=100000")
	if len(capped.Items) != 10 || capped.Truncated {
		t.Fatalf("oversized limit: %d", len(capped.Items))
	}
}

func TestDeploymentMarkersScopeAndPermissions(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	k.seed()
	k.activated()
	other := k.sibling("staging")
	other.seed()
	other.tested()
	start := h.clock.Now()
	wide := markerQuery(start.Add(-time.Hour), start.Add(time.Hour))

	all, _ := k.markers(k.owner, wide)
	if len(all.Items) != 3 {
		t.Fatalf("both sites: %s", brief(all.Items))
	}
	bySite, _ := k.markers(k.owner, wide+"&site="+other.site.SiteID)
	if brief(bySite.Items) != "publish rev-1 user" || bySite.Items[0].SiteID != other.site.SiteID || bySite.SiteID == nil || *bySite.SiteID != other.site.SiteID {
		t.Fatalf("site filter: %+v", bySite)
	}
	byEnvironment, _ := k.markers(k.owner, wide+"&environment="+k.site.EnvironmentID)
	if brief(byEnvironment.Items) != "rollout rev-1 user; publish rev-1 user" || byEnvironment.EnvironmentID == nil || *byEnvironment.EnvironmentID != k.site.EnvironmentID {
		t.Fatalf("environment filter: %+v", byEnvironment)
	}
	crossed, _ := k.markers(k.owner, wide+"&site="+other.site.SiteID+"&environment="+k.site.EnvironmentID)
	if len(crossed.Items) != 0 {
		t.Fatalf("site outside the chosen environment: %s", brief(crossed.Items))
	}

	if len(core.Roles) != 6 {
		t.Fatalf("role list changed, the matrix must be updated: %v", core.Roles)
	}
	for _, role := range core.Roles {
		client, _ := k.member(role)
		if seen, _ := k.markers(client, wide); len(seen.Items) != 3 {
			t.Fatalf("role %s: %s", role, brief(seen.Items))
		}
	}
	if seen, _ := k.markers(h.apiKey(k.tenant, "", core.EventRead), wide); len(seen.Items) != 3 {
		t.Fatalf("key with event.read: %s", brief(seen.Items))
	}
	path := k.org + "/traffic/markers?" + wide
	expect(t, h.apiKey(k.tenant, "", core.PolicyRead, core.PolicyWrite, core.AuditRead).Do("GET", path, nil), 403, "PERMISSION_DENIED", "key without event.read")
	bound := h.apiKey(k.tenant, other.site.EnvironmentID, core.EventRead)
	for _, query := range []string{wide, wide + "&environment=" + k.site.EnvironmentID} {
		seen, _ := k.markers(bound, query)
		if brief(seen.Items) != "publish rev-1 user" || seen.Items[0].EnvironmentID != other.site.EnvironmentID || seen.EnvironmentID == nil || *seen.EnvironmentID != other.site.EnvironmentID {
			t.Fatalf("environment-bound key with %q: %+v", query, seen)
		}
	}
	if seen, _ := k.markers(bound, wide+"&site="+k.site.SiteID); len(seen.Items) != 0 {
		t.Fatalf("environment-bound key reached another environment: %s", brief(seen.Items))
	}

	stranger := h.tenant("test")
	expect(t, stranger.owner.Do("GET", path, nil), 404, "ORGANIZATION_UNKNOWN", "markers of another organisation")
	foreign, body := stranger.markers(stranger.owner, wide+"&site="+k.site.SiteID)
	if len(foreign.Items) != 0 || bytes.Contains(body.Body, []byte("rev-1")) {
		t.Fatalf("another organisation reached markers by a site identifier: %s", body.Body)
	}
	if foreign, _ = stranger.markers(stranger.owner, wide); len(foreign.Items) != 0 {
		t.Fatalf("another organisation sees markers: %s", brief(foreign.Items))
	}
	expect(t, (&coretest.Client{T: t, Handler: h.handler}).Do("GET", path, nil), 401, "SESSION_REQUIRED", "markers without a session")

	stamp := func(at time.Time) string { return url.QueryEscape(at.UTC().Format(time.RFC3339)) }
	for query, code := range map[string]string{
		"":                              "RANGE_INVALID",
		"from=" + stamp(start):          "RANGE_INVALID",
		"to=" + stamp(start):            "RANGE_INVALID",
		"from=today&to=" + stamp(start): "RANGE_INVALID",
		"from=" + stamp(start) + "&to=" + stamp(start):                        "RANGE_INVALID",
		"from=" + stamp(start) + "&to=" + stamp(start.Add(-time.Minute)):      "RANGE_INVALID",
		"from=" + stamp(start.Add(-401*24*time.Hour)) + "&to=" + stamp(start): "RANGE_TOO_LARGE",
		wide + "&site=shop":        "SITE_INVALID",
		wide + "&environment=prod": "ENVIRONMENT_INVALID",
		wide + "&limit=0":          "LIMIT_INVALID",
		wide + "&limit=many":       "LIMIT_INVALID",
	} {
		expect(t, k.owner.Do("GET", k.org+"/traffic/markers?"+query, nil), 400, code, "markers with "+query)
	}
	year, _ := k.markers(k.owner, markerQuery(start.Add(-399*24*time.Hour), start.Add(24*time.Hour)))
	if len(year.Items) != 3 {
		t.Fatalf("largest allowed range: %s", brief(year.Items))
	}
}

package usage

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/usagewire"
)

const api = "/api/v1/orgs/" + orgA + "/usage"

func between(from, to time.Time) string {
	return "from=" + url.QueryEscape(stamp(from)) + "&to=" + url.QueryEscape(stamp(to))
}

func TestRoutesFollowThePermissionModel(t *testing.T) {
	h := newHarness(t)
	start := h.minuteAt(30)
	h.traffic(orgA, siteOne, agent1, newEpoch(), 1, start, 5, steady)
	h.traffic(orgB, siteOne, agent1, newEpoch(), 1, start, 5, mix{Allowed: 7777})
	web := h.serve()
	readers := map[string]bool{core.RoleOwner: true, core.RoleAdmin: true, core.RoleAnalyst: true, core.RoleDeveloper: true, core.RolePublisher: true, core.RoleReadOnly: true}
	managers := map[string]bool{core.RoleOwner: true, core.RoleAdmin: true}
	reconcile := `{"site_id":"` + siteOne + `","from":"` + stamp(start) + `","to":"` + stamp(start.Add(5*time.Minute)) + `","origin":{"requests":535}}`
	cases := []struct {
		method, path, body string
		allowed            map[string]bool
	}{
		{http.MethodGet, api + "/summary?period=day", "", readers},
		{http.MethodGet, api + "/routes?" + between(start, start.Add(time.Hour)), "", readers},
		{http.MethodGet, api + "/gaps", "", readers},
		{http.MethodPost, api + "/reconcile", reconcile, readers},
		{http.MethodGet, api + "/retention", "", readers},
		{http.MethodPut, api + "/retention", `{"event_days":9}`, managers},
	}
	for _, item := range cases {
		for _, role := range core.Roles {
			got := web.call(item.method, item.path, orgA, role, item.body)
			want := http.StatusForbidden
			if item.allowed[role] {
				want = http.StatusOK
			}
			if got.status != want {
				t.Fatalf("%s %s as %s: status %d, expected %d, body %s", item.method, item.path, role, got.status, want, got.body)
			}
			if want == http.StatusForbidden && got.code() != "PERMISSION_DENIED" {
				t.Fatalf("%s %s as %s: refusal code %q", item.method, item.path, role, got.code())
			}
			if strings.Contains(string(got.body), "7777") || strings.Contains(string(got.body), "38885") {
				t.Fatalf("%s %s as %s returned figures of another organisation: %s", item.method, item.path, role, got.body)
			}
		}
		outsider := web.call(item.method, strings.Replace(item.path, orgA, orgB, 1), orgA, core.RoleOwner, item.body)
		if outsider.status != http.StatusNotFound || outsider.code() != "ORGANIZATION_UNKNOWN" {
			t.Fatalf("%s %s for another organisation: %d %s", item.method, item.path, outsider.status, outsider.body)
		}
	}
	early := web.call(http.MethodPut, api+"/retention", orgA, core.RoleReadOnly, `{"event_days":`)
	if early.status != http.StatusForbidden {
		t.Fatalf("a role without access must be refused before its body is read: %d %s", early.status, early.body)
	}
	if trail := h.store.AuditTrail(orgA); len(trail) != 2 {
		t.Fatalf("two permitted retention changes were made, audit holds %d records", len(trail))
	}
	if len(h.store.AuditTrail(orgB)) != 0 {
		t.Fatal("requests for one organisation wrote audit records of another")
	}
}

func TestReadsOverHTTP(t *testing.T) {
	h := newHarness(t)
	start := h.minuteAt(30)
	epoch := newEpoch()
	h.traffic(orgA, siteOne, agent1, epoch, 1, start, 5, steady)
	h.send(agentOf(orgA, siteOne, agent1), steady.minute(epoch, 8, start.Add(7*time.Minute)))
	h.traffic(orgB, siteOne, agent1, newEpoch(), 1, start, 5, mix{Allowed: 7})
	web := h.serve()

	got := web.call(http.MethodGet, api+"/summary?granularity=minute&site="+siteOne+"&"+between(start, start.Add(10*time.Minute)), orgA, core.RoleReadOnly, "")
	var summary SummaryView
	if err := json.Unmarshal(got.body, &summary); err != nil || got.status != http.StatusOK || summary.Totals.Requests != 6*119 || len(summary.Buckets) != 6 || summary.OpenGaps != 1 || summary.Complete {
		t.Fatalf("summary: %d %s", got.status, got.body)
	}
	for _, member := range []string{`"blocked_security"`, `"origin_attempts"`, `"p95_ms"`, `"dropped_events"`, `"minute_data_from"`, `"deferred_forwards"`, `"decisions"`, `"response_held"`} {
		if !strings.Contains(string(got.body), member) {
			t.Fatalf("summary lacks %s: %s", member, got.body)
		}
	}
	if got.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("cache header %q", got.header.Get("Cache-Control"))
	}
	for query, code := range map[string]string{
		"granularity=minute&from=yesterday&to=today":               "RANGE_INVALID",
		"granularity=minute&" + between(start, start):              "RANGE_INVALID",
		"granularity=fortnight&" + between(start, start.Add(60e9)): "GRANULARITY_INVALID",
		"period=decade":                     "PERIOD_INVALID",
		"period=day&site=shop":              "SITE_INVALID",
		"period=day&environment=production": "ENVIRONMENT_INVALID",
		"granularity=minute&" + between(start.Add(-48*3600e9), start): "RANGE_TOO_LARGE",
	} {
		bad := web.call(http.MethodGet, api+"/summary?"+query, orgA, core.RoleOwner, "")
		if bad.status != http.StatusBadRequest || bad.code() != code {
			t.Fatalf("summary?%s: %d %s, expected %s", query, bad.status, bad.body, code)
		}
	}

	got = web.call(http.MethodGet, api+"/routes?limit=10&"+between(start, start.Add(10*time.Minute)), orgA, core.RoleAnalyst, "")
	var routes RoutesView
	if err := json.Unmarshal(got.body, &routes); err != nil || got.status != http.StatusOK || len(routes.Items) != 1 || routes.Items[0].RouteID != "checkout-v1" || routes.Items[0].Requests != 6*119 || routes.Items[0].SiteID != siteOne {
		t.Fatalf("routes: %d %s", got.status, got.body)
	}
	if bad := web.call(http.MethodGet, api+"/routes?limit=many&"+between(start, start.Add(time.Minute)), orgA, core.RoleOwner, ""); bad.status != http.StatusBadRequest || bad.code() != "LIMIT_INVALID" {
		t.Fatalf("routes with a limit that is no number: %d %s", bad.status, bad.body)
	}

	got = web.call(http.MethodGet, api+"/gaps?site="+siteOne+"&agent="+agent1, orgA, core.RoleDeveloper, "")
	var gaps GapsView
	if err := json.Unmarshal(got.body, &gaps); err != nil || got.status != http.StatusOK || len(gaps.Streams) != 1 || gaps.Streams[0].Missing != 2 || gaps.Streams[0].Epoch != epoch || gaps.EpochChanges == nil || gaps.Conflicts == nil {
		t.Fatalf("gaps: %d %s", got.status, got.body)
	}
	if bad := web.call(http.MethodGet, api+"/gaps?agent=one", orgA, core.RoleOwner, ""); bad.status != http.StatusBadRequest || bad.code() != "AGENT_INVALID" {
		t.Fatalf("gaps with an agent that is no identifier: %d %s", bad.status, bad.body)
	}
	if none := web.call(http.MethodGet, api+"/gaps?site="+siteTwo, orgA, core.RoleOwner, ""); none.status != http.StatusOK || strings.Contains(string(none.body), epoch) {
		t.Fatalf("gaps of another site: %d %s", none.status, none.body)
	}

	body := `{"site_id":"` + siteOne + `","from":"` + stamp(start) + `","to":"` + stamp(start.Add(4*time.Minute)) + `","origin":{"requests":423}}`
	got = web.call(http.MethodPost, api+"/reconcile", orgA, core.RolePublisher, body)
	var verdict Verdict
	if err := json.Unmarshal(got.body, &verdict); err != nil || got.status != http.StatusOK || verdict.Verdict != VerdictMismatch || len(verdict.Differences) != 1 || verdict.Differences[0].Difference != -5 {
		t.Fatalf("reconcile: %d %s", got.status, got.body)
	}
	for bad, code := range map[string]string{
		`{"site_id":"` + siteOne + `","from":"` + stamp(start) + `"}`:                                             "RANGE_INVALID",
		`{"site_id":"` + siteOne + `","from":"soon","to":"later"}`:                                                "RANGE_INVALID",
		`{"site_id":"` + siteOne + `","from":"` + stamp(start) + `","to":"` + stamp(start) + `","mode":"strict"}`: "JSON_INVALID",
		`{"from":"` + stamp(start) + `","to":"` + stamp(start.Add(time.Minute)) + `"}`:                            "SITE_INVALID",
		`[]`: "JSON_INVALID",
	} {
		refused := web.call(http.MethodPost, api+"/reconcile", orgA, core.RoleOwner, bad)
		if refused.status != http.StatusBadRequest || refused.code() != code {
			t.Fatalf("reconcile %s: %d %s, expected %s", bad, refused.status, refused.body, code)
		}
	}
	unknown := web.call(http.MethodPost, api+"/reconcile", orgA, core.RoleOwner, strings.Replace(body, siteOne, "5c000000-0000-4000-8000-00000000000c", 1))
	if unknown.status != http.StatusNotFound || unknown.code() != "SITE_UNKNOWN" {
		t.Fatalf("reconcile for an unknown site: %d %s", unknown.status, unknown.body)
	}

	got = web.call(http.MethodPut, api+"/retention", orgA, core.RoleOwner, `{"event_days":14,"minute_days":30}`)
	var retention RetentionView
	if err := json.Unmarshal(got.body, &retention); err != nil || got.status != http.StatusOK || retention.EventDays != 14 || retention.MinuteDays != 30 || retention.Revision != 1 {
		t.Fatalf("retention change: %d %s", got.status, got.body)
	}
	if bad := web.call(http.MethodPut, api+"/retention", orgA, core.RoleOwner, `{"event_days":0}`); bad.status != http.StatusBadRequest || bad.code() != "RETENTION_INVALID" {
		t.Fatalf("retention out of bounds: %d %s", bad.status, bad.body)
	}
	if bad := web.call(http.MethodPut, api+"/retention", orgA, core.RoleOwner, `{"event_days":5,"keep_forever":true}`); bad.status != http.StatusBadRequest || bad.code() != "JSON_INVALID" {
		t.Fatalf("retention with an unknown member: %d %s", bad.status, bad.body)
	}
	got = web.call(http.MethodGet, api+"/retention", orgA, core.RoleReadOnly, "")
	if err := json.Unmarshal(got.body, &retention); err != nil || retention.EventDays != 14 || retention.Bounds.MinuteDays.Max != MaxMinuteDays {
		t.Fatalf("retention read: %d %s", got.status, got.body)
	}
	other := web.call(http.MethodGet, "/api/v1/orgs/"+orgB+"/usage/retention", orgB, core.RoleOwner, "")
	if err := json.Unmarshal(other.body, &retention); err != nil || retention.EventDays != DefaultEventDays || retention.Revision != 0 {
		t.Fatalf("retention of the other organisation: %d %s", other.status, other.body)
	}
	theirs := web.call(http.MethodGet, "/api/v1/orgs/"+orgB+"/usage/summary?period=day", orgB, core.RoleOwner, "")
	if err := json.Unmarshal(theirs.body, &summary); err != nil || summary.Totals.Requests != 35 {
		t.Fatalf("summary of the other organisation: %d %s", theirs.status, theirs.body)
	}
}

func TestAgentIntakeOverHTTP(t *testing.T) {
	h := newHarness(t, func(d *Deps) { d.Limits = Limits{RequestsPerMinute: 5, InFlight: 4, StoredRows: 1000} })
	web := h.serve()
	epoch := newEpoch()
	batch := usagewire.Batch{Minutes: []usagewire.Minute{simple(epoch, 1, h.minuteAt(4), 12), simple(epoch, 3, h.minuteAt(2), 5)}}
	body := encoded(t, batch)
	got := web.agent(orgA, siteOne, agent1, body)
	var answer usagewire.Reply
	if err := json.Unmarshal(got.body, &answer); err != nil || got.status != http.StatusOK || answer.Accepted != 2 || answer.Duplicates != 0 || len(answer.Gaps) != 1 || answer.Gaps[0] != (usagewire.Gap{Epoch: epoch, From: 2, To: 2}) {
		t.Fatalf("intake: %d %s", got.status, got.body)
	}
	again := web.agent(orgA, siteOne, agent1, body)
	if err := json.Unmarshal(again.body, &answer); err != nil || again.status != http.StatusOK || answer.Accepted != 0 || answer.Duplicates != 2 {
		t.Fatalf("repeated intake: %d %s", again.status, again.body)
	}
	if anonymous := web.agent("", "", "", body); anonymous.status != http.StatusUnauthorized {
		t.Fatalf("intake without an agent identity: %d", anonymous.status)
	}
	conflicting := encoded(t, usagewire.Batch{Minutes: []usagewire.Minute{simple(epoch, 1, h.minuteAt(4), 13)}})
	if refused := web.agent(orgA, siteOne, agent1, conflicting); refused.status != http.StatusConflict || refused.code() != "USAGE_CONFLICT" {
		t.Fatalf("conflicting record: %d %s", refused.status, refused.body)
	}
	stale := encoded(t, usagewire.Batch{Minutes: []usagewire.Minute{simple(epoch, 4, h.minuteAt(60*80), 1)}})
	if refused := web.agent(orgA, siteOne, agent1, stale); refused.status != http.StatusBadRequest || refused.code() != "USAGE_STALE" {
		t.Fatalf("stale record: %d %s", refused.status, refused.body)
	}
	if refused := web.agent(orgA, siteOne, agent1, `{"minutes":[],"note":"x"}`); refused.status != http.StatusBadRequest || refused.code() != "JSON_INVALID" {
		t.Fatalf("unknown member: %d %s", refused.status, refused.body)
	}
	if refused := web.agent(orgA, siteOne, agent1, `{"minutes":[]}`); refused.status != http.StatusBadRequest || refused.code() != "USAGE_INVALID" {
		t.Fatalf("empty batch: %d %s", refused.status, refused.body)
	}
	large := `{"minutes":[],"pad":"` + strings.Repeat("a", usagewire.MaxBody) + `"}`
	if refused := web.agent(orgA, siteOne, agent1, large); refused.status != http.StatusRequestEntityTooLarge || refused.code() != "BODY_TOO_LARGE" {
		t.Fatalf("oversized body: %d %s", refused.status, refused.code())
	}
	limited := web.agent(orgA, siteOne, agent1, body)
	if limited.status != http.StatusTooManyRequests || limited.code() != "USAGE_RATE_LIMITED" || limited.header.Get("Retry-After") == "" {
		t.Fatalf("the sixth request that reached the service within a minute: %d %s", limited.status, limited.body)
	}
	if served := web.agent(orgB, siteOne, agent1, body); served.status != http.StatusOK {
		t.Fatalf("another organisation while the first is rate limited: %d %s", served.status, served.body)
	}
	if h.range24(orgA, "").Totals.Requests != 17 || h.range24(orgB, "").Totals.Requests != 17 {
		t.Fatal("ledger after the intake calls")
	}
}

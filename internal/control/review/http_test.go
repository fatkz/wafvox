package review

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
)

const api = "/api/v1/orgs/" + orgA + "/ai"

func TestRoutesFollowThePermissionModel(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	h.reviewed(orgA, siteA, 0.02, 5, noteSample(210))
	rec := h.recommendations(orgA)[0].ID
	missing := "rec_00000000000000000000000000"
	web := h.serve()
	readers := map[string]bool{core.RoleOwner: true, core.RoleAdmin: true, core.RoleAnalyst: true}
	managers := map[string]bool{core.RoleOwner: true, core.RoleAdmin: true}
	editors := map[string]bool{core.RoleOwner: true, core.RoleAdmin: true, core.RoleDeveloper: true, core.RolePublisher: true}
	viewers := map[string]bool{core.RoleOwner: true, core.RoleAdmin: true, core.RoleAnalyst: true, core.RoleDeveloper: true, core.RolePublisher: true}
	cases := []struct {
		method, path, body string
		allowed            map[string]bool
		success            int
	}{
		{http.MethodGet, api + "/settings", "", readers, http.StatusOK},
		{http.MethodPut, api + "/settings", `{"draft_assist":true}`, managers, http.StatusOK},
		{http.MethodGet, api + "/status", "", readers, http.StatusOK},
		{http.MethodGet, api + "/samples", "", readers, http.StatusOK},
		{http.MethodGet, api + "/recommendations", "", viewers, http.StatusOK},
		{http.MethodPost, api + "/recommendations/" + rec + "/feedback", `{"verdict":"useful"}`, viewers, http.StatusOK},
		{http.MethodPost, api + "/recommendations/" + missing + "/dismiss", "", managers, http.StatusNotFound},
		{http.MethodPost, api + "/recommendations/" + missing + "/approve", "", editors, http.StatusNotFound},
		{http.MethodPost, api + "/test", "", managers, http.StatusOK},
	}
	for _, item := range cases {
		for _, role := range core.Roles {
			got := web.call(item.method, item.path, orgA, role, item.body)
			want := http.StatusForbidden
			if item.allowed[role] {
				want = item.success
			}
			if got.status != want {
				t.Fatalf("%s %s as %s: status %d, expected %d, body %s", item.method, item.path, role, got.status, want, got.body)
			}
			if want == http.StatusForbidden && got.code() != "PERMISSION_DENIED" {
				t.Fatalf("%s %s as %s: refusal code %q", item.method, item.path, role, got.code())
			}
		}
		outsider := web.call(item.method, strings.Replace(item.path, orgA, orgB, 1), orgA, core.RoleOwner, item.body)
		if outsider.status != http.StatusNotFound || outsider.code() != "ORGANIZATION_UNKNOWN" {
			t.Fatalf("%s %s for another organisation: %d %s", item.method, item.path, outsider.status, outsider.body)
		}
	}
	early := web.call(http.MethodPost, api+"/recommendations/"+rec+"/feedback", orgA, core.RoleReadOnly, `{"verdict":`)
	if early.status != http.StatusForbidden || early.code() != "PERMISSION_DENIED" {
		t.Fatalf("a role without access must be refused before its body is read: %d %s", early.status, early.body)
	}
	if still := h.recommendations(orgA)[0]; still.State != RecommendationOpen {
		t.Fatalf("permission probes changed the recommendation: %+v", still)
	}
}

func TestSettingsOverHTTP(t *testing.T) {
	h := newHarness(t)
	web := h.serve()
	got := web.call(http.MethodGet, api+"/settings", orgA, core.RoleAnalyst, "")
	var view SettingsView
	if err := json.Unmarshal(got.body, &view); err != nil || got.status != http.StatusOK || view.Provider != ProviderLocal || view.RequiredAcknowledgement != ExternalAcknowledgement || !view.KeyInstalled {
		t.Fatalf("settings read: %d %s", got.status, got.body)
	}
	if strings.Contains(string(got.body), "key-one") {
		t.Fatalf("settings expose the key fingerprint: %s", got.body)
	}
	refused := web.call(http.MethodPut, api+"/settings", orgA, core.RoleOwner, `{"provider":"celeris","external_calls":true,"privacy_confirmed":true,"monthly_cap":"3"}`)
	if refused.status != http.StatusBadRequest || refused.code() != "ACKNOWLEDGEMENT_REQUIRED" {
		t.Fatalf("switch without acknowledgement: %d %s", refused.status, refused.body)
	}
	unknown := web.call(http.MethodPut, api+"/settings", orgA, core.RoleOwner, `{"provider":"local","api_key":"x"}`)
	if unknown.status != http.StatusBadRequest || unknown.code() != "JSON_INVALID" {
		t.Fatalf("unknown member: %d %s", unknown.status, unknown.body)
	}
	body := `{"provider":"celeris","external_calls":true,"acknowledgement":"` + ExternalAcknowledgement + `","privacy_confirmed":true,"monthly_cap":"3","traffic_review":true,"sampling":{"enabled":true,"random_per_million":0,"uncertain_per_million":500000,"per_minute":60,"queue":64}}`
	applied := web.call(http.MethodPut, api+"/settings", orgA, core.RoleAdmin, body)
	if err := json.Unmarshal(applied.body, &view); err != nil || applied.status != http.StatusOK || view.Provider != ProviderCeleris || view.MonthlyCap != "3.000000000" || !view.Sampling.Enabled || view.Sampling.UncertainPerMillion != 500000 {
		t.Fatalf("complete switch: %d %s", applied.status, applied.body)
	}
	state := web.call(http.MethodGet, api+"/status", orgA, core.RoleAnalyst, "")
	var status StatusView
	if err := json.Unmarshal(state.body, &status); err != nil || status.Connection != ConnectionReady || status.Cap != "3.000000000" || status.Month != "2027-03" || !status.KeyInstalled {
		t.Fatalf("status: %d %s", state.status, state.body)
	}
	for _, member := range []string{`"spent"`, `"reserved"`, `"unreconciled"`, `"queue_depth"`, `"reviews"`, `"last_error_class"`, `"last_error_at"`} {
		if !strings.Contains(string(state.body), member) {
			t.Fatalf("status lacks %s: %s", member, state.body)
		}
	}
}

func TestAgentIntakeOverHTTP(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	web := h.serve()
	encoded, err := json.Marshal(map[string]any{"samples": []aisample.Sample{h.sample(), h.sample(func(s *aisample.Sample) { s.Field.Name = "session_id" })}})
	if err != nil {
		t.Fatal(err)
	}
	got := web.agent(orgA, siteA, string(encoded))
	var reply IntakeReply
	if err := json.Unmarshal(got.body, &reply); err != nil || got.status != http.StatusOK || reply.Accepted != 1 || len(reply.Rejected) != 1 || reply.Rejected[0].Index != 1 || !reply.Sampling.Enabled {
		t.Fatalf("intake: %d %s", got.status, got.body)
	}
	if anonymous := web.agent("", "", string(encoded)); anonymous.status != http.StatusUnauthorized {
		t.Fatalf("intake without an agent identity: %d", anonymous.status)
	}
	if odd := web.agent(orgA, siteA, `{"samples":[],"organization":"`+orgB+`"}`); odd.status != http.StatusBadRequest || odd.code() != "JSON_INVALID" {
		t.Fatalf("intake with an unknown member: %d %s", odd.status, odd.body)
	}
	many := []aisample.Sample{}
	for len(many) <= aisample.MaxBatch {
		many = append(many, h.sample())
	}
	encoded, _ = json.Marshal(map[string]any{"samples": many})
	if big := web.agent(orgA, siteA, string(encoded)); big.status != http.StatusBadRequest || big.code() != "BATCH_TOO_LARGE" {
		t.Fatalf("oversized batch: %d %s", big.status, big.body)
	}
	if huge := web.agent(orgA, siteA, `{"samples":[],"pad":"`+strings.Repeat("x", 600<<10)+`"}`); huge.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: %d", huge.status)
	}
	stopped := web.agent(orgB, siteB, `{"samples":[]}`)
	if err := json.Unmarshal(stopped.body, &reply); err != nil || stopped.status != http.StatusOK || reply.Sampling.Enabled || reply.Refused != "TRAFFIC_REVIEW_DISABLED" {
		t.Fatalf("poll of an organisation with defaults: %d %s", stopped.status, stopped.body)
	}
	if len(h.reviews(orgA)) != 1 || len(h.reviews(orgB)) != 0 {
		t.Fatalf("stored after intake: %d and %d", len(h.reviews(orgA)), len(h.reviews(orgB)))
	}
}

func TestSampleListIsMaskedAndPaged(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	for index := 0; index < 5; index++ {
		h.accept(orgA, siteA, h.sample())
	}
	h.drain()
	h.accept(orgA, siteA, h.sample())
	web := h.serve()
	var first, second SamplePage
	got := web.call(http.MethodGet, api+"/samples?limit=4", orgA, core.RoleAnalyst, "")
	if err := json.Unmarshal(got.body, &first); err != nil || got.status != http.StatusOK || len(first.Items) != 4 || first.Next == nil || first.Items[0].State != StateQueued {
		t.Fatalf("first page: %d %s", got.status, got.body)
	}
	if !strings.Contains(first.Note, "not an attack probability") {
		t.Fatalf("score note is missing: %q", first.Note)
	}
	got = web.call(http.MethodGet, api+"/samples?limit=4&after="+*first.Next, orgA, core.RoleAnalyst, "")
	if err := json.Unmarshal(got.body, &second); err != nil || len(second.Items) != 2 || second.Next != nil {
		t.Fatalf("second page: %d %s", got.status, got.body)
	}
	seen := map[string]bool{}
	for _, item := range append(first.Items, second.Items...) {
		if seen[item.ID] || item.Excerpt != "garden chairs" || item.SiteID != siteA || item.Field.Name != "q" || item.Outline.Route != "/search" {
			t.Fatalf("listed sample: %+v", item)
		}
		seen[item.ID] = true
		if item.State == StateReviewed && (item.Cost != "0.000000000" || item.Model == "" || item.FinishedAt == nil || len(item.Scores) != 1) {
			t.Fatalf("reviewed sample view: %+v", item)
		}
	}
	filtered := web.call(http.MethodGet, api+"/samples?state=reviewed", orgA, core.RoleAnalyst, "")
	var only SamplePage
	if err := json.Unmarshal(filtered.body, &only); err != nil || len(only.Items) != 5 {
		t.Fatalf("state filter: %d %s", filtered.status, filtered.body)
	}
	for _, query := range []string{"?limit=0", "?limit=x", "?state=odd", "?after=smp_short"} {
		if bad := web.call(http.MethodGet, api+"/samples"+query, orgA, core.RoleAnalyst, ""); bad.status != http.StatusBadRequest {
			t.Fatalf("query %s: status %d %s", query, bad.status, bad.body)
		}
	}
}

func TestTestActionSendsOneSyntheticSample(t *testing.T) {
	h := newHarness(t)
	web := h.serve()
	got := web.call(http.MethodPost, api+"/test", orgA, core.RoleOwner, "")
	var result TestResult
	if err := json.Unmarshal(got.body, &result); err != nil || got.status != http.StatusOK || result.Outcome != "ok" || result.Provider != ProviderLocal || result.Cost != "0.000000000" || len(result.Scores) != 1 {
		t.Fatalf("local test action: %d %s", got.status, got.body)
	}
	if h.local.count() != 1 || h.external.classifier.count() != 0 || len(h.reviews(orgA)) != 0 {
		t.Fatalf("local test action: local %d, external %d, stored %d", h.local.count(), h.external.classifier.count(), len(h.reviews(orgA)))
	}
	in := celerisOn("5.00")
	in.TrafficReview = nil
	h.put(orgA, in)
	refused := web.call(http.MethodPost, api+"/test", orgA, core.RoleOwner, "")
	if refused.status != http.StatusConflict || refused.code() != "TRAFFIC_REVIEW_DISABLED" || h.external.classifier.count() != 0 {
		t.Fatalf("external test without the traffic consent: %d %s, calls %d", refused.status, refused.body, h.external.classifier.count())
	}
	h.put(orgA, SettingsInput{TrafficReview: ptr(true), ExternalCalls: ptr(false)})
	refused = web.call(http.MethodPost, api+"/test", orgA, core.RoleOwner, "")
	if refused.status != http.StatusConflict || refused.code() != "EXTERNAL_CALLS_DISABLED" || h.external.classifier.count() != 0 {
		t.Fatalf("external test without external calls: %d %s", refused.status, refused.body)
	}
	h.put(orgA, SettingsInput{ExternalCalls: ptr(true), Acknowledgement: ptr(ExternalAcknowledgement)})
	got = web.call(http.MethodPost, api+"/test", orgA, core.RoleAdmin, "")
	if err := json.Unmarshal(got.body, &result); err != nil || got.status != http.StatusOK || result.Outcome != "ok" || result.Provider != ProviderCeleris || result.Model != decisionModel || result.Cost != "0.000600000" {
		t.Fatalf("external test action: %d %s", got.status, got.body)
	}
	calls := h.external.classifier.seen()
	if len(calls) != 1 || calls[0].Endpoint.Path != "/search" || calls[0].Field.Name != "q" {
		t.Fatalf("the test action must send exactly one built-in sample: %+v", calls)
	}
	if state := h.status(orgA); state.Spent != "0.000600000" || len(h.reviews(orgA)) != 0 {
		t.Fatalf("the test action must be charged and not stored: %+v", state)
	}
	trail := h.store.AuditTrail(orgA)
	if last := trail[len(trail)-1]; last.Action != "ai.test_run" {
		t.Fatalf("test action audit record: %+v", last)
	}
}

func TestRecommendationRoutes(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	h.reviewed(orgA, siteA, 0.02, 5, noteSample(210))
	web := h.serve()
	got := web.call(http.MethodGet, api+"/recommendations?state=open", orgA, core.RoleDeveloper, "")
	var page RecommendationPage
	if err := json.Unmarshal(got.body, &page); err != nil || got.status != http.StatusOK || len(page.Items) != 1 || !strings.Contains(page.Note, "not a calibrated confidence") {
		t.Fatalf("list: %d %s", got.status, got.body)
	}
	id := page.Items[0].ID
	for _, expected := range []string{`"kind":"rule_may_be_too_strict"`, `"proposed_change":{"available":true`, `"operation":"raise_max_length"`, `"evaluation":{`, `"examples":[`, `"model":{"provider":"local"`, `"score_note"`} {
		if !strings.Contains(string(got.body), expected) {
			t.Fatalf("list lacks %s: %s", expected, got.body)
		}
	}
	bad := web.call(http.MethodPost, api+"/recommendations/"+id+"/feedback", orgA, core.RoleAnalyst, `{"verdict":"maybe"}`)
	if bad.status != http.StatusBadRequest || bad.code() != "FEEDBACK_INVALID" {
		t.Fatalf("invalid feedback: %d %s", bad.status, bad.body)
	}
	good := web.call(http.MethodPost, api+"/recommendations/"+id+"/feedback", orgA, core.RoleAnalyst, `{"verdict":"useful","note":"matches what support reports"}`)
	if good.status != http.StatusOK || !strings.Contains(string(good.body), `"verdict":"useful"`) {
		t.Fatalf("feedback: %d %s", good.status, good.body)
	}
	approved := web.call(http.MethodPost, api+"/recommendations/"+id+"/approve", orgA, core.RolePublisher, "")
	if approved.status != http.StatusOK || !strings.Contains(string(approved.body), `"state":"approved"`) || !strings.Contains(string(approved.body), `"draft_revision":1`) {
		t.Fatalf("approval: %d %s", approved.status, approved.body)
	}
	again := web.call(http.MethodPost, api+"/recommendations/"+id+"/dismiss", orgA, core.RoleOwner, `{"note":"too late"}`)
	if again.status != http.StatusConflict || again.code() != "RECOMMENDATION_CLOSED" {
		t.Fatalf("dismissal after approval: %d %s", again.status, again.body)
	}
	if odd := web.call(http.MethodPost, api+"/recommendations/not-an-id/approve", orgA, core.RoleOwner, ""); odd.status != http.StatusNotFound || odd.code() != "RECOMMENDATION_UNKNOWN" {
		t.Fatalf("malformed identifier: %d %s", odd.status, odd.body)
	}
	applied, publishes := h.drafts.snapshot()
	if len(applied) != 1 || publishes != 0 {
		t.Fatalf("draft edits %d, publishes %d", len(applied), publishes)
	}
}

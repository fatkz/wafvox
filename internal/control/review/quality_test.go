package review

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/aisample"
	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

const secretNote = "please ring the bell twice, token=zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"

type cellBody struct {
	LocalAction string `json:"local_action"`
	Verdict     string `json:"verdict"`
	Agreement   string `json:"agreement"`
	Count       int64  `json:"count"`
}

type comparisonBody struct {
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	SiteID   *string   `json:"site_id"`
	Question string    `json:"question"`
	Bounds   struct {
		PlausibleAtMost float64 `json:"plausible_at_most"`
		ContradictsFrom float64 `json:"contradicts_from"`
	} `json:"bounds"`
	Samples                 int64            `json:"samples"`
	Reviewed                int64            `json:"reviewed"`
	Agreed                  int64            `json:"agreed"`
	Disagreed               int64            `json:"disagreed"`
	Inconclusive            int64            `json:"inconclusive"`
	Missed                  int64            `json:"missed"`
	PossibleFalseRejections int64            `json:"possible_false_rejections"`
	Cells                   []cellBody       `json:"cells"`
	Unreviewed              map[string]int64 `json:"unreviewed"`
	Failed                  int64            `json:"failed"`
	Skipped                 int64            `json:"skipped"`
	Expired                 int64            `json:"expired"`
	Pending                 int64            `json:"pending"`
	Spend                   struct {
		Cost              string `json:"cost"`
		InputTokens       int64  `json:"input_tokens"`
		CachedInputTokens int64  `json:"cached_input_tokens"`
		OutputTokens      int64  `json:"output_tokens"`
	} `json:"spend"`
	Models []struct {
		Provider                string `json:"provider"`
		Model                   string `json:"model"`
		Reviewed                int64  `json:"reviewed"`
		Agreed                  int64  `json:"agreed"`
		Disagreed               int64  `json:"disagreed"`
		Inconclusive            int64  `json:"inconclusive"`
		Missed                  int64  `json:"missed"`
		PossibleFalseRejections int64  `json:"possible_false_rejections"`
		Cost                    string `json:"cost"`
	} `json:"models"`
	Truncated bool   `json:"truncated"`
	Note      string `json:"note"`
}

type missedItem struct {
	ID      string `json:"id"`
	SiteID  string `json:"site_id"`
	RouteID string `json:"route_id"`
	Method  string `json:"method"`
	Route   string `json:"route"`
	Field   struct {
		Name     string `json:"name"`
		Location string `json:"location"`
		Type     string `json:"type"`
	} `json:"field"`
	Verdict          string    `json:"verdict"`
	Score            float64   `json:"score"`
	LocalAction      string    `json:"local_action"`
	LocalReason      string    `json:"local_reason"`
	Trigger          string    `json:"trigger"`
	PolicyVersion    string    `json:"policy_version"`
	Provider         string    `json:"provider"`
	Model            string    `json:"model"`
	At               time.Time `json:"at"`
	ReviewedAt       time.Time `json:"reviewed_at"`
	RecommendationID *string   `json:"recommendation_id"`
	Excerpt          string    `json:"excerpt"`
	Redactions       int       `json:"redactions"`
	Truncated        bool      `json:"truncated"`
}

type missedBody struct {
	From            time.Time    `json:"from"`
	To              time.Time    `json:"to"`
	SiteID          *string      `json:"site_id"`
	Question        string       `json:"question"`
	ContradictsFrom float64      `json:"contradicts_from"`
	Items           []missedItem `json:"items"`
	Next            *string      `json:"next"`
	Note            string       `json:"note"`
}

type scriptedGate struct {
	actor *core.Actor
}

func (g scriptedGate) Org(_ string, next core.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { next(w, r, g.actor) }
}

func (g scriptedGate) OrgWide(permission string, next core.Handler) http.HandlerFunc {
	return g.Org(permission, next)
}

func (g scriptedGate) Agent(core.AgentHandler) http.HandlerFunc {
	return func(http.ResponseWriter, *http.Request) {}
}

func (g scriptedGate) Fresh(http.ResponseWriter, *core.Actor) bool {
	return true
}

type fixedClock struct {
	now time.Time
}

func (c fixedClock) Now() time.Time {
	return c.now
}

func (c fixedClock) Sleep(context.Context, time.Duration) error {
	return nil
}

type qualityWorld struct {
	f       *fixture
	svc     *Service
	second  string
	rec     string
	missed  []string
	foreign string
	window  string
}

func allowed(trigger string) func(*aisample.Sample) {
	return func(s *aisample.Sample) {
		s.Trigger = trigger
		s.Outline.Method, s.Outline.Action, s.Outline.Reason, s.Outline.BodyKind, s.Outline.BodyBytes, s.Outline.Files = "GET", "allow", "POLICY_OK", "", 0, nil
	}
}

func (f *fixture) closed(org, site, agent string, at time.Time, state string, cost int64) {
	f.t.Helper()
	sample := f.sample()
	f.enqueue(org, site, agent, at, sample)
	if job := f.claim(at, time.Minute); job == nil || job.ID != sample.ID {
		f.t.Fatalf("the fresh sample was not claimed: %+v", job)
	}
	if err := f.store.Finish(context.Background(), org, sample.ID, Outcome{State: state, ErrorClass: "test", CostNanoUSD: cost, FinishedAt: at}); err != nil {
		f.t.Fatalf("finish failed: %v", err)
	}
}

func newQualityWorld(t *testing.T, f *fixture, second string) *qualityWorld {
	t.Helper()
	w := &qualityWorld{f: f, second: second}
	at := func(minutes int) time.Time { return f.base.Add(time.Duration(minutes) * time.Minute) }
	f.reviewed(f.orgA, f.siteA, f.agentA, at(0), 0.05, allowed(aisample.TriggerUncertain))
	first := f.reviewed(f.orgA, f.siteA, f.agentA, at(1), 0.95, allowed(aisample.TriggerRandom), func(s *aisample.Sample) { s.Excerpt, s.Redactions, s.Truncated = secretNote, 0, false })
	f.reviewed(f.orgA, f.siteA, f.agentA, at(2), 0.9)
	f.reviewed(f.orgA, f.siteA, f.agentA, at(3), 0.1)
	f.reviewed(f.orgA, f.siteA, f.agentA, at(4), 0.5, allowed(aisample.TriggerUncertain))
	other := f.reviewed(f.orgA, second, f.agentA, at(5), 0.99, allowed(aisample.TriggerRandom))
	f.closed(f.orgA, f.siteA, f.agentA, at(6), StateFailed, 100_000)
	f.closed(f.orgA, f.siteA, f.agentA, at(7), StateExpired, 0)
	f.closed(f.orgA, f.siteA, f.agentA, at(8), StateSkippedBudget, 0)
	foreign := f.reviewed(f.orgB, f.siteB, f.agentB, at(9), 0.97, allowed(aisample.TriggerRandom))
	rec := f.recommendation(KindFieldAcceptsContradiction)
	rec.Evaluation.WindowEnd = at(30)
	saved, err := f.store.UpsertOpenRecommendation(context.Background(), f.orgA, rec)
	if err != nil {
		t.Fatalf("recommendation seed failed: %v", err)
	}
	svc, err := New(Deps{Store: f.store, Clock: fixedClock{now: at(60)}})
	if err != nil {
		t.Fatal(err)
	}
	w.svc, w.rec, w.missed, w.foreign = svc, saved.ID, []string{other.ID, first.ID}, foreign.ID
	w.window = url.Values{"from": {at(-60).Format(time.RFC3339)}, "to": {at(60).Format(time.RFC3339)}}.Encode()
	return w
}

type fetch func(path string) (int, []byte)

func decode[T any](t *testing.T, get fetch, path string) (T, []byte) {
	t.Helper()
	var out T
	status, body := get(path)
	if status != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, status, body)
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("GET %s is not JSON: %s", path, body)
	}
	return out, body
}

func wantRefusal(t *testing.T, get fetch, path string, status int, code string) {
	t.Helper()
	got, body := get(path)
	if got != status || (reply{body: body}).code() != code {
		t.Fatalf("GET %s: expected %d %s, got %d %s", path, status, code, got, body)
	}
}

func fieldNames(t *testing.T, raw []byte) string {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatalf("value is not an object: %s", raw)
	}
	names := []string{}
	for name := range object {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func (w *qualityWorld) verify(t *testing.T, org string, owner fetch) {
	t.Helper()
	f := w.f
	base := "/api/v1/orgs/" + org + "/ai"
	view, body := decode[comparisonBody](t, owner, base+"/comparison?"+w.window)
	if view.Samples != 9 || view.Reviewed != 6 || view.Agreed != 2 || view.Disagreed != 3 || view.Inconclusive != 1 || view.Missed != 2 || view.PossibleFalseRejections != 1 || view.Truncated {
		t.Fatalf("comparison totals: %s", body)
	}
	if view.Failed != 1 || view.Expired != 1 || view.Skipped != 1 || view.Pending != 0 || len(view.Unreviewed) != 6 || view.Unreviewed["failed"] != 1 || view.Unreviewed["expired"] != 1 ||
		view.Unreviewed["skipped_budget"] != 1 || view.Unreviewed["skipped_provider"] != 0 || view.Unreviewed["queued"] != 0 || view.Unreviewed["reviewing"] != 0 {
		t.Fatalf("unreviewed states: %s", body)
	}
	cells, _ := json.Marshal(view.Cells)
	want := `[{"local_action":"allow","verdict":"plausible","agreement":"agreed","count":1},{"local_action":"allow","verdict":"uncertain","agreement":"inconclusive","count":1},` +
		`{"local_action":"allow","verdict":"contradicts","agreement":"disagreed","count":2},{"local_action":"allow","verdict":"unscored","agreement":"inconclusive","count":0},` +
		`{"local_action":"block","verdict":"plausible","agreement":"disagreed","count":1},{"local_action":"block","verdict":"uncertain","agreement":"inconclusive","count":0},` +
		`{"local_action":"block","verdict":"contradicts","agreement":"agreed","count":1},{"local_action":"block","verdict":"unscored","agreement":"inconclusive","count":0}]`
	if string(cells) != want {
		t.Fatalf("comparison cells:\n got %s\nwant %s", cells, want)
	}
	if view.Spend.Cost != "0.003700000" || view.Spend.InputTokens != 900 || view.Spend.CachedInputTokens != 60 || view.Spend.OutputTokens != 24 {
		t.Fatalf("spend: %+v", view.Spend)
	}
	if len(view.Models) != 1 || view.Models[0].Provider != "celeris" || view.Models[0].Model != "celeris-1.1-decision" || view.Models[0].Reviewed != 6 || view.Models[0].Agreed != 2 ||
		view.Models[0].Disagreed != 3 || view.Models[0].Inconclusive != 1 || view.Models[0].Missed != 2 || view.Models[0].PossibleFalseRejections != 1 || view.Models[0].Cost != "0.003600000" {
		t.Fatalf("models: %+v", view.Models)
	}
	if view.Question != "contradicts_field_use" || view.Bounds.PlausibleAtMost != 0.2 || view.Bounds.ContradictsFrom != 0.8 || view.Note != ScoreNote || view.SiteID != nil ||
		!view.From.Equal(f.base.Add(-time.Hour)) || !view.To.Equal(f.base.Add(time.Hour)) {
		t.Fatalf("comparison header: %s", body)
	}
	if got := fieldNames(t, body); got != "agreed,bounds,cells,disagreed,expired,failed,from,inconclusive,missed,models,note,pending,possible_false_rejections,question,reviewed,samples,site_id,skipped,spend,to,truncated,unreviewed" {
		t.Fatalf("comparison fields: %s", got)
	}
	for _, hidden := range []string{"garden chairs", "zzzzzz", "excerpt", f.agentA} {
		if bytes.Contains(body, []byte(hidden)) {
			t.Fatalf("comparison exposes %q: %s", hidden, body)
		}
	}
	one, body := decode[comparisonBody](t, owner, base+"/comparison?"+w.window+"&site="+w.second)
	if one.Samples != 1 || one.Reviewed != 1 || one.Missed != 1 || one.Disagreed != 1 || one.Agreed != 0 || one.Failed != 0 || one.SiteID == nil || *one.SiteID != w.second || one.Spend.Cost != "0.000600000" {
		t.Fatalf("comparison for one site: %s", body)
	}
	narrow := url.Values{"from": {f.base.Add(2 * time.Minute).Format(time.RFC3339)}, "to": {f.base.Add(4 * time.Minute).Format(time.RFC3339)}}.Encode()
	ranged, body := decode[comparisonBody](t, owner, base+"/comparison?"+narrow)
	if ranged.Samples != 2 || ranged.Reviewed != 2 || ranged.Agreed != 1 || ranged.PossibleFalseRejections != 1 || ranged.Missed != 0 {
		t.Fatalf("comparison for a narrow range: %s", body)
	}
	idle, body := decode[comparisonBody](t, owner, base+"/comparison")
	if idle.Samples != 9 || idle.Reviewed != 6 || len(idle.Cells) != 8 || idle.To.Sub(idle.From) != 24*time.Hour || !idle.To.Equal(f.base.Add(time.Hour)) {
		t.Fatalf("comparison with the default range: %s", body)
	}

	page, body := decode[missedBody](t, owner, base+"/missed?"+w.window)
	if len(page.Items) != 2 || page.Items[0].ID != w.missed[0] || page.Items[1].ID != w.missed[1] || page.Next != nil || page.Note != ScoreNote || page.Question != "contradicts_field_use" || page.ContradictsFrom != 0.8 {
		t.Fatalf("missed list: %s", body)
	}
	newest, older := page.Items[0], page.Items[1]
	if newest.SiteID != w.second || newest.Score != 0.99 || newest.RecommendationID != nil || newest.Excerpt != "garden chairs" || newest.Redactions != 1 || !newest.Truncated {
		t.Fatalf("missed sample of the second site: %+v", newest)
	}
	if older.SiteID != f.siteA || older.RouteID != "search-v1" || older.Method != "GET" || older.Route != "/search" || older.Field.Name != "q" || older.Field.Location != "query" || older.Field.Type != "string" ||
		older.Verdict != "contradicts" || older.Score != 0.95 || older.LocalAction != "allow" || older.LocalReason != "POLICY_OK" || older.Trigger != "random" || older.PolicyVersion != "rev-1" ||
		older.Provider != "celeris" || older.Model != "celeris-1.1-decision" || !older.At.Equal(f.base) || !older.ReviewedAt.Equal(f.base.Add(time.Minute)) {
		t.Fatalf("missed sample: %+v", older)
	}
	if older.RecommendationID == nil || *older.RecommendationID != w.rec {
		t.Fatalf("missed sample should name the recommendation of its group: %+v", older.RecommendationID)
	}
	samples, raw := decode[SamplePage](t, owner, base+"/samples?limit=200")
	shown := ""
	for _, sample := range samples.Items {
		if sample.ID == older.ID {
			shown = sample.Excerpt
		}
	}
	if shown == "" || older.Excerpt != shown || strings.Contains(older.Excerpt, "zzzzzz") || !strings.Contains(older.Excerpt, "[redacted:secret]") {
		t.Fatalf("missed excerpt %q must equal the masked excerpt of the sample list %q: %s", older.Excerpt, shown, raw)
	}
	var list struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatal(err)
	}
	if got := fieldNames(t, list.Items[0]); got != "at,excerpt,field,id,local_action,local_reason,method,model,policy_version,provider,recommendation_id,redactions,reviewed_at,route,route_id,score,site_id,trigger,truncated,verdict" {
		t.Fatalf("missed item fields: %s", got)
	}
	if got := fieldNames(t, body); got != "contradicts_from,from,items,next,note,question,site_id,to" {
		t.Fatalf("missed fields: %s", got)
	}
	for _, hidden := range []string{"zzzzzz", f.agentA, "Free text product search", w.foreign} {
		if bytes.Contains(body, []byte(hidden)) {
			t.Fatalf("missed list exposes %q: %s", hidden, body)
		}
	}
	head, body := decode[missedBody](t, owner, base+"/missed?"+w.window+"&limit=1")
	if len(head.Items) != 1 || head.Items[0].ID != w.missed[0] || head.Next == nil || *head.Next != w.missed[0] {
		t.Fatalf("missed first page: %s", body)
	}
	tail, body := decode[missedBody](t, owner, base+"/missed?"+w.window+"&limit=1&after="+*head.Next)
	if len(tail.Items) != 1 || tail.Items[0].ID != w.missed[1] || tail.Next != nil {
		t.Fatalf("missed second page: %s", body)
	}
	bySite, body := decode[missedBody](t, owner, base+"/missed?"+w.window+"&site="+f.siteA)
	if len(bySite.Items) != 1 || bySite.Items[0].ID != w.missed[1] || bySite.SiteID == nil || *bySite.SiteID != f.siteA {
		t.Fatalf("missed for one site: %s", body)
	}
	crossed, body := decode[missedBody](t, owner, base+"/missed?"+w.window+"&after="+w.foreign)
	if len(crossed.Items) != 0 {
		t.Fatalf("cursor of another organisation returned samples: %s", body)
	}
	huge, _ := decode[missedBody](t, owner, base+"/missed?"+w.window+"&limit=100000")
	if len(huge.Items) != 2 {
		t.Fatalf("oversized limit: %d", len(huge.Items))
	}

	stamp := func(at time.Time) string { return url.QueryEscape(at.Format(time.RFC3339)) }
	for _, route := range []string{"/comparison", "/missed"} {
		for query, code := range map[string]string{
			"from=yesterday": "RANGE_INVALID",
			"to=13%3A00":     "RANGE_INVALID",
			"from=" + stamp(f.base) + "&to=" + stamp(f.base):                       "RANGE_INVALID",
			"from=" + stamp(f.base) + "&to=" + stamp(f.base.Add(-time.Hour)):       "RANGE_INVALID",
			"from=" + stamp(f.base.Add(-32*24*time.Hour)) + "&to=" + stamp(f.base): "RANGE_TOO_LARGE",
			"from=" + stamp(f.base.Add(-40*24*time.Hour)):                          "RANGE_TOO_LARGE",
			w.window + "&site=shop":                                                "SITE_INVALID",
		} {
			wantRefusal(t, owner, base+route+"?"+query, http.StatusBadRequest, code)
		}
	}
	for query, code := range map[string]string{"limit=0": "LIMIT_INVALID", "limit=x": "LIMIT_INVALID", "after=smp_1": "CURSOR_INVALID", "after=" + w.rec: "CURSOR_INVALID"} {
		wantRefusal(t, owner, base+"/missed?"+w.window+"&"+query, http.StatusBadRequest, code)
	}
	month := "from=" + stamp(f.base.Add(-30*24*time.Hour)) + "&to=" + stamp(f.base.Add(24*time.Hour))
	if widest, body := decode[comparisonBody](t, owner, base+"/comparison?"+month); widest.Reviewed != 6 {
		t.Fatalf("largest allowed range: %s", body)
	}
}

func TestReviewQualityWithTheMemoryStore(t *testing.T) {
	f := memoryFixture(t)
	second := "5c000000-0000-4000-8000-00000000000c"
	w := newQualityWorld(t, f, second)
	web := site{mux: http.NewServeMux(), agentMux: http.NewServeMux()}
	w.svc.Register(web.mux, web.agentMux, testGate{})
	as := func(org, role string) fetch {
		return func(path string) (int, []byte) {
			got := web.call(http.MethodGet, path, org, role, "")
			return got.status, got.body
		}
	}
	w.verify(t, f.orgA, as(f.orgA, core.RoleOwner))

	readers := map[string]bool{core.RoleOwner: true, core.RoleAdmin: true, core.RoleAnalyst: true}
	for _, route := range []string{"/comparison?", "/missed?"} {
		path := "/api/v1/orgs/" + f.orgA + "/ai" + route + w.window
		for _, role := range core.Roles {
			status, body := as(f.orgA, role)(path)
			want := http.StatusForbidden
			if readers[role] {
				want = http.StatusOK
			}
			if status != want || want == http.StatusForbidden && (reply{body: body}).code() != "PERMISSION_DENIED" {
				t.Fatalf("GET %s as %s: %d %s", path, role, status, body)
			}
		}
		wantRefusal(t, as(f.orgA, core.RoleOwner), strings.Replace(path, f.orgA, f.orgB, 1), http.StatusNotFound, "ORGANIZATION_UNKNOWN")
	}
	theirs := "/api/v1/orgs/" + f.orgB + "/ai"
	other, body := decode[comparisonBody](t, as(f.orgB, core.RoleOwner), theirs+"/comparison?"+w.window)
	if other.Samples != 1 || other.Reviewed != 1 || other.Missed != 1 || other.Spend.Cost != "0.000600000" {
		t.Fatalf("comparison of the other organisation: %s", body)
	}
	listed, body := decode[missedBody](t, as(f.orgB, core.RoleOwner), theirs+"/missed?"+w.window)
	if len(listed.Items) != 1 || listed.Items[0].ID != w.foreign || listed.Items[0].RecommendationID != nil || listed.Items[0].SiteID != f.siteB {
		t.Fatalf("missed list of the other organisation: %s", body)
	}
	for _, id := range w.missed {
		if bytes.Contains(body, []byte(id)) {
			t.Fatalf("missed list carries a sample of another organisation: %s", body)
		}
	}
	reached, body := decode[missedBody](t, as(f.orgB, core.RoleOwner), theirs+"/missed?"+w.window+"&site="+f.siteA)
	if len(reached.Items) != 0 {
		t.Fatalf("another organisation reached samples by a site identifier: %s", body)
	}

	direct := func(actor *core.Actor) fetch {
		mux := http.NewServeMux()
		w.svc.Register(mux, nil, scriptedGate{actor: actor})
		return func(path string) (int, []byte) {
			recorder := httptest.NewRecorder()
			mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
			return recorder.Code, recorder.Body.Bytes()
		}
	}
	mine := "/api/v1/orgs/" + f.orgA + "/ai"
	bound := keyActor(f.orgA, core.AuditRead, core.PolicyRead)
	bound.Environment = "e1000000-0000-4000-8000-000000000001"
	if view, body := decode[comparisonBody](t, direct(bound), mine+"/comparison?"+w.window); view.Samples != 0 || view.Reviewed != 0 {
		t.Fatalf("the memory store cannot prove an environment and must answer nothing: %s", body)
	}
	if page, body := decode[missedBody](t, direct(bound), mine+"/missed?"+w.window); len(page.Items) != 0 {
		t.Fatalf("the memory store cannot prove an environment and must answer nothing: %s", body)
	}
	if view, body := decode[comparisonBody](t, direct(keyActor(f.orgA, core.AuditRead)), mine+"/comparison?"+w.window); view.Reviewed != 6 {
		t.Fatalf("key with audit.read: %s", body)
	}
	if page, body := decode[missedBody](t, direct(keyActor(f.orgA, core.AuditRead)), mine+"/missed?"+w.window); len(page.Items) != 2 || page.Items[1].RecommendationID != nil {
		t.Fatalf("key without policy.read must not learn recommendation identifiers: %s", body)
	}
	for _, route := range []string{"/comparison?", "/missed?"} {
		for _, actor := range []*core.Actor{nil, {Kind: "user", UserID: userOne, Role: core.RoleOwner}, {Kind: "user", UserID: userOne, Role: core.RoleOwner, OrgID: "everything"}} {
			wantRefusal(t, direct(actor), mine+route+w.window, http.StatusNotFound, "ORGANIZATION_UNKNOWN")
		}
		for _, actor := range []*core.Actor{member(f.orgA, core.RoleDeveloper), member(f.orgA, core.RoleReadOnly), keyActor(f.orgA, core.PolicyRead, core.EventRead)} {
			wantRefusal(t, direct(actor), mine+route+w.window, http.StatusForbidden, "PERMISSION_DENIED")
		}
	}
	empty := "0e000000-0000-4000-8000-00000000000e"
	nothing, body := decode[comparisonBody](t, as(empty, core.RoleOwner), "/api/v1/orgs/"+empty+"/ai/comparison?"+w.window)
	if nothing.Samples != 0 || len(nothing.Cells) != 8 || len(nothing.Models) != 0 {
		t.Fatalf("empty organisation: %s", body)
	}
	none, body := decode[missedBody](t, as(empty, core.RoleOwner), "/api/v1/orgs/"+empty+"/ai/missed?"+w.window)
	if none.Items == nil || len(none.Items) != 0 || none.Next != nil {
		t.Fatalf("empty organisation: %s", body)
	}
}

func qualityKey(t *testing.T, app *core.App, org, user, environment string, permissions ...string) string {
	t.Helper()
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	key := "wafk_" + hex.EncodeToString(raw)
	var scope any
	if environment != "" {
		scope = environment
	}
	ctx := context.Background()
	err := app.Tx(ctx, org, user, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO waf.api_keys (org_id, environment_id, name, prefix, key_hash, permissions, created_by, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
			org, scope, coretest.Unique("key"), key[:13], authn.HashToken(key), permissions, user, app.Now().Add(time.Hour))
		return err
	})
	if err != nil {
		t.Fatalf("could not create API key: %v", err)
	}
	return key
}

func TestReviewQualityWithPostgres(t *testing.T) {
	f := postgresFixture(t)
	one := coretest.Tenant{OrgID: f.orgA, UserID: f.actorA.UserID}
	two := coretest.Tenant{OrgID: f.orgB, UserID: f.actorB.UserID}
	place := coretest.NewSite(t, f.app, one, "second.example.com")
	w := newQualityWorld(t, f, place.SiteID)
	mux := http.NewServeMux()
	w.svc.Register(mux, nil, f.app)
	through := func(client *coretest.Client) fetch {
		return func(path string) (int, []byte) {
			got := client.Do(http.MethodGet, path, nil)
			return got.Status, got.Body
		}
	}
	owner := through(coretest.Login(t, f.app, mux, one.UserID))
	w.verify(t, f.orgA, owner)

	base := "/api/v1/orgs/" + f.orgA + "/ai"
	readers := map[string]bool{core.RoleOwner: true, core.RoleAdmin: true, core.RoleAnalyst: true}
	if len(core.Roles) != 6 {
		t.Fatalf("role list changed, the matrix must be updated: %v", core.Roles)
	}
	for _, role := range core.Roles {
		member := coretest.NewMember(t, f.app, one, role)
		get := through(coretest.Login(t, f.app, mux, member.UserID))
		for _, route := range []string{"/comparison?", "/missed?"} {
			if readers[role] {
				if status, body := get(base + route + w.window); status != http.StatusOK {
					t.Fatalf("role %s on %s: %d %s", role, route, status, body)
				}
				continue
			}
			wantRefusal(t, get, base+route+w.window, http.StatusForbidden, "PERMISSION_DENIED")
		}
	}
	key := func(environment string, permissions ...string) fetch {
		return through(&coretest.Client{T: t, Handler: mux, Bearer: qualityKey(t, f.app, f.orgA, one.UserID, environment, permissions...)})
	}
	full := key("", core.AuditRead, core.PolicyRead)
	if view, body := decode[comparisonBody](t, full, base+"/comparison?"+w.window); view.Reviewed != 6 || view.Missed != 2 {
		t.Fatalf("key with audit.read: %s", body)
	}
	if page, body := decode[missedBody](t, full, base+"/missed?"+w.window); len(page.Items) != 2 || page.Items[1].RecommendationID == nil {
		t.Fatalf("key with audit.read and policy.read: %s", body)
	}
	plain := key("", core.AuditRead)
	if page, body := decode[missedBody](t, plain, base+"/missed?"+w.window); len(page.Items) != 2 || page.Items[1].RecommendationID != nil || bytes.Contains(body, []byte(w.rec)) {
		t.Fatalf("key without policy.read must not learn recommendation identifiers: %s", body)
	}
	denied := key("", core.PolicyRead, core.EventRead, core.RestrictionRead)
	wantRefusal(t, denied, base+"/comparison?"+w.window, http.StatusForbidden, "PERMISSION_DENIED")
	wantRefusal(t, denied, base+"/missed?"+w.window, http.StatusForbidden, "PERMISSION_DENIED")

	bound := key(place.EnvironmentID, core.AuditRead, core.PolicyRead)
	scoped, body := decode[comparisonBody](t, bound, base+"/comparison?"+w.window)
	if scoped.Samples != 1 || scoped.Reviewed != 1 || scoped.Missed != 1 || scoped.Failed != 0 || scoped.Spend.Cost != "0.000600000" {
		t.Fatalf("environment-bound key: %s", body)
	}
	listed, body := decode[missedBody](t, bound, base+"/missed?"+w.window)
	if len(listed.Items) != 1 || listed.Items[0].ID != w.missed[0] || listed.Items[0].SiteID != place.SiteID {
		t.Fatalf("environment-bound key: %s", body)
	}
	if outside, body := decode[missedBody](t, bound, base+"/missed?"+w.window+"&site="+f.siteA); len(outside.Items) != 0 {
		t.Fatalf("environment-bound key reached another environment: %s", body)
	}
	if outside, body := decode[comparisonBody](t, bound, base+"/comparison?"+w.window+"&site="+f.siteA); outside.Samples != 0 {
		t.Fatalf("environment-bound key reached another environment: %s", body)
	}

	stranger := through(coretest.Login(t, f.app, mux, two.UserID))
	wantRefusal(t, stranger, base+"/comparison?"+w.window, http.StatusNotFound, "ORGANIZATION_UNKNOWN")
	wantRefusal(t, stranger, base+"/missed?"+w.window, http.StatusNotFound, "ORGANIZATION_UNKNOWN")
	theirs := "/api/v1/orgs/" + f.orgB + "/ai"
	other, body := decode[comparisonBody](t, stranger, theirs+"/comparison?"+w.window)
	if other.Samples != 1 || other.Reviewed != 1 || other.Missed != 1 {
		t.Fatalf("comparison of the other organisation: %s", body)
	}
	seen, body := decode[missedBody](t, stranger, theirs+"/missed?"+w.window)
	if len(seen.Items) != 1 || seen.Items[0].ID != w.foreign || seen.Items[0].RecommendationID != nil || bytes.Contains(body, []byte(w.missed[0])) || bytes.Contains(body, []byte(w.missed[1])) {
		t.Fatalf("missed list of the other organisation: %s", body)
	}
	if reached, body := decode[missedBody](t, stranger, theirs+"/missed?"+w.window+"&site="+f.siteA); len(reached.Items) != 0 {
		t.Fatalf("another organisation reached samples by a site identifier: %s", body)
	}
	if reached, body := decode[comparisonBody](t, stranger, theirs+"/comparison?"+w.window+"&site="+f.siteA); reached.Samples != 0 {
		t.Fatalf("another organisation reached samples by a site identifier: %s", body)
	}
	anonymous := through(&coretest.Client{T: t, Handler: mux})
	wantRefusal(t, anonymous, base+"/comparison?"+w.window, http.StatusUnauthorized, "SESSION_REQUIRED")
	wantRefusal(t, anonymous, base+"/missed?"+w.window, http.StatusUnauthorized, "SESSION_REQUIRED")

	empty := coretest.NewTenant(t, f.app)
	fresh := through(coretest.Login(t, f.app, mux, empty.UserID))
	nothing, body := decode[comparisonBody](t, fresh, "/api/v1/orgs/"+empty.OrgID+"/ai/comparison?"+w.window)
	if nothing.Samples != 0 || len(nothing.Cells) != 8 || len(nothing.Models) != 0 {
		t.Fatalf("empty organisation: %s", body)
	}
	none, body := decode[missedBody](t, fresh, "/api/v1/orgs/"+empty.OrgID+"/ai/missed?"+w.window)
	if none.Items == nil || len(none.Items) != 0 || none.Next != nil {
		t.Fatalf("empty organisation: %s", body)
	}
}

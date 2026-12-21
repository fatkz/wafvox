package stage11

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"wafcore/tests/cmd/aisim/sim"
	"wafcore/tests/kit"
)

type recommendation struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	RouteID  string `json:"route_id"`
	Location string `json:"location"`
	Field    string `json:"field"`
	State    string `json:"state"`
	Model    struct {
		Provider string `json:"provider"`
		Name     string `json:"name"`
	} `json:"model"`
	Evaluation struct {
		Reviews      int `json:"reviews"`
		Agreeing     int `json:"agreeing"`
		SharePercent int `json:"share_percent"`
	} `json:"evaluation"`
	Examples []struct {
		Excerpt string  `json:"excerpt"`
		Score   float64 `json:"score"`
	} `json:"examples"`
	ProposedChange struct {
		Available bool `json:"available"`
		Change    *struct {
			Operation string `json:"operation"`
			RouteID   string `json:"route_id"`
			Field     string `json:"field"`
			MaxLength int    `json:"max_length"`
		} `json:"change"`
	} `json:"proposed_change"`
	Feedback *struct {
		Verdict string `json:"verdict"`
	} `json:"feedback"`
	DraftRevision *int64 `json:"draft_revision"`
	ScoreNote     string `json:"score_note"`
}

func (w *world) recommendations(state string) []recommendation {
	w.t.Helper()
	reply := w.lab.Panel.Do("GET", w.ai("/recommendations?state="+state), nil)
	if reply.Status != http.StatusOK {
		w.t.Fatalf("recommendation list: %d %s", reply.Status, reply.Body)
	}
	var out struct {
		Items []recommendation `json:"items"`
	}
	kit.JSON(w.t, reply, &out)
	return out.Items
}

func (w *world) draftLimit(route, field string) (int64, int) {
	w.t.Helper()
	reply := w.lab.Panel.Do("GET", w.lab.Policy("/draft"), nil)
	if reply.Status != http.StatusOK {
		w.t.Fatalf("draft: %d %s", reply.Status, reply.Body)
	}
	var draft struct {
		Revision int64 `json:"revision"`
		Routes   []struct {
			ID   string `json:"id"`
			Body *struct {
				Fields []struct {
					Name      string `json:"name"`
					MaxLength *int   `json:"max_length"`
				} `json:"fields"`
			} `json:"body"`
		} `json:"routes"`
	}
	kit.JSON(w.t, reply, &draft)
	for _, item := range draft.Routes {
		if item.ID != route || item.Body == nil {
			continue
		}
		for _, param := range item.Body.Fields {
			if param.Name == field && param.MaxLength != nil {
				return draft.Revision, *param.MaxLength
			}
		}
	}
	w.t.Fatalf("field %s of route %s not found in the draft: %s", field, route, reply.Body)
	return 0, 0
}

func TestRepeatedReviewsBecomeARecommendationThatOnlyEditsTheDraft(t *testing.T) {
	w := start(t)
	w.external("1.00")
	running := w.lab.Status().Running
	revision, limit := w.draftLimit("feedback-v1", "comment")
	if limit != 40 {
		t.Fatalf("setup: the comment limit is %d", limit)
	}
	longest := 0
	for i := 0; i < 6; i++ {
		comment := "the parcel arrived two days late but intact " + strings.Repeat("ok ", i+1)
		if len(comment) > longest {
			longest = len(comment)
		}
		if got := w.feedback(comment).Status; got/100 != 2 {
			t.Fatalf("observed feedback: status %d", got)
		}
	}
	w.settled(6)
	var found recommendation
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if open := w.recommendations("open"); len(open) == 1 {
			found = open[0]
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if found.ID == "" {
		t.Fatalf("no recommendation appeared after six agreeing reviews: %+v", w.recommendations("open"))
	}
	if found.Kind != "rule_may_be_too_strict" || found.RouteID != "feedback-v1" || found.Field != "comment" || found.Location != "body" {
		t.Fatalf("unexpected recommendation: %+v", found)
	}
	if found.Model.Provider != "celeris" || found.Model.Name != sim.ModelDecision || found.Evaluation.Reviews < 5 || found.Evaluation.Agreeing < 5 || found.Evaluation.SharePercent < 60 {
		t.Fatalf("the recommendation must show the model and the numbers behind it: %+v", found)
	}
	if len(found.Examples) == 0 || len(found.Examples) > 3 || !strings.Contains(strings.ToLower(found.ScoreNote), "not") {
		t.Fatalf("examples or the score warning are missing: %+v", found)
	}
	if !found.ProposedChange.Available || found.ProposedChange.Change == nil || found.ProposedChange.Change.Operation != "raise_max_length" || found.ProposedChange.Change.MaxLength != longest {
		t.Fatalf("want a proposal to raise the limit to %d, got %+v", longest, found.ProposedChange)
	}
	if after, same := w.draftLimit("feedback-v1", "comment"); after != revision || same != 40 {
		t.Fatalf("a recommendation changed the draft before anyone approved it: revision %d limit %d", after, same)
	}
	analyst := w.lab.Panel.Invite("security_analyst")
	if reply := analyst.Do("POST", w.ai("/recommendations/"+found.ID+"/approve"), map[string]any{}); reply.Status != http.StatusForbidden {
		t.Fatalf("an analyst approved a policy change: %d %s", reply.Status, reply.Body)
	}
	if reply := analyst.Do("POST", w.ai("/recommendations/"+found.ID+"/feedback"), map[string]any{"verdict": "useful", "note": "matches what support hears"}); reply.Status != http.StatusOK {
		t.Fatalf("feedback: %d %s", reply.Status, reply.Body)
	}
	approved := w.lab.Panel.Do("POST", w.ai("/recommendations/"+found.ID+"/approve"), map[string]any{})
	if approved.Status != http.StatusOK {
		t.Fatalf("approval: %d %s", approved.Status, approved.Body)
	}
	var result recommendation
	kit.JSON(t, approved, &result)
	if result.State != "approved" || result.DraftRevision == nil || result.Feedback == nil || result.Feedback.Verdict != "useful" {
		t.Fatalf("approval result: %+v", result)
	}
	after, raised := w.draftLimit("feedback-v1", "comment")
	if raised != longest || after != revision+1 || *result.DraftRevision != after {
		t.Fatalf("approval must edit exactly the draft: revision %d -> %d, limit %d", revision, after, raised)
	}
	if now := w.lab.Status().Running; now != running {
		t.Fatalf("approving a recommendation changed the running policy: %s -> %s", running, now)
	}
	if got := w.feedback(strings.Repeat("still refused by the running policy ", 2)); got.Status/100 != 2 {
		t.Fatalf("feedback after approval: status %d", got.Status)
	} else if record := w.lab.Record(got.Header.Get("X-Request-Id")); record.WouldAction != "block" {
		t.Fatalf("the running policy must keep its limit until a person publishes the draft: %+v", record)
	}
	again := w.lab.Panel.Do("POST", w.ai("/recommendations/"+found.ID+"/approve"), map[string]any{})
	if again.Status != http.StatusConflict || again.Code() != "RECOMMENDATION_CLOSED" {
		t.Fatalf("a second approval must be refused: %d %s", again.Status, again.Body)
	}
	if final, limit := w.draftLimit("feedback-v1", "comment"); final != after || limit != longest {
		t.Fatalf("a refused second approval changed the draft: revision %d limit %d", final, limit)
	}
}

func TestDraftAssistanceUsesTheDraftingModelOnlyWithItsOwnConsent(t *testing.T) {
	w := start(t)
	marks := markers(t)
	text := "Search products by name. The parameter q is a required text of at most 100 characters. Contact " + marks["email"] + " for questions."
	ask := func() (int, map[string]any, []byte) {
		reply := w.lab.Panel.Do("POST", w.lab.Policy("/assist/text"), map[string]string{"text": text, "id": "search-v1", "method": "GET", "path": "/search"})
		var out struct {
			Assist map[string]any `json:"assist"`
		}
		if reply.Status == http.StatusOK {
			kit.JSON(t, reply, &out)
		}
		return reply.Status, out.Assist, reply.Body
	}
	w.external("1.00")
	status, assist, body := ask()
	if status != http.StatusOK || assist == nil || assist["used"] != false || assist["reason"] != "DRAFT_ASSIST_DISABLED" {
		t.Fatalf("traffic review consent must not enable drafting: %d %s", status, body)
	}
	if calls := kit.ModelSimState(t, 0).Calls[sim.EndpointDraft]; calls != 0 {
		t.Fatalf("the drafting model was called without consent: %d calls", calls)
	}
	w.must(map[string]any{"traffic_review": false, "sampling": sampling(0, 0), "draft_assist": true})
	revision, _ := w.draftLimit("feedback-v1", "comment")
	status, assist, body = ask()
	if status != http.StatusOK || assist == nil || assist["used"] != true || assist["provider"] != "celeris" || assist["model"] != sim.ModelDraft {
		t.Fatalf("drafting consent alone must be enough for drafting: %d %s", status, body)
	}
	if cost, _ := assist["cost"].(string); nano(t, cost) <= 0 {
		t.Fatalf("a real draft call must have a measured cost: %v", assist["cost"])
	}
	state := kit.ModelSimState(t, 5)
	if state.Calls[sim.EndpointDraft] != 1 || state.Calls[sim.EndpointDecision] != 0 || state.KeyLeaks != 0 {
		t.Fatalf("want exactly one drafting call and no decision call: %v", state.Calls)
	}
	call := state.Requests[len(state.Requests)-1]
	var sent struct {
		Model          string `json:"model"`
		ResponseFormat struct {
			Type string `json:"type"`
		} `json:"response_format"`
		Messages []struct {
			Role string `json:"role"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(call.Body), &sent); err != nil {
		t.Fatalf("draft request is not JSON: %v", err)
	}
	if call.Path != sim.PathDraft || !call.KeyMatched || call.KeyInBody || sent.Model != sim.ModelDraft || sent.ResponseFormat.Type != "json_schema" || len(sent.Messages) == 0 {
		t.Fatalf("draft request does not follow the provider contract: %+v", call)
	}
	if strings.Contains(call.Body, marks["email"]) {
		t.Fatal("an address inside the description reached the provider unmasked")
	}
	if after, _ := w.draftLimit("feedback-v1", "comment"); after != revision {
		t.Fatalf("draft assistance saved something by itself: revision %d -> %d", revision, after)
	}
	spent := nano(t, w.status().Spent)
	if spent <= 0 {
		t.Fatal("the draft call was not booked against the organisation's cap")
	}
	kit.ModelSimKnob(t, "malformed", map[string]any{"endpoint": sim.EndpointDraft, "kind": sim.KindSchemaInvalid, "count": 1})
	status, assist, body = ask()
	if status != http.StatusOK || assist == nil || assist["used"] != false || assist["route"] != nil {
		t.Fatalf("a draft that fails the schema must be discarded while the local draft still answers: %d %s", status, body)
	}
	w.must(map[string]any{"draft_assist": false})
	before := kit.ModelSimState(t, 0).Calls[sim.EndpointDraft]
	if status, assist, body = ask(); status != http.StatusOK || assist["used"] != false {
		t.Fatalf("drafting continued after the consent was withdrawn: %d %s", status, body)
	}
	if after := kit.ModelSimState(t, 0).Calls[sim.EndpointDraft]; after != before {
		t.Fatalf("the drafting model was called after the consent was withdrawn: %d -> %d", before, after)
	}
}

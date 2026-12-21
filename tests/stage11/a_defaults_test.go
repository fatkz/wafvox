package stage11

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"wafcore/tests/kit"
)

func TestFirstInstallSendsNothingAnywhere(t *testing.T) {
	w := start(t)
	reply := w.lab.Panel.Do("GET", w.ai("/settings"), nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("settings: %d %s", reply.Status, reply.Body)
	}
	var settings struct {
		Provider         string `json:"provider"`
		ExternalCalls    bool   `json:"external_calls"`
		PrivacyConfirmed bool   `json:"privacy_confirmed"`
		PrivacyBasis     string `json:"privacy_basis"`
		DraftAssist      bool   `json:"draft_assist"`
		TrafficReview    bool   `json:"traffic_review"`
		MonthlyCap       string `json:"monthly_cap"`
		Sampling         struct {
			Enabled bool `json:"enabled"`
			Random  int  `json:"random_per_million"`
			Unsure  int  `json:"uncertain_per_million"`
		} `json:"sampling"`
	}
	kit.JSON(t, reply, &settings)
	if settings.Provider != "local" || settings.ExternalCalls || settings.PrivacyConfirmed || settings.DraftAssist || settings.TrafficReview || nano(t, settings.MonthlyCap) != 0 || settings.Sampling.Enabled || settings.Sampling.Random != 0 || settings.Sampling.Unsure != 0 {
		t.Fatalf("first-install defaults are not safe: %s", reply.Body)
	}
	if settings.PrivacyBasis != "self_declared" {
		t.Fatalf("the privacy confirmation must be shown as a declaration, got %q", settings.PrivacyBasis)
	}
	if strings.Contains(string(reply.Body), kit.Secret(t, "aisim/api_key")) {
		t.Fatal("the settings answer carries the provider key")
	}
	for i := 0; i < 30; i++ {
		if got := w.search("garden hose").Status; got != http.StatusOK {
			t.Fatalf("search %d: status %d", i, got)
		}
	}
	for i := 0; i < 10; i++ {
		if got := w.feedback(strings.Repeat("long comment ", 8)).Status; got/100 != 2 {
			t.Fatalf("observed feedback %d: status %d", i, got)
		}
	}
	time.Sleep(6 * time.Second)
	if agent := w.agent(); agent.Active || agent.Stats.Offered != 0 || agent.Stats.Sent != 0 {
		t.Fatalf("the agent sampled although review is off: %+v", agent)
	}
	state := w.status()
	if state.Connection != "disabled" || state.QueueDepth != 0 || nano(t, state.Spent) != 0 || nano(t, state.Reserved) != 0 {
		t.Fatalf("status must show a disabled, empty review: %+v", state)
	}
	for name, count := range state.Reviews {
		if count != 0 {
			t.Fatalf("review state %s has %d entries although review is off", name, count)
		}
	}
	if items, _ := w.samples(); len(items) != 0 {
		t.Fatalf("samples were stored although review is off: %+v", items)
	}
	if calls := totalCalls(kit.ModelSimState(t, 0)); calls != 0 {
		t.Fatalf("%d calls reached the provider with first-install defaults", calls)
	}
}

func TestLocalReviewWorksWithoutAnyOutboundCall(t *testing.T) {
	w := start(t)
	w.local()
	terms := []string{"garden hose", "copper kettle", "wool blanket", "desk lamp", "walking boots"}
	for _, term := range terms {
		if got := w.search(term).Status; got != http.StatusOK {
			t.Fatalf("search %q: status %d", term, got)
		}
	}
	long := strings.Repeat("the delivery was slow ", 3)
	for i := 0; i < 3; i++ {
		if got := w.feedback(long).Status; got/100 != 2 {
			t.Fatalf("observed feedback: status %d", got)
		}
	}
	items := w.settled(len(terms) + 3)
	seen := map[string]int{}
	for _, item := range items {
		if item.State != "reviewed" || item.Provider != "local" || nano(t, item.Cost) != 0 || len(item.Scores) == 0 {
			t.Fatalf("a local review must finish at zero cost with scores: %+v", item)
		}
		for name, score := range item.Scores {
			if score < 0 || score > 1 {
				t.Fatalf("score %s=%v is outside 0..1", name, score)
			}
		}
		seen[item.Trigger+" "+item.RouteID+" "+item.Field.Name]++
	}
	if seen["random search-v1 q"] != len(terms) || seen["uncertain feedback-v1 comment"] != 3 {
		t.Fatalf("unexpected sample mix: %v", seen)
	}
	state := w.status()
	if state.Connection != "local" || nano(t, state.Spent) != 0 || state.Reviews["reviewed"] != len(terms)+3 {
		t.Fatalf("status after local review: %+v", state)
	}
	if calls := totalCalls(kit.ModelSimState(t, 0)); calls != 0 {
		t.Fatalf("%d calls reached the provider although the provider is local", calls)
	}
	w.must(map[string]any{"sampling": sampling(0, 0)})
	w.active(false)
	before := w.agent().Stats.Accepted
	for i := 0; i < 10; i++ {
		w.search("after switching off")
	}
	time.Sleep(3 * time.Second)
	if after := w.agent().Stats.Accepted; after != before {
		t.Fatalf("the agent kept sampling after the organisation switched it off: %d -> %d", before, after)
	}
	if again, _ := w.samples(); len(again) != len(items) {
		t.Fatalf("samples arrived after sampling was switched off: %d -> %d", len(items), len(again))
	}
}

func TestReviewNeverChangesWhatTheGatewayDecides(t *testing.T) {
	w := start(t)
	w.local()
	attack := w.lab.Send("GET", "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", nil, nil)
	if attack.Status != http.StatusForbidden {
		t.Fatalf("attack: status %d", attack.Status)
	}
	tooLong := w.search(strings.Repeat("x", 140))
	if tooLong.Status != http.StatusBadRequest {
		t.Fatalf("over-long search: status %d", tooLong.Status)
	}
	fine := w.search("sim-hostile words do not matter to the gateway")
	if fine.Status != http.StatusOK {
		t.Fatalf("a valid search must pass whatever a model might say later: status %d", fine.Status)
	}
	items := w.settled(2)
	for _, item := range items {
		if strings.Contains(item.Excerpt, "<script>") {
			t.Fatalf("a security block was sampled: %+v", item)
		}
	}
	again := w.search("sim-hostile words do not matter to the gateway")
	if again.Status != http.StatusOK {
		t.Fatalf("a finished review changed the live decision: status %d", again.Status)
	}
}

package stage11

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"testing"

	"wafcore/tests/cmd/aisim/sim"
	"wafcore/tests/kit"
)

func TestSwitchingToTheProviderNeedsEveryConsentSeparately(t *testing.T) {
	w := start(t)
	steps := []struct {
		change map[string]any
		code   string
	}{
		{map[string]any{"provider": "celeris"}, "EXTERNAL_CALLS_REQUIRED"},
		{map[string]any{"provider": "celeris", "external_calls": true}, "ACKNOWLEDGEMENT_REQUIRED"},
		{map[string]any{"provider": "celeris", "external_calls": true, "acknowledgement": "yes"}, "ACKNOWLEDGEMENT_REQUIRED"},
		{map[string]any{"provider": "celeris", "external_calls": true, "acknowledgement": acknowledgement}, "PRIVACY_CONFIRMATION_REQUIRED"},
		{map[string]any{"provider": "celeris", "external_calls": true, "acknowledgement": acknowledgement, "privacy_confirmed": true}, "MONTHLY_CAP_REQUIRED"},
		{map[string]any{"provider": "celeris", "external_calls": true, "acknowledgement": acknowledgement, "privacy_confirmed": true, "monthly_cap": "0"}, "MONTHLY_CAP_REQUIRED"},
	}
	for index, step := range steps {
		reply := w.put(step.change)
		if reply.Status/100 == 2 || reply.Code() != step.code {
			t.Fatalf("step %d: want refusal %s, got %d %s", index, step.code, reply.Status, reply.Body)
		}
	}
	var view struct {
		Provider      string `json:"provider"`
		ExternalCalls bool   `json:"external_calls"`
	}
	kit.JSON(t, w.lab.Panel.Do("GET", w.ai("/settings"), nil), &view)
	if view.Provider != "local" || view.ExternalCalls {
		t.Fatalf("a refused change left traces: %+v", view)
	}
	analyst := w.lab.Panel.Invite("security_analyst")
	full := map[string]any{"provider": "celeris", "external_calls": true, "acknowledgement": acknowledgement, "privacy_confirmed": true, "monthly_cap": "1.00"}
	if reply := analyst.Do("PUT", w.ai("/settings"), full); reply.Status != http.StatusForbidden {
		t.Fatalf("an analyst changed the provider settings: %d %s", reply.Status, reply.Body)
	}
	if reply := analyst.Do("GET", w.ai("/settings"), nil); reply.Status != http.StatusOK {
		t.Fatalf("an analyst must be able to read the settings: %d", reply.Status)
	}
	w.must(full)
	if state := w.status(); state.Provider != "celeris" || !state.KeyInstalled || state.Connection != "disabled" {
		t.Fatalf("the provider is configured but no use was consented to, so the connection must stay disabled: %+v", state)
	}
	if calls := totalCalls(kit.ModelSimState(t, 0)); calls != 0 {
		t.Fatalf("changing settings alone made %d provider calls", calls)
	}
}

func TestReviewThroughTheProviderFollowsTheContractAndMeasuresRealUsage(t *testing.T) {
	w := start(t)
	w.external("1.00")
	if got := w.search(sim.MarkerHostile + " garden hose").Status; got != http.StatusOK {
		t.Fatalf("search: status %d", got)
	}
	if got := w.search("plain copper kettle").Status; got != http.StatusOK {
		t.Fatalf("search: status %d", got)
	}
	items := w.settled(2)
	highest := map[string]float64{}
	for _, item := range items {
		if item.State != "reviewed" || item.Provider != "celeris" || item.Model != sim.ModelDecision || len(item.Scores) == 0 {
			t.Fatalf("review did not come from the decision model: %+v", item)
		}
		names := make([]string, 0, len(item.Scores))
		for name := range item.Scores {
			names = append(names, name)
		}
		sort.Strings(names)
		highest[item.Excerpt] = item.Scores[names[0]]
	}
	if highest[sim.MarkerHostile+" garden hose"] != sim.ScoreHostile || highest["plain copper kettle"] != sim.ScoreBaseline {
		t.Fatalf("scores were not taken from the provider answer: %v", highest)
	}
	state := kit.ModelSimState(t, 10)
	if decisionCalls(state) != 2 || state.Calls[sim.EndpointDraft] != 0 || state.Unauthorized != 0 || state.KeyLeaks != 0 {
		t.Fatalf("unexpected provider traffic: calls %v unauthorized %d key leaks %d", state.Calls, state.Unauthorized, state.KeyLeaks)
	}
	var tokens int64
	for _, call := range state.Requests {
		if call.Endpoint != sim.EndpointDecision {
			continue
		}
		if call.Method != http.MethodPost || call.Path != sim.PathDecision || call.Host != "inference.celeris.ai" || !call.KeyMatched || call.KeyInBody || call.Status != http.StatusOK {
			t.Fatalf("request does not follow the provider contract: %+v", call)
		}
		var body struct {
			Model     string          `json:"model"`
			State     json.RawMessage `json:"state"`
			Questions map[string]struct {
				Type         string `json:"type"`
				Instructions string `json:"instructions"`
			} `json:"questions"`
		}
		if err := json.Unmarshal([]byte(call.Body), &body); err != nil {
			t.Fatalf("request body is not JSON: %v", err)
		}
		if body.Model != sim.ModelDecision || len(body.State) == 0 || len(body.Questions) == 0 {
			t.Fatalf("request lacks model, state or questions: %s", call.Body)
		}
		for name, question := range body.Questions {
			if question.Type != "noul" || strings.TrimSpace(question.Instructions) == "" {
				t.Fatalf("question %s is not a named yes/no question: %+v", name, question)
			}
			if strings.Contains(question.Instructions, "garden hose") || strings.Contains(question.Instructions, "copper kettle") {
				t.Fatalf("field text was placed inside the instructions of question %s", name)
			}
		}
		tokens += call.Usage.InputTokens
	}
	spent := nano(t, w.status().Spent)
	if tokens == 0 || spent != tokens*nanoPerToken {
		t.Fatalf("spending must come from the usage the provider reported: %d tokens, %d nano USD", tokens, spent)
	}
	var total int64
	for _, item := range items {
		total += nano(t, item.Cost)
	}
	if total != spent {
		t.Fatalf("per-sample costs (%d) do not add up to the month's spending (%d)", total, spent)
	}
	million := int64(250_000)
	kit.ModelSimKnob(t, "usage", map[string]any{"endpoint": sim.EndpointDecision, "input_tokens": million})
	if got := w.search("usage reported by the provider").Status; got != http.StatusOK {
		t.Fatalf("search: status %d", got)
	}
	w.settled(3)
	if after := nano(t, w.status().Spent); after-spent != million*nanoPerToken {
		t.Fatalf("a call reported as %d input tokens must cost exactly %d nano USD, got %d", million, million*nanoPerToken, after-spent)
	}
}

func TestSwitchingExternalCallsOffStopsCallsAtOnce(t *testing.T) {
	w := start(t)
	w.external("1.00")
	w.search("first term")
	w.settled(1)
	before := decisionCalls(kit.ModelSimState(t, 0))
	if before != 1 {
		t.Fatalf("want one provider call, saw %d", before)
	}
	w.must(map[string]any{"external_calls": false})
	w.active(false)
	for i := 0; i < 5; i++ {
		w.search("after the switch")
	}
	if state := w.status(); state.Connection != "disabled" {
		t.Fatalf("connection must be disabled once external calls are off: %+v", state)
	}
	if after := decisionCalls(kit.ModelSimState(t, 0)); after != before {
		t.Fatalf("provider calls continued after external calls were switched off: %d -> %d", before, after)
	}
}

package stage05

import (
	"encoding/json"
	"net/http"
	"testing"

	"wafcore/internal/ids"
	"wafcore/tests/kit"
)

type reviewStatus struct {
	Active bool `json:"active"`
}

func reviewSwitches(t *testing.T) (int, int) {
	t.Helper()
	agents := len(kit.APIURLs(t))
	active := 0
	for index := range agents {
		reply := kit.Admin(t, index, http.MethodGet, "/internal/v1/review", nil)
		if reply.Status == http.StatusNotFound {
			continue
		}
		if reply.Status != http.StatusOK {
			t.Fatalf("review status of agent %d: %d %s", index, reply.Status, reply.Body)
		}
		var status reviewStatus
		kit.JSON(t, reply, &status)
		if status.Active {
			active++
		}
	}
	return active, agents
}

func reviewStateAllowed(t *testing.T, where, state string, activeBefore, activeAfter, agents int) {
	t.Helper()
	switch state {
	case "disabled":
		if activeBefore == agents && activeAfter == agents {
			t.Fatalf("%s: review is on for every agent, yet the state is disabled", where)
		}
	case "not_selected", "queued":
		if activeBefore == 0 && activeAfter == 0 {
			t.Fatalf("%s: review is off for every agent, yet the state is %s", where, state)
		}
	default:
		t.Fatalf("%s: state %q is outside the contract", where, state)
	}
}

func TestDecisionReportsTheReviewStateOfTheSite(t *testing.T) {
	bases := kit.APIURLs(t)
	before, agents := reviewSwitches(t)
	states := []string{}
	for _, base := range bases {
		body := check(ids.New("req_"), "GET", "/search", [][2]string{{"q", "garden chairs"}}, "")
		first := decide(t, base, body)
		if first.Action != "allow" {
			t.Fatalf("plain search was not allowed: %+v", first)
		}
		again := kit.API(t, decider, bases[0], http.MethodPost, "/v1/decide", body)
		var replayed struct {
			DecisionID string `json:"decision_id"`
			ModelState string `json:"model_state"`
		}
		kit.JSON(t, again, &replayed)
		if again.Status != http.StatusOK || replayed.DecisionID != first.DecisionID || replayed.ModelState != first.ModelState {
			t.Fatalf("a replay changed the review state: %s, first %+v", again.Body, first)
		}
		states = append(states, first.ModelState)
		refused := decide(t, base, check(ids.New("req_"), "GET", "/nowhere", nil, ""))
		if refused.Action != "block" || refused.ModelState == "queued" {
			t.Fatalf("a request for an unknown route was queued for review: %+v", refused)
		}
		states = append(states, refused.ModelState)
	}
	after, _ := reviewSwitches(t)
	for _, state := range states {
		reviewStateAllowed(t, "decision API", state, before, after, agents)
	}
}

func TestInlineRecordReportsTheReviewStateOfTheSite(t *testing.T) {
	before, agents := reviewSwitches(t)
	reply := inline(t, http.MethodGet, "/search?q=garden+chairs", nil, nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("plain search through the agent: %d %s", reply.Status, reply.Body)
	}
	id := reply.Header.Get("X-Request-Id")
	if id == "" {
		t.Fatal("the agent did not name the request")
	}
	var record struct {
		Action     string `json:"action"`
		ModelState string `json:"model_state"`
	}
	found := false
	for index := range agents {
		stored := kit.Admin(t, index, http.MethodGet, "/internal/v1/decisions/"+id, nil)
		if stored.Status != http.StatusOK {
			continue
		}
		if err := json.Unmarshal(stored.Body, &record); err != nil {
			t.Fatalf("decision record is not JSON: %v", err)
		}
		found = true
		break
	}
	if !found {
		t.Fatalf("decision record %s was not found on any agent", id)
	}
	after, _ := reviewSwitches(t)
	if record.Action != "allow" {
		t.Fatalf("record: %+v", record)
	}
	reviewStateAllowed(t, "inline record", record.ModelState, before, after, agents)
}

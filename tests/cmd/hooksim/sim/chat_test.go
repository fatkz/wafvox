package sim

import (
	"net/http"
	"strings"
	"testing"
)

const (
	slackSample = `{"text":"wafvox: critical alert firing","blocks":[{"type":"header","text":{"type":"plain_text","text":"A series of critical refusals was recorded"}}]}`
	teamsSample = `{"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","content":{"type":"AdaptiveCard","version":"1.4","body":[{"type":"TextBlock","text":"Alert"}]}}]}`
)

func TestChatMessagesAreReceivedLikeTheProvidersAnswer(t *testing.T) {
	r := build(t, Options{}, true)
	plain := map[string]string{"Content-Type": "application/json"}
	slack := r.post(PathSlack+"T0/B0/token", plain, []byte(slackSample))
	if slack.err != nil || slack.status != http.StatusOK || slack.body != "ok" {
		t.Fatalf("an unsigned Slack message should be answered like Slack does, got %d %q %v", slack.status, slack.body, slack.err)
	}
	record := r.last()
	if record.Provider != ProviderSlack || record.Outcome != OutcomeAccepted || record.Signed || record.Body != slackSample || record.Path != PathSlack+"T0/B0/token" {
		t.Fatalf("the Slack message should be recorded as accepted, unsigned and complete: %+v", record)
	}
	teams := r.post(PathTeams+"workflows/one", plain, []byte(teamsSample))
	if teams.err != nil || teams.status != http.StatusAccepted {
		t.Fatalf("a Teams card should be answered with 202 like a workflow, got %d %q %v", teams.status, teams.body, teams.err)
	}
	if record := r.last(); record.Provider != ProviderTeams || record.Outcome != OutcomeAccepted {
		t.Fatalf("the Teams card should be recorded as accepted: %+v", record)
	}
	cases := []struct {
		name string
		path string
		body string
	}{
		{"webhook payload sent to Slack", PathSlack + "x", `{"version":1,"event":"firing","alert":{"id":"alt_one"}}`},
		{"Slack message without text", PathSlack + "x", `{"blocks":[]}`},
		{"Slack message that is not JSON", PathSlack + "x", `text=hello`},
		{"Teams message without a card", PathTeams + "x", `{"type":"message","attachments":[]}`},
		{"Teams card of another content type", PathTeams + "x", `{"type":"message","attachments":[{"contentType":"text/html","content":{"type":"AdaptiveCard"}}]}`},
		{"Slack message sent to Teams", PathTeams + "x", slackSample},
	}
	for _, tc := range cases {
		answer := r.post(tc.path, plain, []byte(tc.body))
		if answer.status != http.StatusBadRequest {
			t.Fatalf("%s: should be answered with 400, got %d %q", tc.name, answer.status, answer.body)
		}
		if record := r.last(); record.Outcome != OutcomeRejected || record.Reason != ReasonPayload {
			t.Fatalf("%s: should be recorded as a rejected payload: %+v", tc.name, record)
		}
	}
	if knob := r.knob("fail", `{"status":503,"count":1}`); knob.status != http.StatusOK {
		t.Fatalf("fail knob was refused: %d %s", knob.status, knob.body)
	}
	if failed := r.post(PathSlack+"x", plain, []byte(slackSample)); failed.status != http.StatusServiceUnavailable {
		t.Fatalf("knobs should apply to chat paths as well, got %d", failed.status)
	}
	state, _ := r.state("")
	if state.Accepted != 2 || state.Rejected != len(cases) || state.Failed != 1 || strings.Contains(state.Deliveries[0].Reason, "signature") {
		t.Fatalf("counters should include chat messages: %+v", state)
	}
}

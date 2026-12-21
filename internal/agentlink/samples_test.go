package agentlink

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"wafcore/internal/aisample"
)

func TestSendSamplesAuthenticatesAsTheAgentAndReturnsTheSettings(t *testing.T) {
	f, link := start(t)
	id, err := link.Enroll(context.Background(), "CODE", "edge-1", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	sample := aisample.Sample{
		ID: "smp_01KCA0010025ABCDEFGHJKMNPQ", At: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), RouteID: "search-v1", PolicyVersion: "rev-7", Trigger: aisample.TriggerRandom,
		Field:   aisample.Field{Name: "q", Location: "query", Type: "string", Length: 3, Purpose: "Free text product search"},
		Excerpt: "pen",
		Outline: aisample.Outline{Method: "GET", Route: "/search", Params: []aisample.Shape{{Name: "q", Location: "query", Type: "string", Length: 3}}, Action: "allow", Reason: "POLICY_OK"},
	}
	settings, err := link.SendSamples(context.Background(), id, []aisample.Sample{sample})
	if err != nil {
		t.Fatal(err)
	}
	want := aisample.Sampling{Enabled: true, RandomPerMillion: 1000, UncertainPerMillion: 250000, PerMinute: 120, Queue: 64}
	if settings != want {
		t.Fatalf("settings = %+v, want %+v", settings, want)
	}
	last := f.bodies[len(f.bodies)-1]
	if f.peers[len(f.peers)-1] != id.AgentID || !strings.Contains(last, `"samples":[{"id":"smp_01KCA0010025ABCDEFGHJKMNPQ"`) || !strings.Contains(last, `"excerpt":"pen"`) {
		t.Fatalf("delivery request: peer %q body %s", f.peers[len(f.peers)-1], last)
	}
	if _, err := link.SendSamples(context.Background(), id, nil); err != nil {
		t.Fatal(err)
	}
	if last := f.bodies[len(f.bodies)-1]; last != `{"samples":[]}` {
		t.Fatalf("a settings poll must carry an empty list, got %s", last)
	}
}

func TestSendSamplesReportsARefusalWithoutSettings(t *testing.T) {
	f, link := start(t)
	id, err := link.Enroll(context.Background(), "CODE", "edge-1", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	f.status = 403
	settings, err := link.SendSamples(context.Background(), id, nil)
	var refused *Rejected
	if !errors.As(err, &refused) || refused.Status != 403 || settings != (aisample.Sampling{}) {
		t.Fatalf("want a refusal and empty settings, got %+v %v", settings, err)
	}
}

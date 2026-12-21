package agentcmd

import (
	"testing"
	"time"
)

func TestHandoverMovesTheDepartingAgentsTasksAndReportsOwnerlessOnes(t *testing.T) {
	b := newBench(t, true)
	b.connect("cf_search", 1)
	owner := "agent-one"
	b.tasks.Owned(func() string { return owner })
	first, code := b.apply("eeeeeeee-0000-4000-8000-00000000a001", "203.0.113.7", 10*time.Minute, Reference{ID: "cf_search", Version: 1})
	if code != "" {
		t.Fatalf("first restriction: %s", code)
	}
	if _, code := b.apply("eeeeeeee-0000-4000-8000-00000000a002", "203.0.113.8", 20*time.Minute, Reference{ID: "cf_search", Version: 1}); code != "" {
		t.Fatalf("second restriction: %s", code)
	}
	owner = "agent-two"
	if _, code := b.apply("eeeeeeee-0000-4000-8000-00000000a003", "203.0.113.9", 30*time.Minute, Reference{ID: "cf_search", Version: 1}); code != "" {
		t.Fatalf("third restriction: %s", code)
	}
	firstAction := first["actions"].([]any)[0].(map[string]any)["action_id"].(string)
	before, _, err := b.tasks.Get(t.Context(), "demo", "test", firstAction)
	if err != nil || before.Owner != "agent-one" {
		t.Fatalf("planned action owner %q, error %v", before.Owner, err)
	}
	if _, code := b.run(KindHandover, map[string]string{"from": "not valid", "to": ""}); code != "PAYLOAD_INVALID" {
		t.Fatalf("invalid owner was accepted: %q", code)
	}
	out, code := b.run(KindHandover, map[string]string{"from": "agent-one", "to": "agent-two"})
	if code != "" || out["owner"] != "agent-two" || out["moved"].(float64) != 2 || out["ownerless"].(float64) != 0 || out["truncated"] != false {
		t.Fatalf("hand-over: %q %v", code, out)
	}
	listed := out["tasks"].([]any)
	if len(listed) != 2 || listed[0].(map[string]any)["action_id"] != firstAction {
		t.Fatalf("handed-over tasks: %v", listed)
	}
	until, err := time.Parse(time.RFC3339Nano, out["until"].(string))
	if err != nil || !until.Equal(b.clock().Add(20*time.Minute)) {
		t.Fatalf("latest expiry %v, expected %s", out["until"], b.clock().Add(20*time.Minute))
	}
	after, _, err := b.tasks.Get(t.Context(), "demo", "test", firstAction)
	if err != nil || after.Owner != "agent-two" || !after.ExpiresAt.Equal(before.ExpiresAt) {
		t.Fatalf("action after the hand-over: owner %q expiry %s, expected agent-two %s", after.Owner, after.ExpiresAt, before.ExpiresAt)
	}
	again, code := b.run(KindHandover, map[string]string{"from": "agent-one", "to": "agent-two"})
	if code != "" || again["moved"].(float64) != 0 || again["until"] != nil {
		t.Fatalf("repeated hand-over: %q %v", code, again)
	}
	last, code := b.run(KindHandover, map[string]string{"from": "agent-two", "to": ""})
	if code != "" || last["owner"] != "" || last["moved"].(float64) != 3 || last["ownerless"].(float64) != 3 {
		t.Fatalf("hand-over without a successor: %q %v", code, last)
	}
	stats, err := b.tasks.Stats(t.Context(), "demo", "test")
	if err != nil || stats.Ownerless != 3 {
		t.Fatalf("ownerless count %d, error %v", stats.Ownerless, err)
	}
	adopted, code := b.run(KindHandover, map[string]string{"from": "", "to": "agent-three"})
	if code != "" || adopted["owner"] != "agent-three" || adopted["moved"].(float64) != 3 || adopted["ownerless"].(float64) != 0 {
		t.Fatalf("adoption: %q %v", code, adopted)
	}
}

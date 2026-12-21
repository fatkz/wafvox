package contract

import (
	"encoding/json"
	"testing"
)

func TestEveryExampleInTheContractMatchesItsSchema(t *testing.T) {
	doc := Load(t)
	if len(doc.Operations) != 5 {
		t.Fatalf("operation count %d", len(doc.Operations))
	}
	checked := 0
	for _, op := range doc.Operations {
		for kind, items := range op.Examples {
			name := op.Request
			if kind != "request" {
				name = op.Responses[kind]
			}
			for label, value := range items {
				if err := doc.Check(name, value); err != nil {
					t.Errorf("%s %s example %s: %v", op.ID, kind, label, err)
				}
				checked++
			}
		}
		for _, status := range []string{"400", "401", "403", "404", "409", "413", "429", "503"} {
			if op.Responses[status] != "Problem" {
				t.Errorf("%s response %s is not Problem: %q", op.ID, status, op.Responses[status])
			}
		}
	}
	if checked < 11 {
		t.Fatalf("validated example count %d", checked)
	}
}

func TestValidatorRejectsContractViolations(t *testing.T) {
	doc := Load(t)
	base := func(edit func(map[string]any)) []byte {
		var value map[string]any
		json.Unmarshal(doc.Operation(t, "decide").Examples["200"]["pageRange"], &value)
		edit(value)
		out, _ := json.Marshal(value)
		return out
	}
	cases := map[string][]byte{
		"deny decision without status":    base(func(v map[string]any) { delete(v, "client_status") }),
		"deny decision without rule":      base(func(v map[string]any) { delete(v, "rule_id") }),
		"deny in observe mode":            base(func(v map[string]any) { v["mode"] = "observe" }),
		"allow decision with status":      base(func(v map[string]any) { v["action"] = "allow"; v["would_action"] = "allow" }),
		"different advice in active mode": base(func(v map[string]any) { v["would_action"] = "allow" }),
		"deny decision with retry delay":  base(func(v map[string]any) { v["retry_after_seconds"] = 5 }),
		"undefined field":                 base(func(v map[string]any) { v["debug"] = true }),
		"429 for deny":                    base(func(v map[string]any) { v["client_status"] = 429 }),
		"invalid identifier":              base(func(v map[string]any) { v["decision_id"] = "short" }),
		"missing model state":             base(func(v map[string]any) { delete(v, "model_state") }),
	}
	for name, value := range cases {
		if err := doc.Check("Decision", value); err == nil {
			t.Errorf("%s was accepted: %s", name, value)
		}
	}
	requests := map[string]string{
		"address on unverified source":   `{"request_id":"req_000000000001","host":"shop.example.com","method":"GET","path":"/search","query":[],"client":{"source":"unverified","address":"192.0.2.1"},"coverage":"no_body"}`,
		"missing address":                `{"request_id":"req_000000000001","host":"shop.example.com","method":"GET","path":"/search","query":[],"client":{"source":"socket"},"coverage":"no_body"}`,
		"complete coverage without body": `{"request_id":"req_000000000001","host":"shop.example.com","method":"GET","path":"/search","query":[],"client":{"source":"socket","address":"192.0.2.1"},"coverage":"complete_json"}`,
		"body with no-body coverage":     `{"request_id":"req_000000000001","host":"shop.example.com","method":"GET","path":"/search","query":[],"client":{"source":"socket","address":"192.0.2.1"},"coverage":"no_body","body":{}}`,
		"invalid address":                `{"request_id":"req_000000000001","host":"shop.example.com","method":"GET","path":"/search","query":[],"client":{"source":"socket","address":"999.1.1.1"},"coverage":"no_body"}`,
	}
	for name, value := range requests {
		if err := doc.Check("CheckRequest", []byte(value)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := doc.Check("Outcome", []byte(`{"event_id":"evt_000000000001","decision_id":"dec_000000000001","request_id":"req_000000000001","applied":"allow","observed_at":"2026-12-16T13:21:23Z"}`)); err == nil {
		t.Error("outcome without a status code was accepted")
	}
	if err := doc.Check("Action", []byte(`{"action_id":"act_000000000001","provider":"local","route_id":"search-v1","state":"confirmed","expires_at":"2026-12-16T13:32:00Z"}`)); err == nil {
		t.Error("confirmed state without verification details was accepted")
	}
}

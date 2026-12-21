package decisionapi_test

import (
	"encoding/json"
	"strings"
	"testing"
)

func gapRequest(id string, mutate func(map[string]any)) string {
	doc := map[string]any{
		"request_id": id, "host": "shop.example.com", "method": "GET", "path": "/search",
		"query":  []any{map[string]any{"name": "q", "value": "pen"}},
		"client": map[string]any{"source": "socket", "address": "192.0.2.25"}, "coverage": "no_body",
	}
	if mutate != nil {
		mutate(doc)
	}
	out, _ := json.Marshal(doc)
	return string(out)
}

func TestPathLengthIsCountedInCharacters(t *testing.T) {
	f := build(t)
	within := "/" + strings.Repeat("é", 2047)
	if len(within) <= 2048 {
		t.Fatal("the sample path must be longer than the limit in bytes")
	}
	accepted := call(f.service, "adapter", "POST", "/v1/decide", gapRequest(unique("req"), func(d map[string]any) { d["path"] = within }))
	if accepted.status != 200 {
		t.Fatalf("a path of 2048 characters was refused: %d %s", accepted.status, accepted.body)
	}
	if action := accepted.fields(t)["action"]; action != "block" {
		t.Fatalf("an unknown long path was not blocked by the decision: %s", accepted.body)
	}
	plain := call(f.service, "adapter", "POST", "/v1/decide", gapRequest(unique("req"), func(d map[string]any) { d["path"] = "/" + strings.Repeat("a", 2047) }))
	if plain.status != 200 {
		t.Fatalf("a single-byte path of 2048 characters was refused: %d %s", plain.status, plain.body)
	}
	over := "/" + strings.Repeat("é", 2048)
	expectProblem(t, call(f.service, "adapter", "POST", "/v1/decide", gapRequest(unique("req"), func(d map[string]any) { d["path"] = over })), 400, "PATH_INVALID", false)
}

func TestSubjectRefMustBeALowercaseDigest(t *testing.T) {
	f := build(t)
	with := func(id, subject string) string {
		return gapRequest(id, func(d map[string]any) {
			d["client"] = map[string]any{"source": "socket", "address": "192.0.2.25", "subject_ref": subject}
		})
	}
	valid := strings.Repeat("a1", 32)
	id := unique("req")
	if got := call(f.service, "adapter", "POST", "/v1/decide", with(id, valid)); got.status != 200 {
		t.Fatalf("a valid subject reference was refused: %d %s", got.status, got.body)
	}
	expectProblem(t, call(f.service, "adapter", "POST", "/v1/decide", with(id, strings.Repeat("b2", 32))), 409, "REQUEST_ID_CONFLICT", false)
	for name, subject := range map[string]string{
		"raw account name": "customer-4711",
		"too short":        strings.Repeat("a", 63),
		"too long":         strings.Repeat("a", 65),
		"upper case":       strings.Repeat("A1", 32),
		"not hexadecimal":  strings.Repeat("g1", 32),
		"empty":            "",
	} {
		t.Run(name, func(t *testing.T) {
			expectProblem(t, call(f.service, "adapter", "POST", "/v1/decide", with(unique("req"), subject)), 400, "CLIENT_INVALID", false)
		})
	}
}

func TestClientAddressAcceptsIPv6WithoutAZone(t *testing.T) {
	f := build(t)
	with := func(source, address string) string {
		return gapRequest(unique("req"), func(d map[string]any) {
			d["client"] = map[string]any{"source": source, "address": address}
		})
	}
	for _, address := range []string{"2001:db8::25", "2001:0db8:0000:0000:0000:0000:0000:0025", "::1", "::ffff:192.0.2.25"} {
		for _, source := range []string{"socket", "trusted_proxy"} {
			got := call(f.service, "adapter", "POST", "/v1/decide", with(source, address))
			if got.status != 200 || got.fields(t)["action"] != "allow" {
				t.Fatalf("IPv6 address %s from %s: %d %s", address, source, got.status, got.body)
			}
		}
	}
	for _, address := range []string{"fe80::1%eth0", "2001:db8::25/64", "[2001:db8::25]", "2001:db8::25:443:1:2:3:4:5", "2001:db8:::25"} {
		expectProblem(t, call(f.service, "adapter", "POST", "/v1/decide", with("socket", address)), 400, "CLIENT_INVALID", false)
	}
}

func TestQueryNameIsLimitedTo128Characters(t *testing.T) {
	f := build(t)
	with := func(name string) string {
		return gapRequest(unique("req"), func(d map[string]any) {
			d["query"] = []any{map[string]any{"name": "q", "value": "pen"}, map[string]any{"name": name, "value": "1"}}
		})
	}
	for _, name := range []string{strings.Repeat("n", 128), strings.Repeat("\u015f", 128)} {
		if got := call(f.service, "adapter", "POST", "/v1/decide", with(name)); got.status != 200 {
			t.Fatalf("a query name of 128 characters was refused: %d %s", got.status, got.body)
		}
	}
	for _, name := range []string{strings.Repeat("n", 129), strings.Repeat("\u015f", 129)} {
		expectProblem(t, call(f.service, "adapter", "POST", "/v1/decide", with(name)), 400, "QUERY_INVALID", false)
	}
}

func TestOversizedBodyIsRefusedOnEveryPostOperation(t *testing.T) {
	f := build(t)
	seeded := seedAction(t, f, "600")
	padding := strings.Repeat("a", 64<<10)
	cases := []struct {
		identity, path, body string
	}{
		{"adapter", "/v1/check-response", `{"request_id":"req_01KCA0010025","parent_decision_id":"dec_01KCA0010025","status":200,"media_type":"application/json","body":{"note":"` + padding + `"}}`},
		{"adapter", "/v1/outcomes", `{"event_id":"evt_01KCA0010025","decision_id":"dec_01KCA0010025","request_id":"req_01KCA0010025","applied":"allow","http_status":200,"observed_at":"2026-12-16T13:21:23Z","note":"` + padding + `"}`},
		{"operator", "/v1/actions/" + seeded.ActionID + "/revoke", `{"operation_id":"` + unique("op") + `","reason":"` + padding + `"}`},
	}
	for _, c := range cases {
		expectProblem(t, call(f.service, c.identity, "POST", c.path, c.body), 413, "BODY_TOO_LARGE", false)
		if got := call(f.service, c.identity, "POST", c.path, c.body[:64<<10]); got.status == 413 {
			t.Fatalf("%s: a body of exactly 64 KiB was refused as too large", c.path)
		}
	}
	got := call(f.service, "operator", "GET", "/v1/actions/"+seeded.ActionID, "")
	if got.status != 200 || got.fields(t)["state"] != "pending" {
		t.Fatalf("an oversized revoke changed the action: %d %s", got.status, got.body)
	}
}

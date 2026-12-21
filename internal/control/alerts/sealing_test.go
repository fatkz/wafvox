package alerts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"strings"
	"testing"

	"wafcore/internal/control/core"
	"wafcore/tests/cmd/hooksim/sim"
)

func marks() (string, string) {
	return "path-" + strings.Repeat("k", 18), "query-" + strings.Repeat("q", 18)
}

func TestAddressOfAnEndpointIsSealedAndNeverKeptInClear(t *testing.T) {
	h := newHarness(t, receivers(2))
	web := h.serve()
	ctx := context.Background()
	pathMark, queryMark := marks()
	address := h.rcv[0].url + "/" + pathMark + "?key=" + queryMark
	answers := []reply{web.call(http.MethodPost, api(orgA, "/alert-webhooks"), orgA, core.RoleOwner, `{"url":"`+address+`"}`)}
	var created EndpointCreated
	answers[0].into(t, &created)
	if answers[0].status != http.StatusCreated || created.URL != "https://"+h.rcv[0].hostport+"/***" || created.Target != h.rcv[0].hostport {
		t.Fatalf("a view should show the target and a masked address: %d %q %q", answers[0].status, created.URL, created.Target)
	}
	if err := h.rcv[0].sim.SetSecret(created.Secret); err != nil {
		t.Fatal(err)
	}
	fire(h, orgA, "checkout")
	h.drain()
	arrived := h.rcv[0].accepted()
	if len(arrived) != 1 || arrived[0].Path != sim.PathHook+"/"+pathMark {
		t.Fatalf("the delivery should be sent to the full sealed address: %+v", h.rcv[0].state().Deliveries)
	}
	if tested, err := h.svc.TestEndpoint(ctx, owner(orgA), created.ID); err != nil || tested.State != DeliveryDelivered {
		t.Fatalf("a test delivery should reach the sealed address: %+v %v", tested, err)
	}
	twice := web.call(http.MethodPost, api(orgA, "/alert-webhooks"), orgA, core.RoleOwner, `{"url":"`+address+`"}`)
	if twice.status != http.StatusConflict || twice.code() != "WEBHOOK_DUPLICATE" {
		t.Errorf("the same address should be refused a second time: %d %q", twice.status, twice.code())
	}
	moved := h.rcv[1].url + "/" + pathMark + "-moved?key=" + queryMark
	change := web.call(http.MethodPatch, api(orgA, "/alert-webhooks/"+created.ID), orgA, core.RoleOwner, `{"url":"`+moved+`"}`)
	var changed EndpointView
	change.into(t, &changed)
	if change.status != http.StatusOK || changed.Target != h.rcv[1].hostport || changed.URL != "https://"+h.rcv[1].hostport+"/***" {
		t.Fatalf("a moved endpoint should show its new target: %d %+v", change.status, changed)
	}
	refused := web.call(http.MethodPatch, api(orgA, "/alert-webhooks/"+created.ID), orgA, core.RoleOwner, `{"url":"https://10.0.0.1/`+pathMark+`?key=`+queryMark+`"}`)
	malformed := web.call(http.MethodPost, api(orgA, "/alert-webhooks"), orgA, core.RoleOwner, `{"url":"http://hooks.example.com/`+pathMark+`?key=`+queryMark+`"}`)
	if refused.code() != "WEBHOOK_TARGET_FORBIDDEN" || malformed.code() != "WEBHOOK_URL_INVALID" {
		t.Fatalf("forbidden and malformed addresses should be refused: %s %s", refused.body, malformed.body)
	}
	rotation := web.call(http.MethodPost, api(orgA, "/alert-webhooks/"+created.ID+"/secret"), orgA, core.RoleOwner, "")
	var rotated EndpointCreated
	rotation.into(t, &rotated)
	if err := h.rcv[1].sim.SetSecret(rotated.Secret); err != nil {
		t.Fatal(err)
	}
	fire(h, orgA, "checkout", "login")
	h.drain()
	if arrived := h.rcv[1].accepted(); len(arrived) != 1 || arrived[0].Path != sim.PathHook+"/"+pathMark+"-moved" {
		t.Fatalf("after the move deliveries should go to the new sealed address: %+v", h.rcv[1].state().Deliveries)
	}
	stored, err := h.store.Endpoint(ctx, orgA, created.ID)
	if err != nil || stored.Target != h.rcv[1].hostport || len(stored.URLDigest) != sha256.Size || len(stored.SealedURL) < len(moved) {
		t.Fatalf("the stored endpoint should hold a clear target, a sealed address and a digest: %+v %v", stored, err)
	}
	dump := h.store.Dump(orgA)
	if !strings.Contains(dump, created.ID) || !strings.Contains(dump, h.rcv[1].hostport) || !strings.Contains(dump, "alert.webhook_update") || !strings.Contains(dump, `"Deliveries":[{`) {
		t.Fatalf("the dump should hold the endpoint, its target, the audit records and the deliveries: %s", dump)
	}
	answers = append(answers, twice, change, refused, malformed, rotation)
	bodies := ""
	for _, answer := range answers {
		bodies += string(answer.body)
	}
	surfaces := map[string]string{
		"store dump":       dump,
		"answers":          strings.ReplaceAll(strings.ReplaceAll(bodies, created.Secret, ""), rotated.Secret, ""),
		"endpoint list":    string(web.call(http.MethodGet, api(orgA, "/alert-webhooks"), orgA, core.RoleAnalyst, "").body),
		"delivery log":     string(web.call(http.MethodGet, api(orgA, "/alert-deliveries?limit=200"), orgA, core.RoleAnalyst, "").body),
		"alert list":       string(web.call(http.MethodGet, api(orgA, "/alerts"), orgA, core.RoleAnalyst, "").body),
		"audit trail":      mustJSON(t, h.store.AuditTrail(orgA)),
		"log output":       h.logs.String(),
		"mailbox":          mustJSON(t, h.mails(ownerA)),
		"delivery payload": arrived[0].Body,
	}
	for name, text := range surfaces {
		for _, piece := range []string{pathMark, queryMark, "key=", sim.PathHook, "moved"} {
			if strings.Contains(text, piece) {
				t.Fatalf("%s must not contain %q, a part of the path or query of the address", name, piece)
			}
		}
	}
}

func TestSealedAddressCannotBeSwappedOrMoved(t *testing.T) {
	h := newHarness(t, receivers(2), limited(func(l *Limits) { l.TestsPerMinute = 100 }))
	ctx := context.Background()
	one := h.endpoint(orgA, h.rcv[0])
	two := h.endpoint(orgA, h.rcv[1])
	foreign := h.named(orgB, h.rcv[0].url+"/other")
	get := func(org, id string) Endpoint {
		t.Helper()
		stored, err := h.store.Endpoint(ctx, org, id)
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	original, second, other := get(orgA, one.ID), get(orgA, two.ID), get(orgB, foreign.ID)
	put := func(change func(*Endpoint)) {
		t.Helper()
		_, err := h.store.UpdateEndpoint(ctx, orgA, one.ID, h.clock.Now(), func(current Endpoint) (Endpoint, AuditEntry, error) {
			restored := cloneEndpoint(original)
			change(&restored)
			return restored, AuditEntry{}, nil
		})
		if err != nil {
			t.Fatalf("the stored row could not be changed for the test: %v", err)
		}
	}
	tampering := []struct {
		name   string
		change func(*Endpoint)
	}{
		{"sealed signing value in the place of the address", func(e *Endpoint) { e.SealedURL = append([]byte(nil), original.Sealed...) }},
		{"sealed address in the place of the signing value", func(e *Endpoint) { e.Sealed = append([]byte(nil), original.SealedURL...) }},
		{"sealed address of another endpoint of the organisation", func(e *Endpoint) { e.SealedURL = append([]byte(nil), second.SealedURL...) }},
		{"sealed address of an endpoint of another organisation", func(e *Endpoint) { e.SealedURL = append([]byte(nil), other.SealedURL...) }},
		{"target that differs from the sealed address", func(e *Endpoint) { e.Target = h.rcv[1].hostport }},
		{"address in clear", func(e *Endpoint) { e.SealedURL = []byte(h.rcv[0].url) }},
		{"shortened sealed address", func(e *Endpoint) { e.SealedURL = e.SealedURL[:len(e.SealedURL)-1] }},
	}
	for _, tc := range tampering {
		put(tc.change)
		before, dialled := h.rcv[0].state().Received+h.rcv[1].state().Received, h.dials.count()
		result, err := h.svc.TestEndpoint(ctx, owner(orgA), one.ID)
		if err != nil || result.State != DeliveryFailed || result.ErrorClass != ErrorSecret || result.StatusClass != "" {
			t.Fatalf("%s: the delivery should be refused before it is sent: %+v %v", tc.name, result, err)
		}
		if after := h.rcv[0].state().Received + h.rcv[1].state().Received; after != before || h.dials.count() != dialled {
			t.Fatalf("%s: no receiver may be contacted", tc.name)
		}
	}
	put(func(*Endpoint) {})
	if result, err := h.svc.TestEndpoint(ctx, owner(orgA), one.ID); err != nil || result.State != DeliveryDelivered {
		t.Fatalf("the untouched row should deliver again: %+v %v", result, err)
	}
	if bytes.Contains(original.SealedURL, []byte(sim.PathHook)) || bytes.Equal(original.SealedURL, second.SealedURL) {
		t.Fatal("a sealed address must not contain the address")
	}
	if strings.Contains(h.logs.String(), sim.PathHook) {
		t.Fatal("a refused delivery must not write the address to the log")
	}
}

func TestSameAddressTwiceInOneOrganisationIsRefused(t *testing.T) {
	h := newHarness(t, limited(func(l *Limits) { l.Endpoints = 20 }))
	ctx := context.Background()
	pathMark, queryMark := marks()
	address := "https://hooks.example.com/in/" + pathMark + "?key=" + queryMark
	first := h.named(orgA, address)
	same := []string{
		address, "  " + address + " ", "https://HOOKS.Example.com/in/" + pathMark + "?key=" + queryMark,
		"https://hooks.example.com:443/in/" + pathMark + "?key=" + queryMark, "https://hooks.example.com./in/" + pathMark + "?key=" + queryMark,
		"HTTPS://hooks.example.com/in/" + pathMark + "?key=" + queryMark,
	}
	for _, variant := range same {
		_, err := h.svc.CreateEndpoint(ctx, owner(orgA), EndpointInput{URL: variant})
		if err == nil || CodeOf(err) != "WEBHOOK_DUPLICATE" {
			t.Fatalf("%q is the address of an existing endpoint and should be refused, got %v", variant, err)
		}
	}
	different := []string{
		"https://hooks.example.com/in/" + pathMark + "?key=" + queryMark + "2", "https://hooks.example.com/in/" + pathMark, "https://hooks.example.com/in/" + pathMark + "/",
		"https://hooks.example.com:8443/in/" + pathMark + "?key=" + queryMark, "https://other.example.com/in/" + pathMark + "?key=" + queryMark,
		"https://hooks.example.com/In/" + pathMark + "?key=" + queryMark,
	}
	created := []EndpointCreated{}
	for _, variant := range different {
		created = append(created, h.named(orgA, variant))
	}
	foreign := h.named(orgB, address)
	_, err := h.svc.UpdateEndpoint(ctx, owner(orgA), created[0].ID, EndpointPatch{URL: ptr(address)})
	wantCode(t, err, "WEBHOOK_DUPLICATE")
	if _, err := h.svc.UpdateEndpoint(ctx, owner(orgA), first.ID, EndpointPatch{URL: ptr(same[2]), Enabled: ptr(false)}); err != nil {
		t.Fatalf("an endpoint may be given its own address again: %v", err)
	}
	mine, theirs := h.store.Endpoint, h.store.Endpoint
	storedA, errA := mine(ctx, orgA, first.ID)
	storedB, errB := theirs(ctx, orgB, foreign.ID)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	plain := sha256.Sum256([]byte(address))
	if len(storedA.URLDigest) != sha256.Size || bytes.Equal(storedA.URLDigest, storedB.URLDigest) || bytes.Equal(storedA.URLDigest, plain[:]) {
		t.Fatal("the digest must be keyed and bound to the organisation: equal addresses in two organisations must not share it and a plain hash must not reproduce it")
	}
	second, err := New(Deps{Store: NewMemory(), SecretKey: bytes.Repeat([]byte{9}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := second.sealer.sealAddress(orgA, first.ID, address)
	if err != nil || bytes.Equal(digest, storedA.URLDigest) {
		t.Fatalf("another sealing key must give another digest: %v", err)
	}
	creations := 0
	for _, record := range h.store.AuditTrail(orgA) {
		if record.Action == "alert.webhook_create" {
			creations++
			if record.Summary["target"] == nil || record.Summary["kind"] != ChannelWebhook || len(record.Summary) != 3 {
				t.Fatalf("the audit record of an endpoint should name its target and nothing else of the address: %+v", record.Summary)
			}
		}
	}
	if creations != 1+len(different) {
		t.Fatalf("refused duplicates must not be audited, got %d creation records", creations)
	}
}

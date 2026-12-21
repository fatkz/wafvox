package alerts

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/tests/cmd/hooksim/sim"
)

func fire(h *harness, org string, names ...string) {
	h.t.Helper()
	found := []Finding{}
	for _, name := range names {
		found = append(found, refusal(name, 60))
	}
	h.feed.set(org, found...)
	h.tick()
}

func webhookLog(h *harness, org string) []DeliveryView {
	h.t.Helper()
	return h.deliveries(org, DeliveryQuery{Channel: ChannelWebhook, Limit: 200})
}

func settle(h *harness) {
	h.t.Helper()
	for round := 0; round < 40; round++ {
		h.drain()
		h.clock.Advance(h.deps.Limits.BackoffMax)
	}
	h.drain()
}

func TestSignatureVerifiesWithTheShownSecretOnly(t *testing.T) {
	h := newHarness(t, receivers(2))
	created := h.endpoint(orgA, h.rcv[0])
	other := h.endpoint(orgA, h.rcv[1])
	if !strings.HasPrefix(created.Secret, SecretPrefix) || len(created.Secret) < 40 || created.Secret == other.Secret {
		t.Fatal("each endpoint should receive its own long random signing value")
	}
	wrong := SecretPrefix + strings.Repeat("w", 43)
	if err := h.rcv[1].sim.SetSecret(wrong); err != nil {
		t.Fatal(err)
	}
	fire(h, orgA, "checkout")
	h.drain()
	accepted := h.rcv[0].accepted()
	if len(accepted) != 1 || !accepted[0].Verified {
		t.Fatalf("the receiver that holds the shown value should verify the delivery: %+v", h.rcv[0].state())
	}
	record := accepted[0]
	body := []byte(record.Body)
	signature := sim.Signature(created.Secret, record.Timestamp, body)
	stamp, err := strconv.ParseInt(record.Timestamp, 10, 64)
	if err != nil || stamp != h.clock.Now().Unix() {
		t.Fatalf("the timestamp header should be the time of the attempt in seconds: %q", record.Timestamp)
	}
	if Sign(created.Secret, stamp, body) != signature {
		t.Fatal("the signature should be the HMAC-SHA256 of timestamp, a dot and the raw body")
	}
	now := h.clock.Now()
	if !Verify(created.Secret, record.Timestamp, signature, body, now, 5*time.Minute) {
		t.Fatal("verification with the shown value should succeed")
	}
	checks := []struct {
		name      string
		secret    string
		stamp     string
		signature string
		body      []byte
		at        time.Time
	}{
		{"another value", wrong, record.Timestamp, signature, body, now},
		{"value of the other endpoint", other.Secret, record.Timestamp, signature, body, now},
		{"changed body", created.Secret, record.Timestamp, signature, append([]byte(" "), body...), now},
		{"changed timestamp", created.Secret, strconv.FormatInt(stamp+1, 10), signature, body, now},
		{"stale timestamp", created.Secret, record.Timestamp, signature, body, now.Add(6 * time.Minute)},
		{"timestamp from the future", created.Secret, record.Timestamp, signature, body, now.Add(-6 * time.Minute)},
		{"signature without scheme", created.Secret, record.Timestamp, strings.TrimPrefix(signature, "v1="), body, now},
		{"empty signature", created.Secret, record.Timestamp, "", body, now},
		{"timestamp that is not a number", created.Secret, "now", signature, body, now},
	}
	for _, tc := range checks {
		if Verify(tc.secret, tc.stamp, tc.signature, tc.body, tc.at, 5*time.Minute) {
			t.Fatalf("%s: verification must fail", tc.name)
		}
	}
	state := h.rcv[1].state()
	if state.Accepted != 0 || state.Rejected != 1 || state.Deliveries[0].Reason != sim.ReasonMismatch {
		t.Fatalf("a receiver that holds any other value must reject the delivery: %+v", state)
	}
	for _, item := range webhookLog(h, orgA) {
		switch item.EndpointID {
		case nil:
			t.Fatalf("a webhook delivery should name its endpoint: %+v", item)
		default:
			if *item.EndpointID == created.ID && (item.State != DeliveryDelivered || item.StatusClass != "2xx" || item.Attempts != 1) {
				t.Fatalf("accepted delivery should be logged as delivered: %+v", item)
			}
			if *item.EndpointID == other.ID && (item.State != DeliveryFailed || item.StatusClass != "4xx" || item.ErrorClass != ErrorStatus || item.Attempts != 1) {
				t.Fatalf("a rejected delivery should fail without a retry: %+v", item)
			}
		}
	}
}

func TestSecretIsShownOnceAndNeverReturnedOrLogged(t *testing.T) {
	h := newHarness(t, receivers(1))
	web := h.serve()
	ctx := context.Background()
	answer := web.call(http.MethodPost, api(orgA, "/alert-webhooks"), orgA, core.RoleOwner, `{"url":"`+h.rcv[0].url+`?team=blue"}`)
	var created EndpointCreated
	answer.into(t, &created)
	if answer.status != http.StatusCreated || !strings.HasPrefix(created.Secret, SecretPrefix) {
		t.Fatalf("creation should show the signing value once, got %d", answer.status)
	}
	if strings.Contains(created.URL, "team=blue") || strings.Contains(created.URL, sim.PathHook) || !strings.HasPrefix(created.URL, "https://"+h.rcv[0].hostport) {
		t.Fatalf("a view should show where the endpoint is and hide its path and query: %q", created.URL)
	}
	if err := h.rcv[0].sim.SetSecret(created.Secret); err != nil {
		t.Fatal(err)
	}
	fire(h, orgA, "checkout")
	h.drain()
	tested, err := h.svc.TestEndpoint(ctx, owner(orgA), created.ID)
	if err != nil || tested.State != DeliveryDelivered {
		t.Fatalf("test delivery should succeed: %+v %v", tested, err)
	}
	updated, err := h.svc.UpdateEndpoint(ctx, owner(orgA), created.ID, EndpointPatch{Enabled: ptr(false)})
	if err != nil {
		t.Fatal(err)
	}
	listed, err := h.svc.Endpoints(ctx, owner(orgA))
	if err != nil || len(listed) != 1 {
		t.Fatalf("endpoint list failed: %v", err)
	}
	stored, err := h.store.Endpoint(ctx, orgA, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	surfaces := map[string]string{
		"list over HTTP":      string(web.call(http.MethodGet, api(orgA, "/alert-webhooks"), orgA, core.RoleOwner, "").body),
		"delivery log":        string(web.call(http.MethodGet, api(orgA, "/alert-deliveries"), orgA, core.RoleOwner, "").body),
		"alert list":          string(web.call(http.MethodGet, api(orgA, "/alerts"), orgA, core.RoleOwner, "").body),
		"log output":          h.logs.String(),
		"stored record":       string(stored.Sealed) + string(stored.SealedURL) + stored.Target,
		"receiver recordings": mustJSON(t, h.rcv[0].state()),
		"audit trail":         mustJSON(t, h.store.AuditTrail(orgA)),
		"change answer":       mustJSON(t, updated),
		"list answer":         mustJSON(t, listed),
		"test answer":         mustJSON(t, tested),
		"mailbox":             mustJSON(t, h.mails(ownerA)),
	}
	for name, text := range surfaces {
		if strings.Contains(text, created.Secret) || strings.Contains(text, strings.TrimPrefix(created.Secret, SecretPrefix)) {
			t.Fatalf("%s must not contain the signing value", name)
		}
	}
	if strings.Contains(surfaces["list over HTTP"], `"secret"`) {
		t.Fatalf("a list must not carry a field for the signing value: %s", surfaces["list over HTTP"])
	}
	if strings.Contains(h.logs.String(), h.rcv[0].hostport) || strings.Contains(mustJSON(t, h.store.AuditTrail(orgA)), sim.PathHook) {
		t.Fatal("neither the log nor the audit trail may carry the full address of an endpoint")
	}
	rotated, err := h.svc.RotateSecret(ctx, owner(orgA), created.ID)
	if err != nil || rotated.Secret == created.Secret || !strings.HasPrefix(rotated.Secret, SecretPrefix) || rotated.SecretVersion != 2 {
		t.Fatalf("rotation should show a new value once: version %d %v", rotated.SecretVersion, err)
	}
	if _, err := h.svc.UpdateEndpoint(ctx, owner(orgA), created.ID, EndpointPatch{Enabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	before := h.rcv[0].state().Rejected
	if result, err := h.svc.TestEndpoint(ctx, owner(orgA), created.ID); err != nil || result.State != DeliveryFailed || result.StatusClass != "4xx" {
		t.Fatalf("after a rotation the receiver that still holds the old value must reject: %+v %v", result, err)
	}
	if h.rcv[0].state().Rejected != before+1 {
		t.Fatal("the delivery after the rotation should have been signed with the new value")
	}
	if err := h.rcv[0].sim.SetSecret(rotated.Secret); err != nil {
		t.Fatal(err)
	}
	if result, err := h.svc.TestEndpoint(ctx, owner(orgA), created.ID); err != nil || result.State != DeliveryDelivered {
		t.Fatalf("the new value should verify: %+v %v", result, err)
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestRetriesReuseTheIdempotencyKeyAndStopAtTheBound(t *testing.T) {
	h := newHarness(t, receivers(2), limited(func(l *Limits) {
		l.Attempts, l.BackoffBase, l.BackoffMax = 4, 10*time.Second, 40*time.Second
	}))
	dead := h.endpoint(orgA, h.rcv[0])
	flaky := h.endpoint(orgA, h.rcv[1])
	if err := h.rcv[0].sim.Fail(503, 1000); err != nil {
		t.Fatal(err)
	}
	if err := h.rcv[1].sim.Fail(500, 2); err != nil {
		t.Fatal(err)
	}
	fire(h, orgA, "checkout")
	if handled := h.drain(); handled != 2 {
		t.Fatalf("the first attempt of both deliveries should run at once, got %d", handled)
	}
	for _, item := range webhookLog(h, orgA) {
		if item.State != DeliveryQueued || item.Attempts != 1 || item.StatusClass != "5xx" || item.ErrorClass != ErrorStatus || item.NextAttemptAt == nil {
			t.Fatalf("a failed attempt should be queued again with its status class: %+v", item)
		}
		if want := h.clock.Now().Add(10 * time.Second).Format(time.RFC3339); *item.NextAttemptAt != want {
			t.Fatalf("the first retry should wait for the base delay, got %s want %s", *item.NextAttemptAt, want)
		}
	}
	h.clock.Advance(9 * time.Second)
	if handled := h.drain(); handled != 0 {
		t.Fatalf("no attempt may run before its backoff has passed, got %d", handled)
	}
	h.clock.Advance(time.Second)
	if handled := h.drain(); handled != 2 {
		t.Fatalf("the second attempt should run after the backoff, got %d", handled)
	}
	h.clock.Advance(19 * time.Second)
	if handled := h.drain(); handled != 0 {
		t.Fatalf("the second backoff is twice the first, got %d attempts too early", handled)
	}
	settle(h)
	for _, item := range webhookLog(h, orgA) {
		if *item.EndpointID == dead.ID && (item.State != DeliveryFailed || item.Attempts != 4 || item.StatusClass != "5xx" || item.FinishedAt == nil || item.NextAttemptAt != nil) {
			t.Fatalf("a receiver that always fails should be given up after four attempts: %+v", item)
		}
		if *item.EndpointID == flaky.ID && (item.State != DeliveryDelivered || item.Attempts != 3 || item.StatusClass != "2xx") {
			t.Fatalf("a receiver that recovers should be delivered on the third attempt: %+v", item)
		}
	}
	for index, target := range h.rcv {
		state := target.state()
		want := []int{4, 3}[index]
		if state.Received != want {
			t.Fatalf("receiver %d should have seen exactly %d attempts, got %d", index, want, state.Received)
		}
		first := state.Deliveries[0]
		if !strings.HasPrefix(first.IdempotencyKey, "dlv_") {
			t.Fatalf("the idempotency key should be the delivery identifier: %q", first.IdempotencyKey)
		}
		for _, record := range state.Deliveries {
			if record.IdempotencyKey != first.IdempotencyKey || record.Body != first.Body {
				t.Fatalf("every retry should repeat the key and the body of the first attempt: %q then %q", first.IdempotencyKey, record.IdempotencyKey)
			}
		}
		if state.Deliveries[1].Timestamp == first.Timestamp {
			t.Fatal("each attempt should be signed with its own timestamp")
		}
	}
	if h.rcv[0].state().Deliveries[0].IdempotencyKey == h.rcv[1].state().Deliveries[0].IdempotencyKey {
		t.Fatal("two endpoints must not share an idempotency key")
	}
	stats := h.svc.Stats()
	if stats.Attempts != 7 || stats.Delivered != 1 || stats.Failed != 1 || stats.Retried != 5 {
		t.Fatalf("counters should show seven attempts, five retries, one delivery and one failure: %+v", stats)
	}
	updated, err := h.svc.Endpoints(context.Background(), owner(orgA))
	if err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range updated {
		if endpoint.ID == dead.ID && (endpoint.ConsecutiveFailures != 4 || endpoint.LastStatusClass != "5xx" || endpoint.LastDeliveryAt == nil) {
			t.Fatalf("the endpoint should show its run of failures: %+v", endpoint)
		}
		if endpoint.ID == flaky.ID && (endpoint.ConsecutiveFailures != 0 || endpoint.LastStatusClass != "2xx") {
			t.Fatalf("a success should clear the run of failures: %+v", endpoint)
		}
	}
}

func TestDeliveryIsAbandonedAtItsDeadline(t *testing.T) {
	h := newHarness(t, receivers(1), limited(func(l *Limits) {
		l.Attempts, l.BackoffBase, l.BackoffMax, l.Deadline = 50, time.Minute, 4*time.Minute, 10*time.Minute
	}))
	h.endpoint(orgA, h.rcv[0])
	if err := h.rcv[0].sim.Fail(502, 1000); err != nil {
		t.Fatal(err)
	}
	fire(h, orgA, "checkout")
	settle(h)
	log := webhookLog(h, orgA)
	if len(log) != 1 || log[0].State != DeliveryExpired || log[0].ErrorClass != ErrorDeadline || log[0].Attempts >= 50 || log[0].FinishedAt == nil {
		t.Fatalf("a delivery that cannot be made inside its deadline should expire: %+v", log)
	}
	seen := h.rcv[0].state().Received
	h.clock.Advance(time.Hour)
	h.drain()
	if h.rcv[0].state().Received != seen {
		t.Fatal("an expired delivery must not be attempted again")
	}
}

func TestPayloadCarriesOnlyTheDocumentedFields(t *testing.T) {
	h := newHarness(t, receivers(1))
	h.endpoint(orgA, h.rcv[0])
	h.fleet.Set(orgA, AgentRecord{AgentID: agentOne, SiteID: siteA, EnrolledAt: base.Add(-time.Hour), LastSeen: base.Add(-20 * time.Minute), CertificateNotAfter: base.Add(400 * 24 * time.Hour)})
	h.patch(orgA, KindAgentSilent, RulePatch{ResolveAfter: ptr(1)})
	h.tick()
	alert := h.only(orgA)
	if _, err := h.svc.Mute(context.Background(), owner(orgA), alert.ID, MuteInput{Minutes: ptr(1), Reason: ptr("words typed by a person")}); err != nil {
		t.Fatal(err)
	}
	h.drain()
	h.fleet.Set(orgA, AgentRecord{AgentID: agentOne, SiteID: siteA, EnrolledAt: base.Add(-time.Hour), LastSeen: h.clock.Now().Add(interval), CertificateNotAfter: base.Add(400 * 24 * time.Hour)})
	h.tick()
	h.drain()
	records := h.rcv[0].accepted()
	if len(records) != 2 {
		t.Fatalf("one firing and one recovery delivery were expected, got %d", len(records))
	}
	first := records[0]
	if first.ContentType != "application/json" || first.Method != http.MethodPost || first.UserAgent != UserAgent || first.Event != "alert.firing" || first.Path != sim.PathHook {
		t.Fatalf("delivery should be a JSON POST with the documented headers: %+v", first)
	}
	for _, name := range first.HeaderNames {
		switch name {
		case "Content-Type", "Content-Length", "User-Agent", "Connection", HeaderTimestamp, HeaderSignature, HeaderEvent, HeaderIdempotency:
		default:
			t.Fatalf("unexpected request header %q", name)
		}
	}
	var document map[string]any
	if err := json.Unmarshal([]byte(first.Body), &document); err != nil {
		t.Fatalf("body should be one JSON document: %v", err)
	}
	if got := keysOf(document); got != "alert,event,sequence,version" {
		t.Fatalf("top level fields differ from the documented set: %s", got)
	}
	inner, _ := document["alert"].(map[string]any)
	if got := keysOf(inner); got != "agent_id,codes,id,key,kind,last_seen_at,numbers,occurrences,opened_at,resolved_at,rule_id,severity,site_id,state" {
		t.Fatalf("alert fields differ from the documented set: %s", got)
	}
	if document["version"] != float64(PayloadVersion) || document["event"] != EventFiring || document["sequence"] != float64(1) {
		t.Fatalf("envelope should carry version, event and sequence: %v", document)
	}
	if inner["id"] != alert.ID || inner["kind"] != KindAgentSilent || inner["state"] != StateFiring || inner["severity"] != SeverityWarning || inner["site_id"] != siteA || inner["agent_id"] != agentOne || inner["resolved_at"] != nil {
		t.Fatalf("alert should be described by identifiers and codes: %v", inner)
	}
	if numbers, _ := inner["numbers"].(map[string]any); numbers["silent_minutes"] != float64(21) {
		t.Fatalf("numbers should be carried as numbers: %v", inner["numbers"])
	}
	var second Payload
	if err := json.Unmarshal([]byte(records[1].Body), &second); err != nil {
		t.Fatal(err)
	}
	if second.Event != EventResolved || second.Alert.State != StateResolved || second.Alert.ResolvedAt == nil || second.Sequence != 2 || records[1].Event != "alert.resolved" {
		t.Fatalf("the recovery delivery should carry the resolved state: %+v", second)
	}
	for _, record := range records {
		for _, forbidden := range []string{"words typed by a person", "mute", ownerA, "example.com", h.rcv[0].hostport, "url", "secret"} {
			if strings.Contains(record.Body, forbidden) {
				t.Fatalf("the document must not carry %q: %s", forbidden, record.Body)
			}
		}
	}
}

func keysOf(document map[string]any) string {
	names := make([]string, 0, len(document))
	for name := range document {
		names = append(names, name)
	}
	for i := 1; i < len(names); i++ {
		for j := i; j > 0 && names[j] < names[j-1]; j-- {
			names[j], names[j-1] = names[j-1], names[j]
		}
	}
	return strings.Join(names, ",")
}

func TestResponseOfAReceiverIsNeverShown(t *testing.T) {
	marker := "internal-page-" + strings.Repeat("z", 12)
	var seen atomic.Int64
	chatty := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		seen.Add(1)
		w.Header().Set("X-Internal", marker)
		w.WriteHeader(http.StatusOK)
		chunk := []byte(strings.Repeat(marker, 1024))
		for round := 0; round < 4096; round++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	chatty.StartTLS()
	defer chatty.Close()
	hostport := strings.TrimPrefix(chatty.URL, "https://")
	h := newHarness(t, func(s *setup) {
		s.deps = func(d *Deps) {
			d.Allow = append(d.Allow, hostport)
			d.RootCAs.AddCert(chatty.Certificate())
		}
	})
	created := h.named(orgA, chatty.URL+"/receive")
	fire(h, orgA, "checkout")
	began := time.Now()
	h.drain()
	if waited := time.Since(began); waited > 2*time.Second {
		t.Fatalf("a receiver that answers with a very large body must not hold the sender, it took %s", waited)
	}
	result, err := h.svc.TestEndpoint(context.Background(), owner(orgA), created.ID)
	if err != nil || result.State != DeliveryDelivered || result.StatusClass != "2xx" {
		t.Fatalf("status class of the answer should be reported: %+v %v", result, err)
	}
	if seen.Load() != 2 {
		t.Fatalf("the receiver should have been called twice, got %d", seen.Load())
	}
	log := webhookLog(h, orgA)
	if len(log) != 2 || log[0].DurationMS < 0 || log[1].StatusClass != "2xx" {
		t.Fatalf("log should carry status class and timing: %+v", log)
	}
	for name, text := range map[string]string{"delivery log": mustJSON(t, log), "test answer": mustJSON(t, result), "log output": h.logs.String(), "endpoints": mustJSON(t, h.store.AuditTrail(orgA))} {
		if strings.Contains(text, marker) {
			t.Fatalf("%s must not carry anything the receiver answered", name)
		}
	}
}

func TestTestActionSendsASignedSampleAndIsRateLimited(t *testing.T) {
	h := newHarness(t, receivers(1), limited(func(l *Limits) { l.TestsPerMinute = 3 }))
	ctx := context.Background()
	created := h.endpoint(orgA, h.rcv[0])
	_, err := h.svc.TestEndpoint(ctx, member(orgA, core.RoleAnalyst), created.ID)
	wantCode(t, err, "PERMISSION_DENIED")
	_, err = h.svc.TestEndpoint(ctx, owner(orgA), "whk_0000000000000000000000000Z")
	wantCode(t, err, "WEBHOOK_UNKNOWN")
	result, err := h.svc.TestEndpoint(ctx, owner(orgA), created.ID)
	if err != nil || result.State != DeliveryDelivered || result.StatusClass != "2xx" || result.ErrorClass != "" || !strings.HasPrefix(result.DeliveryID, "dlv_") {
		t.Fatalf("test delivery should be reported with its outcome: %+v %v", result, err)
	}
	records := h.rcv[0].accepted()
	if len(records) != 1 || records[0].Event != "alert.test" || records[0].IdempotencyKey != result.DeliveryID {
		t.Fatalf("the receiver should see one signed sample: %+v", h.rcv[0].state())
	}
	var sample Payload
	if err := json.Unmarshal([]byte(records[0].Body), &sample); err != nil || sample.Event != EventTest || sample.Alert.Kind == "" || sample.Alert.State != StateFiring {
		t.Fatalf("the sample should have the shape of a real delivery: %s", records[0].Body)
	}
	if err := h.rcv[0].sim.Fail(500, 1); err != nil {
		t.Fatal(err)
	}
	failed, err := h.svc.TestEndpoint(ctx, owner(orgA), created.ID)
	if err != nil || failed.State != DeliveryFailed || failed.StatusClass != "5xx" {
		t.Fatalf("a failing receiver should be reported, without a retry: %+v %v", failed, err)
	}
	if h.rcv[0].state().Received != 2 {
		t.Fatal("a test delivery is attempted exactly once")
	}
	if _, err := h.svc.TestEndpoint(ctx, owner(orgA), created.ID); err != nil {
		t.Fatal(err)
	}
	_, err = h.svc.TestEndpoint(ctx, owner(orgA), created.ID)
	wantCode(t, err, "TEST_RATE_LIMITED")
	if h.rcv[0].state().Received != 3 {
		t.Fatal("a rate limited test must not reach the receiver")
	}
	h.clock.Advance(61 * time.Second)
	if _, err := h.svc.TestEndpoint(ctx, owner(orgA), created.ID); err != nil {
		t.Fatalf("after a minute the test should be possible again: %v", err)
	}
	tests := 0
	for _, record := range h.store.AuditTrail(orgA) {
		if record.Action == "alert.webhook_test" && record.TargetID == created.ID {
			tests++
		}
	}
	if tests != 4 {
		t.Fatalf("each test that was sent should be audited, got %d records", tests)
	}
	if got := len(h.alerts(orgA)); got != 0 {
		t.Fatalf("a test delivery must not create an alert, got %d", got)
	}
}

func TestDroppedConnectionIsRetriedByTheQueueOnly(t *testing.T) {
	h := newHarness(t, receivers(1), limited(func(l *Limits) { l.BackoffBase = 10 * time.Second }))
	h.endpoint(orgA, h.rcv[0])
	if err := h.rcv[0].sim.Drop(1); err != nil {
		t.Fatal(err)
	}
	fire(h, orgA, "checkout")
	h.drain()
	state := h.rcv[0].state()
	if state.Received != 1 || state.Dropped != 1 {
		t.Fatalf("a closed connection must not be replayed inside one attempt, the receiver saw %d requests", state.Received)
	}
	log := webhookLog(h, orgA)
	if log[0].State != DeliveryQueued || log[0].ErrorClass != ErrorConnection || log[0].Attempts != 1 || log[0].StatusClass != "" {
		t.Fatalf("the attempt should be logged as a failed connection and queued again: %+v", log[0])
	}
	h.clock.Advance(10 * time.Second)
	h.drain()
	state = h.rcv[0].state()
	if state.Accepted != 1 || state.Deliveries[0].IdempotencyKey != state.Deliveries[1].IdempotencyKey {
		t.Fatalf("the retry should arrive with the key of the dropped attempt: %+v", state)
	}
	if log := webhookLog(h, orgA); log[0].State != DeliveryDelivered || log[0].Attempts != 2 {
		t.Fatalf("the second attempt should deliver: %+v", log[0])
	}
}

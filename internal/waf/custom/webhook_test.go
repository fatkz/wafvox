package custom_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/custom"
	"wafcore/internal/waf/custom/customfake"
)

const (
	hookHost = "hooks.example.com"
	hookPath = "/wafvox/events"
)

var hookSecret = strings.Join([]string{"whk", "SECRET", "key", "5b1e77c09a42"}, "-")

func webhookTemplate(t *testing.T, url string, edit func(map[string]any)) []byte {
	t.Helper()
	m := map[string]any{
		"version":          1,
		"connector":        "custom_webhook",
		"name":             "Custom notification / test",
		"url":              url,
		"mode":             "live",
		"signing":          map[string]any{"scheme": "v1", "secret_ref": "agent://secret/webhook-key"},
		"scope":            map[string]any{"environment": "test", "host": "shop.example.com", "method": "GET", "path": "/search"},
		"timeout_ms":       2000,
		"max_attempts":     3,
		"include_ip":       false,
		"follow_redirects": false,
	}
	if edit != nil {
		edit(m)
	}
	return encode(t, m)
}

func hookConfig(template []byte) waf.Config {
	return waf.Config{ID: "custom-hook", Version: 1, Provider: custom.ProviderWebhook, Name: "Custom notification / test", Mode: waf.ModeLive, Scope: scope(), Template: template}
}

type hookRig struct {
	t        *testing.T
	clock    *clock
	tenant   *tenant
	receiver *customfake.Receiver
	site     *site
	url      string
	conn     waf.Connector
}

func hookSetup(t *testing.T, edit func(map[string]any)) *hookRig {
	t.Helper()
	c := newClock()
	receiver := customfake.NewReceiver(c.Now, []byte(hookSecret))
	s := listen(t, receiver.Handler(), nil)
	tn := newTenant(t, c)
	tn.secret("webhook-key", hookSecret)
	r := &hookRig{t: t, clock: c, tenant: tn, receiver: receiver, site: s, url: s.url(hookHost) + hookPath}
	conn, err := custom.New(hookConfig(webhookTemplate(t, r.url, edit)), tn.deps(roots(s), hookHost+":"+s.port))
	if err != nil {
		t.Fatalf("notification connector could not be built: %v", err)
	}
	r.conn = conn
	return r
}

func accepted(t *testing.T, status waf.Status, err error) {
	t.Helper()
	if err != nil || status.Presence != waf.Pending || status.Evidence != waf.EvidenceAccepted || status.Owner != waf.OwnerUnknown || status.RemoteRef != "" || !status.ProviderExpiry.IsZero() {
		t.Fatalf("notification must produce only acceptance evidence: %+v %v", status, err)
	}
}

func TestWebhookNotifiesAndNeverClaimsABlock(t *testing.T) {
	r := hookSetup(t, nil)
	if r.conn.Provider() != "custom_webhook" || r.conn.Account() != "custom_webhook:hooks.example.com" {
		t.Fatalf("unexpected provider or queue name: %s %s", r.conn.Provider(), r.conn.Account())
	}
	caps := r.conn.Capabilities()
	if !caps.NotifyOnly || caps.Block || caps.Remove || caps.ReadMembership || caps.PublishList || caps.RouteScope || caps.ProviderExpiry {
		t.Fatalf("notification connector must not report a blocking capability: %+v", caps)
	}
	notify := false
	for _, limit := range caps.Limits {
		notify = notify || limit.Code == "NOTIFY_ONLY"
	}
	if !notify {
		t.Fatalf("the notification-only limit must be reported: %+v", caps.Limits)
	}
	m := member(r.clock)
	status, err := r.conn.Add(context.Background(), m)
	accepted(t, status, err)
	if status.Operation == "" || !status.CheckedAt.Equal(r.clock.Now()) {
		t.Fatalf("accepted event id and time must be carried: %+v", status)
	}
	events := r.receiver.Events()
	if len(events) != 1 {
		t.Fatalf("receiver must see a single event: %d %v", len(events), r.receiver.Rejections())
	}
	wantEvent := custom.Event{
		Version: 1, Type: custom.EventStarted, EventID: status.Operation, ActionID: "act_demo_000001",
		Scope:  custom.Scoped{Environment: "test", Host: "s***.example.com", Method: "GET", Path: "/search"},
		EndsAt: "2026-12-17T18:10:00Z", SentAt: "2026-12-17T18:00:00Z",
	}
	if events[0] != wantEvent {
		t.Fatalf("unexpected event: %+v", events[0])
	}
	request := r.receiver.Requests()[0]
	if request.Method != "POST" || request.Path != hookPath || request.Header.Get(custom.HeaderEventID) != status.Operation ||
		request.Header.Get(custom.HeaderTimestamp) != "1797530400" || !strings.HasPrefix(request.Header.Get(custom.HeaderSignature), "v1=") ||
		request.Header.Get("Authorization") != "" || request.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("unexpected notification request: %v", request.Header)
	}
	if want := custom.Sign([]byte(hookSecret), "1797530400", status.Operation, "POST", hookPath, request.Body); request.Header.Get(custom.HeaderSignature) != want {
		t.Fatalf("signature does not follow the v1 scheme")
	}
	text := seenText(r.receiver.Requests())
	if leaks(text, hookSecret, "192.0.2.25", "shop.example.com", "REPEATED_VERIFIED_HIGH", "act_demo_000001-ban", "agent://secret") {
		t.Fatalf("notification carries a secret value, address or raw data: %s", text)
	}
	calls := r.receiver.Calls()
	for range 3 {
		read, err := r.conn.Status(context.Background(), held(m, status))
		accepted(t, read, err)
	}
	if r.receiver.Calls() != calls {
		t.Fatalf("status query must not make a network call")
	}
	m.OperationID = "act_demo_000001-unban"
	ended, err := r.conn.Remove(context.Background(), m)
	if err != nil || ended.Presence != waf.Absent || ended.Evidence != waf.EvidenceAccepted || ended.Owner != waf.OwnerUnknown || ended.Operation == "" {
		t.Fatalf("a delivered end notification must close the action with accepted evidence only: %+v %v", ended, err)
	}
	events = r.receiver.Events()
	if len(events) != 2 || events[1].Type != custom.EventEnded || events[1].ActionID != "act_demo_000001" || events[1].EventID == events[0].EventID || events[1].EventID != ended.Operation {
		t.Fatalf("unexpected expiry event: %+v", events)
	}
	second, err := r.conn.Add(context.Background(), m)
	accepted(t, second, err)
	if second.Operation == status.Operation || len(r.receiver.Events()) != 3 {
		t.Fatalf("every delivery must carry a unique event id")
	}
	if members, err := r.conn.Members(context.Background()); members != nil || waf.CodeOf(err) != "MEMBER_LISTING_NOT_SUPPORTED" || waf.KindOf(err) != waf.Unsupported {
		t.Fatalf("member list must not be supported: %v", err)
	}
	calls = r.receiver.Calls()
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil || report.ScopeOK || report.Authorized || r.receiver.Calls() != calls || len(report.ScopeIssues) == 0 || !report.Capabilities.NotifyOnly {
		t.Fatalf("test must not send an event or report scope evidence: %+v %v", report, err)
	}
	attempts, ok := r.conn.(interface{ MaxAttempts() int })
	if !ok || attempts.MaxAttempts() != 3 {
		t.Fatalf("attempt limit must be exposed through a method")
	}
}

func TestWebhookSendsTheAddressOnlyWhenEnabledAndMasksDeepScopes(t *testing.T) {
	r := hookSetup(t, func(m map[string]any) { m["include_ip"] = true })
	status, err := r.conn.Add(context.Background(), member(r.clock))
	accepted(t, status, err)
	if events := r.receiver.Events(); len(events) != 1 || events[0].IP != "192.0.2.25" {
		t.Fatalf("address must be sent when the template enables it: %+v", events)
	}
	c := newClock()
	receiver := customfake.NewReceiver(c.Now, []byte(hookSecret), customfake.WithReceiverPrefix("/sim/hook"))
	s := listen(t, receiver.Handler(), nil)
	tn := newTenant(t, c)
	tn.secret("webhook-key", hookSecret)
	deepScope := waf.Scope{Environment: "prod", Host: "shop.eu.example.com", Method: "POST", Path: "/api/users/4711/orders"}
	template := webhookTemplate(t, s.url(hookHost)+"/sim/hook/events", func(m map[string]any) {
		m["scope"] = map[string]any{"environment": "prod", "host": deepScope.Host, "method": "POST", "path": deepScope.Path}
	})
	cfg := hookConfig(template)
	cfg.Scope = deepScope
	conn, err := custom.New(cfg, tn.deps(roots(s), hookHost+":"+s.port))
	if err != nil {
		t.Fatalf("notification connector could not be built: %v", err)
	}
	m := member(c)
	m.Scope = deepScope
	status, err = conn.Add(context.Background(), m)
	accepted(t, status, err)
	events := receiver.Events()
	if len(events) != 1 || events[0].Scope != (custom.Scoped{Environment: "prod", Host: "s***.eu.example.com", Method: "POST", Path: "/api/*"}) || events[0].IP != "" {
		t.Fatalf("scope must be masked: %+v %v", events, receiver.Rejections())
	}
	if leaks(seenText(receiver.Requests()), "4711", "users", "shop.eu") {
		t.Fatalf("masked scope detail leaked")
	}
	other := m
	other.Scope.Path = "/search"
	if _, err := conn.Add(context.Background(), other); waf.CodeOf(err) != "SCOPE_MISMATCH" {
		t.Fatalf("differing scope must be rejected: %v", err)
	}
}

func TestReceiverRejectsReplayedAndStaleSignatures(t *testing.T) {
	r := hookSetup(t, nil)
	status, err := r.conn.Add(context.Background(), member(r.clock))
	accepted(t, status, err)
	original := r.receiver.Requests()[0]
	direct := r.site.server.Client()
	post := func(header http.Header, body []byte) int {
		req, _ := http.NewRequest(http.MethodPost, r.site.server.URL+hookPath, bytes.NewReader(body))
		req.Header = header.Clone()
		res, err := direct.Do(req)
		if err != nil {
			t.Fatalf("direct delivery failed: %v", err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if code := post(original.Header, original.Body); code != http.StatusConflict {
		t.Fatalf("replayed signed request must be rejected: %d", code)
	}
	signed := func(at time.Time, eventID string, body []byte) http.Header {
		stamp := strconv.FormatInt(at.Unix(), 10)
		header := http.Header{}
		header.Set("Content-Type", "application/json")
		header.Set(custom.HeaderTimestamp, stamp)
		header.Set(custom.HeaderEventID, eventID)
		header.Set(custom.HeaderSignature, custom.Sign([]byte(hookSecret), stamp, eventID, "POST", hookPath, body))
		return header
	}
	event := func(id string) []byte {
		var e custom.Event
		json.Unmarshal(original.Body, &e)
		e.EventID = id
		return bytes.TrimSpace(encode(t, e))
	}
	now := r.clock.Now()
	if code := post(signed(now.Add(-5*time.Minute-time.Second), "evt_stale_0000000001", event("evt_stale_0000000001")), event("evt_stale_0000000001")); code != http.StatusUnauthorized {
		t.Fatalf("stale timestamp must be rejected: %d", code)
	}
	if code := post(signed(now.Add(5*time.Minute+time.Second), "evt_future_000000001", event("evt_future_000000001")), event("evt_future_000000001")); code != http.StatusUnauthorized {
		t.Fatalf("future timestamp must be rejected: %d", code)
	}
	tampered := event("evt_tamper_000000001")
	header := signed(now, "evt_tamper_000000001", tampered)
	if code := post(header, bytes.Replace(tampered, []byte("restriction.started"), []byte("restriction.ended"), 1)); code != http.StatusUnauthorized {
		t.Fatalf("modified body must be rejected: %d", code)
	}
	fresh := event("evt_fresh_0000000001")
	if code := post(signed(now.Add(-4*time.Minute), "evt_fresh_0000000001", fresh), fresh); code != http.StatusNoContent {
		t.Fatalf("valid signed event must be accepted: %d %v", code, r.receiver.Rejections())
	}
	mismatch := event("evt_inbody_000000001")
	if code := post(signed(now, "evt_header_000000001", mismatch), mismatch); code != http.StatusBadRequest {
		t.Fatalf("header and body event ids must match: %d", code)
	}
	r.clock.Advance(6 * time.Minute)
	if code := post(original.Header, original.Body); code != http.StatusUnauthorized {
		t.Fatalf("expired request must be rejected: %d", code)
	}
	wantRejections := []string{"WEBHOOK_REPLAYED", "WEBHOOK_TIMESTAMP_STALE", "WEBHOOK_TIMESTAMP_STALE", "WEBHOOK_SIGNATURE_INVALID", "EVENT_SHAPE", "WEBHOOK_TIMESTAMP_STALE"}
	if got := r.receiver.Rejections(); strings.Join(got, ",") != strings.Join(wantRejections, ",") {
		t.Fatalf("unexpected rejection reasons: %v", got)
	}
	if len(r.receiver.Events()) != 2 {
		t.Fatalf("rejected requests must not produce events: %d", len(r.receiver.Events()))
	}

	skewed := newClock()
	skewed.Advance(-10 * time.Minute)
	late, err := custom.New(hookConfig(webhookTemplate(t, r.url, nil)), waf.Deps{
		HTTP: r.tenant.client(roots(r.site), hookHost+":"+r.site.port), Secrets: r.tenant.vault, Now: skewed.Now,
	})
	if err != nil {
		t.Fatalf("notification connector could not be built: %v", err)
	}
	m := member(skewed)
	got, err := late.Add(context.Background(), m)
	want(t, err, waf.Auth, "AUTH_REJECTED")
	empty(t, got)
	if len(r.receiver.Events()) != 2 {
		t.Fatalf("delivery with a stale clock must not produce an event")
	}
}

func TestVerifierChecksSignatureTimestampAndReplay(t *testing.T) {
	c := newClock()
	key := []byte(hookSecret)
	body := []byte(`{"type":"restriction.started"}`)
	stamp := strconv.FormatInt(c.Now().Unix(), 10)
	header := func(stamp, id, signature string) http.Header {
		h := http.Header{}
		if stamp != "" {
			h.Set(custom.HeaderTimestamp, stamp)
		}
		if id != "" {
			h.Set(custom.HeaderEventID, id)
		}
		if signature != "" {
			h.Set(custom.HeaderSignature, signature)
		}
		return h
	}
	good := custom.Sign(key, stamp, "evt_0000000000000001", "POST", hookPath, body)
	if !strings.HasPrefix(good, "v1=") || len(good) != 3+64 || good != strings.ToLower(good) {
		t.Fatalf("unexpected signature format: %d", len(good))
	}
	if custom.Tolerance != 5*time.Minute {
		t.Fatalf("time tolerance must be 5 minutes")
	}
	cases := []struct {
		name   string
		method string
		path   string
		header http.Header
		body   []byte
		code   string
	}{
		{"no signature", "POST", hookPath, header(stamp, "evt_0000000000000001", ""), body, "WEBHOOK_SIGNATURE_MISSING"},
		{"no time", "POST", hookPath, header("", "evt_0000000000000001", good), body, "WEBHOOK_SIGNATURE_MISSING"},
		{"no id", "POST", hookPath, header(stamp, "", good), body, "WEBHOOK_SIGNATURE_MISSING"},
		{"wrong scheme", "POST", hookPath, header(stamp, "evt_0000000000000001", "v2="+good[3:]), body, "WEBHOOK_SIGNATURE_INVALID"},
		{"no scheme", "POST", hookPath, header(stamp, "evt_0000000000000001", good[3:]), body, "WEBHOOK_SIGNATURE_INVALID"},
		{"short signature", "POST", hookPath, header(stamp, "evt_0000000000000001", good[:40]), body, "WEBHOOK_SIGNATURE_INVALID"},
		{"upper-case signature", "POST", hookPath, header(stamp, "evt_0000000000000001", "v1="+strings.ToUpper(good[3:])), body, "WEBHOOK_SIGNATURE_INVALID"},
		{"body differs", "POST", hookPath, header(stamp, "evt_0000000000000001", good), []byte(`{"type":"restriction.ended"}`), "WEBHOOK_SIGNATURE_INVALID"},
		{"method differs", "PUT", hookPath, header(stamp, "evt_0000000000000001", good), body, "WEBHOOK_SIGNATURE_INVALID"},
		{"path differs", "POST", "/wafvox/other", header(stamp, "evt_0000000000000001", good), body, "WEBHOOK_SIGNATURE_INVALID"},
		{"id differs", "POST", hookPath, header(stamp, "evt_0000000000000002", good), body, "WEBHOOK_SIGNATURE_INVALID"},
		{"time differs", "POST", hookPath, header(strconv.FormatInt(c.Now().Unix()+1, 10), "evt_0000000000000001", good), body, "WEBHOOK_SIGNATURE_INVALID"},
		{"key differs", "POST", hookPath, header(stamp, "evt_0000000000000001", custom.Sign([]byte("another-key-0123456789"), stamp, "evt_0000000000000001", "POST", hookPath, body)), body, "WEBHOOK_SIGNATURE_INVALID"},
		{"time is not a number", "POST", hookPath, header("now", "evt_0000000000000001", good), body, "WEBHOOK_TIMESTAMP_INVALID"},
		{"time with spaces", "POST", hookPath, header(" "+stamp, "evt_0000000000000001", good), body, "WEBHOOK_TIMESTAMP_INVALID"},
		{"time negative", "POST", hookPath, header("-5", "evt_0000000000000001", good), body, "WEBHOOK_TIMESTAMP_INVALID"},
		{"time overflow", "POST", hookPath, header("99999999999999999999999", "evt_0000000000000001", good), body, "WEBHOOK_TIMESTAMP_INVALID"},
		{"id format", "POST", hookPath, header(stamp, "evt 1\n", good), body, "WEBHOOK_EVENT_ID_INVALID"},
	}
	verifier := custom.NewVerifier(key, c.Now)
	for _, tc := range cases {
		err := verifier.Verify(tc.method, tc.path, tc.header, tc.body)
		want(t, err, waf.Auth, tc.code)
		if leaks(err.Error(), hookSecret, good[3:]) {
			t.Fatalf("%s: error carries a secret value", tc.name)
		}
	}
	if err := verifier.Verify("POST", hookPath, header(stamp, "evt_0000000000000001", good), body); err != nil {
		t.Fatalf("failed attempts must not pollute the replay cache: %v", err)
	}
	want(t, verifier.Verify("POST", hookPath, header(stamp, "evt_0000000000000001", good), body), waf.Conflict, "WEBHOOK_REPLAYED")
	doubled := header(stamp, "evt_0000000000000009", custom.Sign(key, stamp, "evt_0000000000000009", "POST", hookPath, body))
	doubled.Add(custom.HeaderSignature, "v1="+strings.Repeat("0", 64))
	want(t, verifier.Verify("POST", hookPath, doubled, body), waf.Auth, "WEBHOOK_SIGNATURE_MISSING")

	at := func(offset time.Duration, id string) error {
		stamp := strconv.FormatInt(c.Now().Add(offset).Unix(), 10)
		return verifier.Verify("POST", hookPath, header(stamp, id, custom.Sign(key, stamp, id, "POST", hookPath, body)), body)
	}
	if err := at(-5*time.Minute, "evt_edge_past_000001"); err != nil {
		t.Fatalf("timestamp at the tolerance limit must be accepted: %v", err)
	}
	if err := at(5*time.Minute, "evt_edge_future_0001"); err != nil {
		t.Fatalf("future timestamp at the tolerance limit must be accepted: %v", err)
	}
	want(t, at(-5*time.Minute-time.Second, "evt_stale_0000000001"), waf.Auth, "WEBHOOK_TIMESTAMP_STALE")
	want(t, at(5*time.Minute+time.Second, "evt_future_000000001"), waf.Auth, "WEBHOOK_TIMESTAMP_STALE")
	if err := at(-5*time.Minute, "evt_stale_0000000001"); err != nil {
		t.Fatalf("rejected id must not be cached: %v", err)
	}
	c.Advance(11 * time.Minute)
	want(t, verifier.Verify("POST", hookPath, header(stamp, "evt_0000000000000001", good), body), waf.Auth, "WEBHOOK_TIMESTAMP_STALE")
	for i := range 3 {
		if err := at(0, "evt_after_window_000"+strconv.Itoa(i)); err != nil {
			t.Fatalf("new event must be accepted after the window: %v", err)
		}
	}
	want(t, at(0, "evt_after_window_0001"), waf.Conflict, "WEBHOOK_REPLAYED")
	if err := custom.NewVerifier(nil, c.Now).Verify("POST", hookPath, header(stamp, "evt_0000000000000001", good), body); err == nil {
		t.Fatalf("a verifier without a key must reject every request")
	}
}

func TestWebhookFailuresAreMappedAndNeverSuccess(t *testing.T) {
	r := hookSetup(t, nil)
	m := member(r.clock)
	r.receiver.FailNext(500, "")
	status, err := r.conn.Add(context.Background(), m)
	want(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	empty(t, status)
	r.receiver.FailNext(429, "9")
	status, err = r.conn.Remove(context.Background(), m)
	want(t, err, waf.RateLimited, "RATE_LIMITED")
	empty(t, status)
	r.receiver.FailNext(404, "")
	status, err = r.conn.Add(context.Background(), m)
	want(t, err, waf.Rejected, "REQUEST_REJECTED")
	empty(t, status)
	other := listen(t, customfake.NewReceiver(r.clock.Now, []byte(hookSecret)).Handler(), nil)
	for _, location := range []string{other.server.URL + hookPath, "https://other.example.com:" + other.port + hookPath, "http://169.254.169.254/"} {
		r.receiver.RedirectNext(location)
		status, err = r.conn.Add(context.Background(), m)
		want(t, err, waf.Rejected, "REDIRECT_REFUSED")
		empty(t, status)
	}
	if other.hits.Load() != 0 {
		t.Fatalf("redirect was followed")
	}
	before := len(r.receiver.Events())
	r.receiver.DropNextResponse()
	status, err = r.conn.Add(context.Background(), m)
	want(t, err, waf.Unknown, "RESPONSE_LOST")
	empty(t, status)
	if len(r.receiver.Events()) != before+1 {
		t.Fatalf("the event whose response was lost must have reached the receiver")
	}
	r.tenant.secret("webhook-key", "wrong-key-0123456789abcdef")
	status, err = r.conn.Add(context.Background(), m)
	want(t, err, waf.Auth, "AUTH_REJECTED")
	empty(t, status)
	r.tenant.secret("webhook-key", "short")
	status, err = r.conn.Add(context.Background(), m)
	want(t, err, waf.Auth, "SECRET_TOO_SHORT")
	empty(t, status)
	r.tenant.drop("webhook-key")
	calls := r.receiver.Calls()
	status, err = r.conn.Remove(context.Background(), m)
	want(t, err, waf.Auth, "SECRET_NOT_FOUND")
	empty(t, status)
	if r.receiver.Calls() != calls {
		t.Fatalf("no delivery must be made without a key")
	}
	r.tenant.secret("webhook-key", hookSecret)
	bad := m
	bad.IP = waf.Member{}.IP
	status, err = r.conn.Add(context.Background(), bad)
	want(t, err, waf.Rejected, "MEMBER_INVALID")
	empty(t, status)
	r.site.server.Close()
	fresh, err := custom.New(hookConfig(webhookTemplate(t, r.url, nil)), r.tenant.deps(roots(r.site), hookHost+":"+r.site.port))
	if err != nil {
		t.Fatalf("notification connector could not be built: %v", err)
	}
	status, err = fresh.Add(context.Background(), m)
	if waf.KindOf(err) != waf.Temporary {
		t.Fatalf("a connection that cannot be established must be a transient error: %v", err)
	}
	empty(t, status)
}

func TestWebhookPreviewIsOfflineAndMasked(t *testing.T) {
	c := newClock()
	template := webhookTemplate(t, "https://hooks.example.invalid/wafvox/events", func(m map[string]any) { m["include_ip"] = true; m["mode"] = "dry_run" })
	cfg := hookConfig(template)
	cfg.Mode = waf.ModeDryRun
	conn, err := custom.New(cfg, offline(t, c))
	if err != nil {
		t.Fatalf("notification connector could not be built: %v", err)
	}
	m := member(c)
	for operation, kind := range map[string]string{waf.OpAdd: custom.EventStarted, waf.OpRemove: custom.EventEnded} {
		steps, err := conn.Preview(operation, m)
		if err != nil || len(steps) != 1 {
			t.Fatalf("preview must be a single step: %+v %v", steps, err)
		}
		step := steps[0]
		if step.Method != "POST" || step.URL != "https://hooks.example.invalid/wafvox/events" || step.Headers[custom.HeaderSignature] != "v1=[REDACTED]" ||
			step.Headers[custom.HeaderTimestamp] != "1797530400" || step.Headers[custom.HeaderEventID] != "{event_id}" || step.Headers["Content-Type"] != "application/json" {
			t.Fatalf("unexpected preview step: %+v", step)
		}
		var event custom.Event
		if err := json.Unmarshal(encode(t, step.Body), &event); err != nil {
			t.Fatalf("preview body is not an event: %v", err)
		}
		if event.Type != kind || event.EventID != "{event_id}" || event.ActionID != "act_demo_000001" || event.IP != "192.0.2.25" || event.Scope.Host != "s***.example.com" {
			t.Fatalf("unexpected preview event: %+v", event)
		}
		if text := string(encode(t, steps)); leaks(text, hookSecret, "agent://secret") {
			t.Fatalf("preview carries a secret value: %s", text)
		}
	}
	status, err := conn.Preview(waf.OpStatus, m)
	if err != nil || len(status) != 0 {
		t.Fatalf("status query must not contain a network step: %+v %v", status, err)
	}
}

func TestWebhookTemplateIsValidatedStrictly(t *testing.T) {
	good := "https://hooks.example.com/wafvox/events"
	cases := []mutation{
		{"address http", "/url", set("http://hooks.example.com/x", "url")},
		{"address with query", "/url", set(good+"?token="+pasted, "url")},
		{"address user", "/url", set("https://u:"+pasted+"@hooks.example.com/x", "url")},
		{"address fragment", "/url", set(good+"#x", "url")},
		{"address variable", "/url", set("https://hooks.example.com/{action_id}", "url")},
		{"address variable in root", "/url", set("https://{host}/x", "url")},
		{"address decimal", "/url", set("https://2130706433/x", "url")},
		{"address parent directory", "/url", set("https://hooks.example.com/a/../b", "url")},
		{"address missing", "/url", unset("url")},
		{"plain key", "/signing/secret_ref", set(pasted, "signing", "secret_ref")},
		{"key missing", "/signing/secret_ref", unset("signing", "secret_ref")},
		{"scheme", "/signing/scheme", set("v2", "signing", "scheme")},
		{"extra field in signing", "/signing/key", set(pasted, "signing", "key")},
		{"signature missing", "/signing", unset("signing")},
		{"address flag text", "/include_ip", set("yes", "include_ip")},
		{"address flag missing", "/include_ip", unset("include_ip")},
		{"redirect enabled", "/follow_redirects", set(true, "follow_redirects")},
		{"connector type", "/connector", set("custom_rest", "connector")},
		{"version", "/version", set(2, "version")},
		{"timeout", "/timeout_ms", set(10001, "timeout_ms")},
		{"attempts", "/max_attempts", set(9, "max_attempts")},
		{"mode", "/mode", set("on", "mode")},
		{"free-form header", "/headers", set(map[string]any{"Authorization": "Bearer " + pasted}, "headers")},
		{"free-form body", "/body", set(map[string]any{"ip": "{ip}"}, "body")},
		{"scope", "/scope/path", set("search", "scope", "path")},
	}
	for _, c := range cases {
		var m map[string]any
		json.Unmarshal(webhookTemplate(t, good, nil), &m)
		c.edit(m)
		parsed, err := custom.ParseWebhook(encode(t, m))
		if err == nil || parsed != nil {
			t.Fatalf("%s: invalid notification template was accepted", c.name)
		}
		failure, ok := err.(*custom.TemplateError)
		if !ok || failure.Pointer != c.pointer || failure.Reason == "" || leaks(err.Error(), pasted) {
			t.Fatalf("%s: error must point to path %q and must not leak the value: %v", c.name, c.pointer, err)
		}
		if _, err := custom.ImportWebhook(encode(t, m)); err == nil {
			t.Fatalf("%s: import must apply the same validation", c.name)
		}
	}
	parsed, err := custom.ParseWebhook(webhookTemplate(t, good, nil))
	if err != nil {
		t.Fatalf("valid notification template was rejected: %v", err)
	}
	first, err := parsed.Export()
	if err != nil || !strings.HasPrefix(string(first), "{\n  \"version\": 1,\n  \"connector\": \"custom_webhook\",") {
		t.Fatalf("unexpected export: %s %v", first, err)
	}
	again, err := custom.ImportWebhook(first)
	if err != nil {
		t.Fatalf("exported template could not be imported: %v", err)
	}
	second, _ := again.Export()
	if !bytes.Equal(first, second) {
		t.Fatalf("export is not stable")
	}
	c := newClock()
	tn := newTenant(t, c)
	if _, err := custom.New(hookConfig(webhookTemplate(t, good, nil)), tn.deps(nil, "other.example.com")); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("notification address outside the allowlist was accepted: %v", err)
	}
	if _, err := custom.New(hookConfig(webhookTemplate(t, good, nil)), tn.deps(nil, hookHost)); err != nil {
		t.Fatalf("allowed notification address was rejected: %v", err)
	}
	withSettings := hookConfig(webhookTemplate(t, good, nil))
	withSettings.Settings = map[string]string{"url": "https://evil.example.com/x"}
	if _, err := custom.New(withSettings, tn.deps(nil, hookHost)); err == nil {
		t.Fatalf("a setting outside the template was accepted")
	}
}

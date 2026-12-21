package custom_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/custom"
	"wafcore/internal/waf/custom/customfake"
)

func withProbe(m map[string]any) {
	m["operations"].(map[string]any)["probe"] = map[string]any{"method": "GET", "path": "/api/v1/ping", "accept": []any{200}}
}

func absentOn404(m map[string]any) {
	at(m, "operations", "status")["absent_on_404"] = true
}

func TestRegistryOpensBothCustomProviders(t *testing.T) {
	providers := waf.Providers()
	if !slices.Contains(providers, custom.ProviderREST) || !slices.Contains(providers, custom.ProviderWebhook) {
		t.Fatalf("custom connectors are not registered: %v", providers)
	}
	c := newClock()
	conn, err := waf.Open(config(exampleBytes(t), waf.ModeDryRun), offline(t, c))
	if err != nil {
		t.Fatalf("sample connection could not be opened: %v", err)
	}
	if conn.Provider() != "custom_rest" || conn.Account() != "custom_rest:waf.example.invalid" {
		t.Fatalf("unexpected provider or queue name: %s %s", conn.Provider(), conn.Account())
	}
	caps := conn.Capabilities()
	if !caps.Block || !caps.Remove || !caps.ReadMembership || caps.NotifyOnly || caps.PublishList || !caps.LocalExpiry || caps.ProviderExpiry || !caps.IPv4 || !caps.IPv6 {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	codes := map[string]bool{}
	for _, limit := range caps.Limits {
		if limit.Detail == "" {
			t.Fatalf("limit description is empty: %s", limit.Code)
		}
		codes[limit.Code] = true
	}
	if !codes["MEMBER_LISTING_NOT_SUPPORTED"] || !codes["SCOPE_NOT_VERIFIABLE"] || len(caps.Permissions) == 0 {
		t.Fatalf("limits or permissions are missing: %+v", caps)
	}
	attempts, ok := conn.(interface {
		MaxAttempts() int
		Timeout() time.Duration
	})
	if !ok || attempts.MaxAttempts() != 3 || attempts.Timeout() != 2*time.Second {
		t.Fatalf("attempt limit and timeout must be exposed through a method")
	}
	if members, err := conn.Members(context.Background()); members != nil || waf.KindOf(err) != waf.Unsupported || waf.CodeOf(err) != "MEMBER_LISTING_NOT_SUPPORTED" {
		t.Fatalf("member list must not be supported: %v", err)
	}
}

func TestNewValidatesConfigurationStrictly(t *testing.T) {
	c := newClock()
	good := config(exampleBytes(t), waf.ModeDryRun)
	cases := map[string]func(cfg *waf.Config, deps *waf.Deps){
		"no template":      func(cfg *waf.Config, deps *waf.Deps) { cfg.Template = nil },
		"template corrupt": func(cfg *waf.Config, deps *waf.Deps) { cfg.Template = []byte(`{"version":1}`) },
		"extra setting": func(cfg *waf.Config, deps *waf.Deps) {
			cfg.Settings = map[string]string{"base_url": "https://evil.example.com"}
		},
		"mode mismatch":       func(cfg *waf.Config, deps *waf.Deps) { cfg.Mode = waf.ModeLive },
		"scope mismatch":      func(cfg *waf.Config, deps *waf.Deps) { cfg.Scope.Path = "/login" },
		"wrong provider":      func(cfg *waf.Config, deps *waf.Deps) { cfg.Provider = "cloudflare" },
		"invalid id":          func(cfg *waf.Config, deps *waf.Deps) { cfg.ID = "X" },
		"no client":           func(cfg *waf.Config, deps *waf.Deps) { deps.HTTP = nil },
		"no vault":            func(cfg *waf.Config, deps *waf.Deps) { deps.Secrets = nil },
		"no clock":            func(cfg *waf.Config, deps *waf.Deps) { deps.Now = nil },
		"endpoint http":       func(cfg *waf.Config, deps *waf.Deps) { deps.Endpoint = "http://127.0.0.1:8080" },
		"endpoint with query": func(cfg *waf.Config, deps *waf.Deps) { deps.Endpoint = "https://waf.example.com/x?y=1" },
		"endpoint user":       func(cfg *waf.Config, deps *waf.Deps) { deps.Endpoint = "https://a:b@waf.example.com" },
		"notification template": func(cfg *waf.Config, deps *waf.Deps) {
			cfg.Template = webhookTemplate(t, "https://hooks.example.com/wafvox/events", nil)
		},
	}
	for name, edit := range cases {
		cfg, deps := good, offline(t, c)
		edit(&cfg, &deps)
		if conn, err := custom.New(cfg, deps); err == nil || conn != nil {
			t.Fatalf("%s: invalid connection was accepted", name)
		}
	}
	tn := newTenant(t, c)
	live := config(liveTemplate(t, "https://waf.example.com", nil), waf.ModeLive)
	if _, err := custom.New(live, tn.deps(nil, "other.example.com")); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("root outside the allowlist was accepted: %v", err)
	}
	if _, err := custom.New(live, tn.deps(nil, "waf.example.com:8443")); err == nil {
		t.Fatalf("allow root on a different port must not match")
	}
	if _, err := custom.New(live, tn.deps(nil, "waf.example.com")); err != nil {
		t.Fatalf("allowed root was rejected: %v", err)
	}
	oauth := config(liveTemplate(t, "https://waf.example.com", func(m map[string]any) {
		m["auth"] = map[string]any{"type": "oauth2_client_credentials", "token_url": "https://idp.example.com/oauth/token", "client_id": "agent", "client_secret_ref": "agent://secret/oauth"}
	}), waf.ModeLive)
	if _, err := custom.New(oauth, tn.deps(nil, "waf.example.com")); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("token address outside the allowlist was accepted: %v", err)
	}
	if _, err := custom.New(oauth, tn.deps(nil, "waf.example.com", "idp.example.com")); err != nil {
		t.Fatalf("allowed token address was rejected: %v", err)
	}
}

type capture struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   [][]byte
}

func (c *capture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	c.requests = append(c.requests, r)
	c.bodies = append(c.bodies, body)
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		io.WriteString(w, `{"data":{"id":"rec-1","state":"active"}}`)
	case http.MethodPut:
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"data":{"id":"rec-1","state":"active"}}`)
	default:
		io.WriteString(w, `{"data":{"id":"rec-1","state":"revoked"}}`)
	}
}

func TestEveryVariableIsMappedWithItsType(t *testing.T) {
	c := newClock()
	seen := &capture{}
	s := listen(t, seen, nil)
	tn := newTenant(t, c)
	tn.secret("custom-waf-demo", bearerSecret)
	template := liveTemplate(t, s.url(apiHost), func(m map[string]any) {
		ban := at(m, "operations", "ban")
		ban["method"] = "PUT"
		ban["headers"] = map[string]any{"Idempotency-Key": "{operation_id}", "X-Request-Id": "{action_id}", "X-Correlation-Id": "constant-value"}
		ban["body"] = map[string]any{
			"address": "{ip}", "host": "{host}", "method": "{method}", "path": "{path}", "ttl_seconds": "{remaining_seconds}",
			"expires_at": "{expires_at}", "reason_code": "{reason_code}", "external_id": "{action_id}",
			"meta":  map[string]any{"operation": "{operation_id}", "inner": map[string]any{"again": "{ip}"}},
			"label": "constant text", "priority": 5, "ratio": 1.5, "enabled": true, "disabled": false, "nothing": nil,
		}
		unban := at(m, "operations", "unban")
		unban["method"] = "POST"
		unban["path"] = "/api/v1/revocations/{remote_id}"
		unban["body"] = map[string]any{"id": "{remote_id}", "why": "{reason_code}", "by": "{action_id}", "op": "{operation_id}"}
		unban["accept"] = []any{200}
	})
	conn, err := custom.New(config(template, waf.ModeLive), tn.deps(roots(s), apiHost+":"+s.port))
	if err != nil {
		t.Fatalf("connector could not be built: %v", err)
	}
	c.Advance(100 * time.Second)
	m := member(c)
	m.RequestedAt = epoch
	m.ExpiresAt = epoch.Add(600*time.Second + 400*time.Millisecond)
	m.IP = netip.MustParseAddr("::ffff:192.0.2.25")
	status, err := conn.Add(context.Background(), m)
	if err != nil || status.Presence != waf.Present || status.Owner != waf.OwnerOurs || status.RemoteRef != "rec-1" || status.Evidence != waf.EvidenceMembership || !status.CheckedAt.Equal(c.Now()) {
		t.Fatalf("unexpected add result: %+v %v", status, err)
	}
	if len(seen.requests) != 2 {
		t.Fatalf("one write and one verification were expected: %d", len(seen.requests))
	}
	ban := seen.requests[0]
	if ban.Method != "PUT" || ban.URL.Path != "/api/v1/restrictions" || ban.URL.RawQuery != "" || ban.Host != apiHost+":"+s.port {
		t.Fatalf("unexpected ban request: %s %s", ban.Method, ban.URL)
	}
	if ban.Header.Get("Authorization") != "Bearer "+bearerSecret || ban.Header.Get("Idempotency-Key") != "act_demo_000001-ban" || ban.Header.Get("X-Request-Id") != "act_demo_000001" || ban.Header.Get("X-Correlation-Id") != "constant-value" || ban.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("unexpected ban headers: %v", ban.Header)
	}
	var got any
	decoder := json.NewDecoder(bytes.NewReader(seen.bodies[0]))
	decoder.UseNumber()
	if err := decoder.Decode(&got); err != nil {
		t.Fatalf("ban body is not JSON: %v", err)
	}
	wantBody := map[string]any{
		"address": "192.0.2.25", "host": "shop.example.com", "method": "GET", "path": "/search", "ttl_seconds": json.Number("500"),
		"expires_at": "2026-12-17T18:10:00Z", "reason_code": "REPEATED_VERIFIED_HIGH", "external_id": "act_demo_000001",
		"meta":  map[string]any{"operation": "act_demo_000001-ban", "inner": map[string]any{"again": "192.0.2.25"}},
		"label": "constant text", "priority": json.Number("5"), "ratio": json.Number("1.5"), "enabled": true, "disabled": false, "nothing": nil,
	}
	if !reflect.DeepEqual(got, wantBody) {
		t.Fatalf("unexpected ban body:\n%s", seen.bodies[0])
	}
	check := seen.requests[1]
	if check.Method != "GET" || check.URL.Path != "/api/v1/restrictions/rec-1" || len(seen.bodies[1]) != 0 || check.Header.Get("Idempotency-Key") != "" || check.Header.Get("Content-Type") != "" {
		t.Fatalf("unexpected status request: %s %s", check.Method, check.URL)
	}
	owned := held(m, status)
	owned.OperationID = "act_demo_000001-unban"
	removed, err := conn.Remove(context.Background(), owned)
	if err != nil || removed.Presence != waf.Pending || removed.Evidence != waf.EvidenceAccepted {
		t.Fatalf("removal must not count as complete while the state still looks active: %+v %v", removed, err)
	}
	if len(seen.requests) != 5 {
		t.Fatalf("a read, a delete and a verification were expected: %d", len(seen.requests))
	}
	unban := seen.requests[3]
	var unbanBody any
	json.Unmarshal(seen.bodies[3], &unbanBody)
	if unban.Method != "POST" || unban.URL.Path != "/api/v1/revocations/rec-1" || unban.Header.Get("Idempotency-Key") != "act_demo_000001-unban" ||
		!reflect.DeepEqual(unbanBody, map[string]any{"id": "rec-1", "why": "REPEATED_VERIFIED_HIGH", "by": "act_demo_000001", "op": "act_demo_000001-unban"}) {
		t.Fatalf("unexpected delete request: %s %s %s", unban.Method, unban.URL, seen.bodies[3])
	}
	six := member(c)
	six.IP = netip.MustParseAddr("2001:db8::25")
	if _, err := conn.Add(context.Background(), six); err != nil {
		t.Fatalf("IPv6 address could not be added: %v", err)
	}
	if !bytes.Contains(seen.bodies[5], []byte(`"address":"2001:db8::25"`)) {
		t.Fatalf("IPv6 address must be sent in canonical form: %s", seen.bodies[5])
	}
}

func TestAddRefusesInvalidInputsWithoutAnyCall(t *testing.T) {
	r := setup(t, nil)
	cases := map[string]struct {
		code string
		edit func(m *waf.Member)
	}{
		"exceeds the duration limit": {"TTL_EXCEEDS_LIMIT", func(m *waf.Member) { m.ExpiresAt = m.RequestedAt.Add(601 * time.Second) }},
		"expired": {"RESTRICTION_EXPIRED", func(m *waf.Member) {
			m.RequestedAt = epoch.Add(-time.Hour)
			m.ExpiresAt = epoch.Add(500 * time.Millisecond)
		}},
		"scope differs":    {"SCOPE_MISMATCH", func(m *waf.Member) { m.Scope.Path = "/login" }},
		"domain differs":   {"SCOPE_MISMATCH", func(m *waf.Member) { m.Scope.Host = "other.example.com" }},
		"invalid reason":   {"VARIABLE_INVALID", func(m *waf.Member) { m.ReasonCode = "a b\r\nX: 1" }},
		"long reason":      {"VARIABLE_INVALID", func(m *waf.Member) { m.ReasonCode = strings.Repeat("A", 81) }},
		"operation id":     {"VARIABLE_INVALID", func(m *waf.Member) { m.OperationID = "act_demo_000001\r\nX-Evil: 1" }},
		"action id":        {"VARIABLE_INVALID", func(m *waf.Member) { m.ActionID = `act_demo_"},"x":{"` }},
		"loopback address": {"MEMBER_INVALID", func(m *waf.Member) { m.IP = netip.MustParseAddr("127.0.0.1") }},
		"no address":       {"MEMBER_INVALID", func(m *waf.Member) { m.IP = netip.Addr{} }},
		"no expiry":        {"MEMBER_INVALID", func(m *waf.Member) { m.ExpiresAt = time.Time{} }},
	}
	for name, c := range cases {
		m := member(r.clock)
		c.edit(&m)
		status, err := r.conn.Add(context.Background(), m)
		want(t, err, waf.Rejected, c.code)
		empty(t, status)
		if _, err := r.conn.Preview(waf.OpAdd, m); err == nil {
			t.Fatalf("%s: preview accepted invalid input", name)
		}
	}
	m := member(r.clock)
	for _, ref := range []string{"../admin", "a/b", "a b", "a%2fb", strings.Repeat("a", 81), "r\u00e9cord"} {
		m.RemoteRef, m.Claimed = ref, true
		status, err := r.conn.Status(context.Background(), m)
		want(t, err, waf.Rejected, "REMOTE_REF_INVALID")
		empty(t, status)
		status, err = r.conn.Remove(context.Background(), m)
		want(t, err, waf.Rejected, "REMOTE_REF_INVALID")
		empty(t, status)
	}
	m.RemoteRef, m.Claimed = "", false
	status, err := r.conn.Status(context.Background(), m)
	want(t, err, waf.Unsupported, "REMOTE_REF_REQUIRED")
	empty(t, status)
	status, err = r.conn.Remove(context.Background(), m)
	want(t, err, waf.Unsupported, "REMOTE_REF_REQUIRED")
	empty(t, status)
	if r.fake.Calls() != 0 {
		t.Fatalf("a network call was made for invalid input: %d", r.fake.Calls())
	}
}

func TestBearerLifecycleAgainstTheExampleAPI(t *testing.T) {
	r := setup(t, nil)
	m, status := r.add()
	if status.Presence != waf.Present || status.Owner != waf.OwnerOurs || status.Evidence != waf.EvidenceMembership || status.RemoteRef == "" || !status.CheckedAt.Equal(r.clock.Now()) || !status.ProviderExpiry.IsZero() {
		t.Fatalf("unexpected add result: %+v", status)
	}
	records := r.fake.Records()
	if len(records) != 1 || records[0].ID != status.RemoteRef || records[0].Address != "192.0.2.25" || records[0].Host != "shop.example.com" || records[0].Method != "GET" || records[0].Path != "/search" ||
		records[0].TTL != 600 || !records[0].ExpiresAt.Equal(epoch.Add(10*time.Minute)) || records[0].ReasonCode != "REPEATED_VERIFIED_HIGH" || records[0].ExternalID != "act_demo_000001" || records[0].Key != "act_demo_000001-ban" {
		t.Fatalf("unexpected remote record: %+v", records)
	}
	again, err := r.conn.Add(context.Background(), m)
	if err != nil || again.Presence != waf.Present || again.Owner != waf.OwnerOurs || again.RemoteRef != status.RemoteRef || r.fake.Writes() != 1 {
		t.Fatalf("no second write must be made for a record we hold: %+v %v writes=%d", again, err, r.fake.Writes())
	}
	read, err := r.conn.Status(context.Background(), m)
	if err != nil || read.Presence != waf.Present || read.Owner != waf.OwnerOurs || read.Evidence != waf.EvidenceMembership || read.RemoteRef != status.RemoteRef {
		t.Fatalf("unexpected status: %+v %v", read, err)
	}
	m.OperationID = "act_demo_000001-unban"
	gone, err := r.conn.Remove(context.Background(), m)
	if err != nil || gone.Presence != waf.Absent || gone.Evidence != waf.EvidenceRemoval || gone.Owner != waf.OwnerOurs || !gone.CheckedAt.Equal(r.clock.Now()) {
		t.Fatalf("unexpected delete result: %+v %v", gone, err)
	}
	if r.fake.Writes() != 2 || r.fake.Records()[0].State != "revoked" {
		t.Fatalf("remote record was not removed: %+v", r.fake.Records())
	}
	repeat, err := r.conn.Remove(context.Background(), m)
	if err != nil || repeat.Presence != waf.Absent || repeat.Evidence != waf.EvidenceRemoval || r.fake.Writes() != 2 {
		t.Fatalf("no rewrite must be made for a removed record: %+v %v", repeat, err)
	}
	after, err := r.conn.Status(context.Background(), m)
	if err != nil || after.Presence != waf.Absent || after.Evidence != waf.EvidenceRemoval {
		t.Fatalf("removed record must appear absent: %+v %v", after, err)
	}
	m.OperationID = "act_demo_000001-ban2"
	renewed, err := r.conn.Add(context.Background(), m)
	if err != nil || renewed.Presence != waf.Present || renewed.RemoteRef == status.RemoteRef || r.fake.Writes() != 3 {
		t.Fatalf("removed record must be re-addable: %+v %v", renewed, err)
	}
}

func TestAcceptedIsNeverCompletionUntilStatusShowsActive(t *testing.T) {
	r := setup(t, nil)
	r.fake.SetAsync(2)
	m, status := r.add()
	if status.Presence != waf.Pending || status.Evidence != waf.EvidenceAccepted || status.RemoteRef == "" || status.Operation != status.RemoteRef || status.Owner != waf.OwnerOurs {
		t.Fatalf("202 must not count as completion: %+v", status)
	}
	if r.fake.Calls() != 1 {
		t.Fatalf("only the ban call was expected after 202: %d", r.fake.Calls())
	}
	onlyPending := m
	onlyPending.RemoteRef = ""
	for range 2 {
		read, err := r.conn.Status(context.Background(), onlyPending)
		if err != nil || read.Presence != waf.Pending || read.Evidence != waf.EvidenceAccepted || read.Operation != status.Operation || read.RemoteRef != status.RemoteRef {
			t.Fatalf("counted as complete before the active state was seen: %+v %v", read, err)
		}
	}
	read, err := r.conn.Status(context.Background(), onlyPending)
	if err != nil || read.Presence != waf.Present || read.Evidence != waf.EvidenceMembership || read.Owner != waf.OwnerOurs || read.Operation != "" {
		t.Fatalf("active state must be membership evidence: %+v %v", read, err)
	}
	r.fake.SetUnbanStatus(http.StatusAccepted)
	m.OperationID = "act_demo_000001-unban"
	removing, err := r.conn.Remove(context.Background(), m)
	if err != nil || removing.Presence != waf.Pending || removing.Evidence != waf.EvidenceAccepted || removing.Operation != m.RemoteRef {
		t.Fatalf("202 on delete must not count as completion: %+v %v", removing, err)
	}
	r.fake.SetAsync(0)
	for range 3 {
		read, err = r.conn.Status(context.Background(), m)
		if err != nil {
			t.Fatalf("status could not be read: %v", err)
		}
	}
	if read.Presence != waf.Absent || read.Evidence != waf.EvidenceRemoval {
		t.Fatalf("removal state must be seen: %+v", read)
	}
}

func TestLostResponseAfterApplyIsUnknownAndRetryIsSafe(t *testing.T) {
	r := setup(t, nil)
	r.fake.DropNextResponse()
	m := member(r.clock)
	status, err := r.conn.Add(context.Background(), m)
	want(t, err, waf.Unknown, "RESPONSE_LOST")
	empty(t, status)
	if r.fake.Writes() != 1 {
		t.Fatalf("write must have been applied")
	}
	status, err = r.conn.Add(context.Background(), m)
	if err != nil || status.Presence != waf.Present || r.fake.Writes() != 1 || len(r.fake.Records()) != 1 {
		t.Fatalf("retry must find the same record: %+v %v writes=%d", status, err, r.fake.Writes())
	}
	owned := held(m, status)
	owned.OperationID = "act_demo_000001-unban"
	r.fake.DropNextResponse()
	gone, err := r.conn.Remove(context.Background(), owned)
	want(t, err, waf.Unknown, "RESPONSE_LOST")
	empty(t, gone)
	gone, err = r.conn.Remove(context.Background(), owned)
	if err != nil || gone.Presence != waf.Absent || gone.Evidence != waf.EvidenceRemoval || r.fake.Writes() != 2 {
		t.Fatalf("retry must verify the removal: %+v %v", gone, err)
	}
	r.site.server.Close()
	status, err = r.connect(nil).Add(context.Background(), member(r.clock))
	if waf.KindOf(err) != waf.Temporary {
		t.Fatalf("a connection that cannot be established must be a transient error: %v", err)
	}
	empty(t, status)
}

func TestMalformedResponsesAreNeverSuccess(t *testing.T) {
	bans := map[string]customfake.Shape{
		"REMOTE_ID_INVALID":     {WrongIDType: true},
		"REMOTE_ID_MISSING":     {OmitID: true},
		"RESPONSE_BODY_MISSING": {EmptyBody: true},
		"RESPONSE_NOT_JSON":     {NotJSON: true},
	}
	for code, shape := range bans {
		for _, async := range []int{0, 1} {
			r := setup(t, nil)
			r.fake.SetAsync(async)
			r.fake.SetShape(shape)
			status, err := r.conn.Add(context.Background(), member(r.clock))
			want(t, err, waf.Unknown, code)
			empty(t, status)
		}
	}
	reads := map[string]customfake.Shape{
		"STATE_INVALID":         {WrongStateType: true},
		"STATE_MISSING":         {OmitState: true},
		"RESPONSE_BODY_MISSING": {EmptyBody: true},
		"RESPONSE_NOT_JSON":     {NotJSON: true},
	}
	for code, shape := range reads {
		r := setup(t, nil)
		m, _ := r.add()
		r.fake.SetShape(shape)
		status, err := r.conn.Status(context.Background(), m)
		want(t, err, waf.Unknown, code)
		empty(t, status)
		m.OperationID = "act_demo_000001-unban"
		status, err = r.conn.Remove(context.Background(), m)
		want(t, err, waf.Unknown, code)
		empty(t, status)
		if r.fake.Writes() != 1 {
			t.Fatalf("no delete must be made with an unreadable state")
		}
	}
	r := setup(t, nil)
	r.fake.SetShape(customfake.Shape{WrongStateType: true})
	status, err := r.conn.Add(context.Background(), member(r.clock))
	if err != nil || status.Presence != waf.Pending || status.Evidence != waf.EvidenceAccepted || status.RemoteRef == "" {
		t.Fatalf("unverifiable add must count only as accepted: %+v %v", status, err)
	}
}

type scripted struct {
	mu      sync.Mutex
	replies []func(w http.ResponseWriter, r *http.Request)
	calls   int
}

func (s *scripted) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	io.Copy(io.Discard, r.Body)
	s.mu.Lock()
	index := s.calls
	s.calls++
	s.mu.Unlock()
	if index >= len(s.replies) {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	s.replies[index](w, r)
}

func body(status int, text string) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, text)
	}
}

func scriptedConn(t *testing.T, edit func(map[string]any), replies ...func(w http.ResponseWriter, r *http.Request)) (waf.Connector, *scripted, *clock) {
	t.Helper()
	c := newClock()
	script := &scripted{replies: replies}
	s := listen(t, script, nil)
	tn := newTenant(t, c)
	tn.secret("custom-waf-demo", bearerSecret)
	conn, err := custom.New(config(liveTemplate(t, s.url(apiHost), edit), waf.ModeLive), tn.deps(roots(s), apiHost+":"+s.port))
	if err != nil {
		t.Fatalf("connector could not be built: %v", err)
	}
	return conn, script, c
}

func TestResponseShapesAreCheckedStrictly(t *testing.T) {
	bad := map[string]string{
		`{"data":{"id":"../admin","state":"active"}}`:       "REMOTE_ID_INVALID",
		`{"data":{"id":"","state":"active"}}`:               "REMOTE_ID_INVALID",
		`{"data":{"id":"` + strings.Repeat("a", 81) + `"}}`: "REMOTE_ID_INVALID",
		`{"data":{"id":["rec-1"]}}`:                         "REMOTE_ID_INVALID",
		`{"data":{"id":{"value":"rec-1"}}}`:                 "REMOTE_ID_INVALID",
		`{"data":{"id":true}}`:                              "REMOTE_ID_INVALID",
		`{"data":{"id":null}}`:                              "REMOTE_ID_INVALID",
		`{"data":{"id":12}}`:                                "REMOTE_ID_INVALID",
		`{"data":"rec-1"}`:                                  "REMOTE_ID_MISSING",
		`{"data":null}`:                                     "REMOTE_ID_MISSING",
		`{"id":"rec-1"}`:                                    "REMOTE_ID_MISSING",
		`[]`:                                                "REMOTE_ID_MISSING",
		`null`:                                              "REMOTE_ID_MISSING",
		`{"data":{"id":"rec-1"}} {"data":{"id":"rec-2"}}`:   "RESPONSE_NOT_JSON",
		`{"data":{"id":"rec-1"},"data":{"id":"rec-2"}}`:     "RESPONSE_NOT_JSON",
		`{"data":{"id":"rec-1"}`:                            "RESPONSE_NOT_JSON",
		`   `:                                               "RESPONSE_BODY_MISSING",
		`{"data":{"id":"rec-1","pad":"` + strings.Repeat("a", 1<<20) + `"}}`: "RESPONSE_TOO_LARGE",
	}
	for text, code := range bad {
		for _, status := range []int{201, 202} {
			conn, script, c := scriptedConn(t, nil, body(status, text))
			got, err := conn.Add(context.Background(), member(c))
			want(t, err, waf.Unknown, code)
			empty(t, got)
			if script.calls != 1 {
				t.Fatalf("another call was made after an invalid response: %d", script.calls)
			}
		}
	}
	states := map[string]string{
		`{"data":{"state":["active"]}}`:       "STATE_INVALID",
		`{"data":{"state":null}}`:             "STATE_INVALID",
		`{"data":{"state":true}}`:             "STATE_INVALID",
		`{"data":{"state":"a\nb"}}`:           "STATE_INVALID",
		`{"data":{"State":"active"}}`:         "STATE_MISSING",
		`{"state":"active"}`:                  "STATE_MISSING",
		`{"data":[{"state":"active"}]}`:       "STATE_MISSING",
		`"active"`:                            "STATE_MISSING",
		``:                                    "RESPONSE_BODY_MISSING",
		`active`:                              "RESPONSE_NOT_JSON",
		`<html>active</html>`:                 "RESPONSE_NOT_JSON",
		`{"data":{"state":"active"}}trailing`: "RESPONSE_NOT_JSON",
	}
	for text, code := range states {
		conn, _, c := scriptedConn(t, nil, body(200, text))
		m := member(c)
		m.RemoteRef, m.Claimed = "rec-1", true
		got, err := conn.Status(context.Background(), m)
		want(t, err, waf.Unknown, code)
		empty(t, got)
	}
	conn, _, c := scriptedConn(t, nil, body(200, `{"data":{"state":"paused"}}`))
	m := member(c)
	m.RemoteRef, m.Claimed = "rec-1", true
	got, err := conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Pending || got.Evidence != waf.EvidenceAccepted {
		t.Fatalf("unrecognised state must count as neither active nor removed: %+v %v", got, err)
	}
	conn, _, c = scriptedConn(t, func(m map[string]any) {
		at(m, "operations", "ban")["remote_id_pointer"] = "/items/0/id"
		at(m, "operations", "status")["state_pointer"] = "/items/0/st"
	}, body(201, `{"items":[{"id":"rec-7"}]}`), body(200, `{"items":[{"st":"active"}]}`))
	got, err = conn.Add(context.Background(), member(c))
	if err != nil || got.RemoteRef != "rec-7" || got.Presence != waf.Present {
		t.Fatalf("response path inside an array must be resolved: %+v %v", got, err)
	}
}

func TestUnexpectedStatusesAreMappedAndNeverSuccess(t *testing.T) {
	plain := func(status int, headers ...string) func(w http.ResponseWriter, r *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			for i := 0; i+1 < len(headers); i += 2 {
				w.Header().Set(headers[i], headers[i+1])
			}
			w.WriteHeader(status)
			io.WriteString(w, `{"data":{"id":"rec-1","state":"active"}}`)
		}
	}
	cases := []struct {
		reply func(w http.ResponseWriter, r *http.Request)
		kind  waf.Kind
		code  string
	}{
		{plain(200), waf.Unknown, "UNEXPECTED_STATUS"},
		{plain(204), waf.Unknown, "UNEXPECTED_STATUS"},
		{plain(301, "Location", "https://waf.example.com/x"), waf.Rejected, "REDIRECT_REFUSED"},
		{plain(307, "Location", "https://127.0.0.1/x"), waf.Rejected, "REDIRECT_REFUSED"},
		{plain(400), waf.Rejected, "REQUEST_REJECTED"},
		{plain(401), waf.Auth, "AUTH_REJECTED"},
		{plain(403), waf.Auth, "AUTH_REJECTED"},
		{plain(404), waf.Rejected, "UNEXPECTED_NOT_FOUND"},
		{plain(409), waf.Conflict, "VERSION_CONFLICT"},
		{plain(422), waf.Rejected, "REQUEST_REJECTED"},
		{plain(429, "Retry-After", "7"), waf.RateLimited, "RATE_LIMITED"},
		{plain(500), waf.Temporary, "PROVIDER_UNAVAILABLE"},
		{plain(503), waf.Temporary, "PROVIDER_UNAVAILABLE"},
	}
	for _, c := range cases {
		conn, script, clk := scriptedConn(t, nil, c.reply)
		got, err := conn.Add(context.Background(), member(clk))
		want(t, err, c.kind, c.code)
		empty(t, got)
		if script.calls != 1 {
			t.Fatalf("another call was made after %s: %d", c.code, script.calls)
		}
		if c.code == "RATE_LIMITED" {
			var failure *waf.Error
			if !asError(err, &failure) || failure.RetryAfter != 7*time.Second {
				t.Fatalf("wait duration must be carried: %v", err)
			}
		}
	}
	for _, c := range cases[2:] {
		conn, _, clk := scriptedConn(t, nil, c.reply)
		m := member(clk)
		m.RemoteRef, m.Claimed = "rec-1", true
		got, err := conn.Status(context.Background(), m)
		want(t, err, c.kind, c.code)
		empty(t, got)
		conn, script, clk := scriptedConn(t, nil, body(200, `{"data":{"state":"active"}}`), c.reply)
		got, err = conn.Remove(context.Background(), m)
		want(t, err, c.kind, c.code)
		empty(t, got)
		if script.calls != 2 {
			t.Fatalf("another call was made after the delete error: %d", script.calls)
		}
	}
	conn, _, clk := scriptedConn(t, nil, body(200, `{"data":{"state":"active"}}`), plain(205))
	m := member(clk)
	m.RemoteRef, m.Claimed = "rec-1", true
	got, err := conn.Remove(context.Background(), m)
	want(t, err, waf.Unknown, "UNEXPECTED_STATUS")
	empty(t, got)
}

func asError(err error, target **waf.Error) bool {
	for err != nil {
		if failure, ok := err.(*waf.Error); ok {
			*target = failure
			return true
		}
		unwrapper, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = unwrapper.Unwrap()
	}
	return false
}

func TestNotFoundIsRemovalEvidenceOnlyUnderBothConditions(t *testing.T) {
	r := setup(t, nil)
	m, _ := r.add()
	r.fake.Purge(m.RemoteRef)
	status, err := r.conn.Status(context.Background(), m)
	want(t, err, waf.Rejected, "UNEXPECTED_NOT_FOUND")
	empty(t, status)
	m.OperationID = "act_demo_000001-unban"
	status, err = r.conn.Remove(context.Background(), m)
	want(t, err, waf.Rejected, "UNEXPECTED_NOT_FOUND")
	empty(t, status)
	if r.fake.Writes() != 1 {
		t.Fatalf("no delete must be attempted after a 404 without evidence")
	}

	r = setup(t, absentOn404)
	m, _ = r.add()
	r.fake.Purge(m.RemoteRef)
	status, err = r.conn.Status(context.Background(), m)
	want(t, err, waf.Unknown, "NOT_FOUND_UNPROVEN")
	empty(t, status)

	r = setup(t, func(m map[string]any) { absentOn404(m); withProbe(m) })
	m, _ = r.add()
	r.fake.Purge(m.RemoteRef)
	before := len(r.fake.Requests())
	status, err = r.conn.Status(context.Background(), m)
	if err != nil || status.Presence != waf.Absent || status.Evidence != waf.EvidenceRemoval || !status.CheckedAt.Equal(r.clock.Now()) {
		t.Fatalf("a 404 after the credentials were proven must be removal evidence: %+v %v", status, err)
	}
	calls := r.fake.Requests()[before:]
	if len(calls) != 3 || calls[0].Path != "/api/v1/restrictions/"+m.RemoteRef || calls[1].Path != "/api/v1/ping" || calls[2].Path != calls[0].Path {
		t.Fatalf("a credential probe and a re-read were expected after 404: %v", seenText(calls))
	}
	m.OperationID = "act_demo_000001-unban"
	status, err = r.conn.Remove(context.Background(), m)
	if err != nil || status.Presence != waf.Absent || status.Evidence != waf.EvidenceRemoval || r.fake.Writes() != 1 {
		t.Fatalf("proven absence must not require a delete: %+v %v", status, err)
	}

	r = setup(t, func(m map[string]any) { absentOn404(m); withProbe(m) })
	m, _ = r.add()
	r.fake.SetBlind(true)
	status, err = r.conn.Status(context.Background(), m)
	want(t, err, waf.Unknown, "NOT_FOUND_UNPROVEN")
	empty(t, status)
	m.OperationID = "act_demo_000001-unban"
	status, err = r.conn.Remove(context.Background(), m)
	if err == nil || status.Presence == waf.Absent {
		t.Fatalf("a 404 with unproven credentials must not count as removal: %+v", status)
	}
	empty(t, status)

	r = setup(t, func(m map[string]any) { absentOn404(m); withProbe(m) })
	m, _ = r.add()
	r.fake.Purge(m.RemoteRef)
	r.fake.Revoke()
	status, err = r.conn.Status(context.Background(), m)
	want(t, err, waf.Auth, "AUTH_REJECTED")
	empty(t, status)

	r = setup(t, absentOn404)
	r.fake.SetHardDelete(true)
	m, _ = r.add()
	m.OperationID = "act_demo_000001-unban"
	status, err = r.conn.Remove(context.Background(), m)
	if err != nil || status.Presence != waf.Absent || status.Evidence != waf.EvidenceRemoval || status.Owner != waf.OwnerOurs {
		t.Fatalf("a 404 with credentials proven in the same operation is removal evidence: %+v %v", status, err)
	}

	r = setup(t, nil)
	r.fake.SetHardDelete(true)
	m, _ = r.add()
	m.OperationID = "act_demo_000001-unban"
	status, err = r.conn.Remove(context.Background(), m)
	if err != nil || status.Presence != waf.Pending || status.Evidence != waf.EvidenceAccepted || status.Operation != m.RemoteRef {
		t.Fatalf("a 404 must not be removal evidence while absent_on_404 is off: %+v %v", status, err)
	}
	status, err = r.conn.Status(context.Background(), m)
	want(t, err, waf.Rejected, "UNEXPECTED_NOT_FOUND")
	empty(t, status)

	r = setup(t, absentOn404)
	r.fake.SetBlind(true)
	status, err = r.conn.Add(context.Background(), member(r.clock))
	want(t, err, waf.Rejected, "UNEXPECTED_NOT_FOUND")
	empty(t, status)
}

func TestRecordsWeDoNotHoldAreNeverClaimedOrDeleted(t *testing.T) {
	r := setup(t, nil)
	r.fake.Seed("cust-1", "active")
	m := member(r.clock)
	m.RemoteRef, m.Claimed = "cust-1", false
	status, err := r.conn.Status(context.Background(), m)
	if err != nil || status.Presence != waf.Present || status.Owner != waf.OwnerUnknown {
		t.Fatalf("a record we do not hold must not be adopted: %+v %v", status, err)
	}
	m.OperationID = "act_demo_000001-unban"
	status, err = r.conn.Remove(context.Background(), m)
	if err != nil || status.Presence != waf.Present || status.Owner != waf.OwnerForeign || r.fake.Writes() != 0 || r.fake.Records()[0].State != "active" {
		t.Fatalf("a record we do not hold must not be deleted: %+v %v", status, err)
	}
	m.OperationID = "act_demo_000001-ban"
	added, err := r.conn.Add(context.Background(), m)
	if err != nil || added.RemoteRef == "cust-1" || added.Owner != waf.OwnerOurs || r.fake.Writes() != 1 {
		t.Fatalf("an add with an unadopted reference must open a new record: %+v %v", added, err)
	}
	r.fake.SetState("cust-1", "revoked")
	m.RemoteRef, m.Claimed = "cust-1", false
	status, err = r.conn.Remove(context.Background(), m)
	if err != nil || status.Presence != waf.Absent || status.Owner != waf.OwnerUnknown || r.fake.Writes() != 1 {
		t.Fatalf("a removed record we do not hold must not be adopted: %+v %v", status, err)
	}
}

func TestRedirectsFromTheTargetAreNeverFollowed(t *testing.T) {
	c := newClock()
	other := customfake.New(c.Now, customfake.WithBearer(bearerSecret))
	otherSite := listen(t, other.Handler(), nil)
	fake := customfake.New(c.Now, customfake.WithBearer(bearerSecret))
	s := listen(t, fake.Handler(), nil)
	tn := newTenant(t, c)
	tn.secret("custom-waf-demo", bearerSecret)
	deps := tn.deps(roots(s, otherSite), apiHost+":"+s.port, "other.example.com:"+otherSite.port, "127.0.0.1:"+otherSite.port)
	conn, err := custom.New(config(liveTemplate(t, s.url(apiHost), withProbe), waf.ModeLive), deps)
	if err != nil {
		t.Fatalf("connector could not be built: %v", err)
	}
	m := member(c)
	for _, location := range []string{
		"https://127.0.0.1:" + otherSite.port + "/api/v1/restrictions",
		otherSite.url("other.example.com") + "/api/v1/restrictions",
		"http://169.254.169.254/latest/meta-data/",
	} {
		fake.RedirectNext(location)
		status, err := conn.Add(context.Background(), m)
		want(t, err, waf.Rejected, "REDIRECT_REFUSED")
		empty(t, status)
	}
	added, err := conn.Add(context.Background(), m)
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	owned := held(m, added)
	fake.RedirectNext(otherSite.url("other.example.com") + "/api/v1/restrictions/" + owned.RemoteRef)
	status, err := conn.Status(context.Background(), owned)
	want(t, err, waf.Rejected, "REDIRECT_REFUSED")
	empty(t, status)
	fake.RedirectNext("https://127.0.0.1:" + otherSite.port + "/api/v1/ping")
	report, err := conn.Test(context.Background(), scope())
	if err != nil || report.Authorized {
		t.Fatalf("redirected probe must not count as authorised: %+v %v", report, err)
	}
	if otherSite.hits.Load() != 0 || other.Calls() != 0 {
		t.Fatalf("redirect was followed and the credentials went to another address: %d", otherSite.hits.Load())
	}
}

func TestTestIsReadOnlyAndHonest(t *testing.T) {
	r := setup(t, withProbe)
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil || !report.Reachable || !report.Authorized || report.ScopeOK || !report.CheckedAt.Equal(r.clock.Now()) || !report.Capabilities.Block {
		t.Fatalf("unexpected probe report: %+v %v", report, err)
	}
	issues := map[string]bool{}
	for _, issue := range report.ScopeIssues {
		issues[issue.Code] = true
	}
	if !issues["SCOPE_NOT_VERIFIABLE"] || issues["SCOPE_MISMATCH"] {
		t.Fatalf("it must be reported that the scope cannot be proven: %+v", report.ScopeIssues)
	}
	different := scope()
	different.Path = "/login"
	report, _ = r.conn.Test(context.Background(), different)
	issues = map[string]bool{}
	for _, issue := range report.ScopeIssues {
		issues[issue.Code] = true
	}
	if report.ScopeOK || !issues["SCOPE_MISMATCH"] {
		t.Fatalf("differing scope must be reported: %+v", report.ScopeIssues)
	}
	r.fake.Revoke()
	report, err = r.conn.Test(context.Background(), scope())
	if err != nil || !report.Reachable || report.Authorized {
		t.Fatalf("revoked credentials must appear unauthorised: %+v %v", report, err)
	}
	if r.fake.Writes() != 0 || len(r.fake.Records()) != 0 {
		t.Fatalf("test performed a write")
	}
	for _, request := range r.fake.Requests() {
		if request.Method != http.MethodGet {
			t.Fatalf("test must only read: %s", request.Method)
		}
	}
	r.site.server.Close()
	report, err = r.conn.Test(context.Background(), scope())
	if err != nil || report.Reachable || report.Authorized {
		t.Fatalf("closed target must appear unreachable: %+v %v", report, err)
	}
	bare := setup(t, nil)
	report, err = bare.conn.Test(context.Background(), scope())
	issues = map[string]bool{}
	for _, issue := range report.ScopeIssues {
		issues[issue.Code] = true
	}
	if err != nil || report.Reachable || report.Authorized || !issues["PROBE_NOT_CONFIGURED"] || bare.fake.Calls() != 0 {
		t.Fatalf("no network call must be made when there is no probe operation: %+v %v", report, err)
	}
}

func TestPreviewMatchesTheSpecExampleWithoutAnyNetworkOrVaultAccess(t *testing.T) {
	c := newClock()
	conn, err := custom.New(config(exampleBytes(t), waf.ModeDryRun), offline(t, c))
	if err != nil {
		t.Fatalf("sample connection could not be built: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "http-preview.json"))
	if err != nil {
		t.Fatalf("sample preview could not be read: %v", err)
	}
	var spec struct {
		Custom []any `json:"custom"`
	}
	if !strings.Contains(string(raw), `"Authorization": "Bearer [REDACTED]"`) {
		t.Fatalf("sample preview carries no masked Authorization header")
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("sample preview could not be decoded: %v", err)
	}
	m := member(c)
	m.RemoteRef, m.Claimed = "example-9472", true
	add, err := conn.Preview(waf.OpAdd, m)
	if err != nil {
		t.Fatalf("add preview failed: %v", err)
	}
	m.OperationID = "act_demo_000001-unban"
	remove, err := conn.Preview(waf.OpRemove, m)
	if err != nil {
		t.Fatalf("delete preview failed: %v", err)
	}
	steps := append(append([]waf.Step(nil), add...), remove...)
	var got []any
	if err := json.Unmarshal(encode(t, steps), &got); err != nil {
		t.Fatalf("preview is not JSON: %v", err)
	}
	if !reflect.DeepEqual(got, spec.Custom) {
		t.Fatalf("preview must match the specification sample:\n%s\n%s", encode(t, got), encode(t, spec.Custom))
	}
	only, err := conn.Preview(waf.OpStatus, m)
	if err != nil || len(only) != 1 || only[0].Operation != "status" || only[0].URL != "https://waf.example.invalid/api/v1/restrictions/example-9472" {
		t.Fatalf("unexpected status preview: %+v %v", only, err)
	}
	if _, err := conn.Preview("purge", m); err == nil {
		t.Fatalf("unknown operation must not be previewed")
	}
	m.RemoteRef = ""
	m.OperationID = "act_demo_000001-ban"
	fresh, err := conn.Preview(waf.OpAdd, m)
	if err != nil || len(fresh) != 2 || fresh[1].URL != "https://waf.example.invalid/api/v1/restrictions/{remote_id}" {
		t.Fatalf("a record whose id is not yet known must be shown with a placeholder: %+v %v", fresh, err)
	}
	c.Advance(90 * time.Second)
	later, _ := conn.Preview(waf.OpAdd, m)
	if later[0].Body.(map[string]any)["ttl_seconds"] != int64(510) {
		t.Fatalf("remaining duration must be computed from the clock: %v", later[0].Body)
	}
}

func TestPreviewNeverShowsSecretsForAnyScheme(t *testing.T) {
	c := newClock()
	schemes := map[string]map[string]any{
		"bearer":         {"type": "bearer", "secret_ref": "agent://secret/custom-waf-demo"},
		"api_key_header": {"type": "api_key_header", "header": "X-API-Key", "secret_ref": "agent://secret/custom-waf-demo"},
		"mtls":           {"type": "mtls", "cert_ref": "agent://secret/cert", "key_ref": "agent://secret/key"},
		"oauth2":         {"type": "oauth2_client_credentials", "token_url": "https://idp.example.invalid/oauth/token", "client_id": "agent", "client_secret_ref": "agent://secret/custom-waf-demo", "scope": "waf.write"},
		"hmac":           {"type": "hmac", "secret_ref": "agent://secret/custom-waf-demo", "signature_header": "X-Signature", "timestamp_header": "X-Timestamp", "key_id": "agent-1", "key_id_header": "X-Key-Id"},
	}
	for name, auth := range schemes {
		m := example(t)
		m["auth"] = auth
		deps := offline(t, c)
		if name == "mtls" {
			continue
		}
		conn, err := custom.New(config(encode(t, m), waf.ModeDryRun), deps)
		if err != nil {
			t.Fatalf("%s: connector could not be built: %v", name, err)
		}
		mem := member(c)
		mem.RemoteRef, mem.Claimed = "example-9472", true
		for _, operation := range []string{waf.OpAdd, waf.OpStatus, waf.OpRemove} {
			steps, err := conn.Preview(operation, mem)
			if err != nil || len(steps) == 0 {
				t.Fatalf("%s/%s: preview failed: %v", name, operation, err)
			}
			text := string(encode(t, steps))
			if leaks(text, bearerSecret) || strings.Contains(text, "agent://secret/") {
				t.Fatalf("%s/%s: preview carries a secret value or a vault reference: %s", name, operation, text)
			}
			switch name {
			case "bearer":
				if steps[0].Headers["Authorization"] != "Bearer [REDACTED]" {
					t.Fatalf("bearer token must be masked: %v", steps[0].Headers)
				}
			case "api_key_header":
				if steps[0].Headers["X-API-Key"] != "[REDACTED]" || steps[0].Headers["Authorization"] != "" {
					t.Fatalf("key header must be masked: %v", steps[0].Headers)
				}
			case "oauth2":
				last := steps[len(steps)-1]
				if steps[0].Operation != "token" || steps[0].URL != "https://idp.example.invalid/oauth/token" || steps[0].Headers["Authorization"] != "Basic [REDACTED]" || last.Headers["Authorization"] != "Bearer [REDACTED]" {
					t.Fatalf("token step must be shown masked: %+v", steps)
				}
			case "hmac":
				if steps[0].Headers["X-Signature"] != "v1=[REDACTED]" || steps[0].Headers["X-Timestamp"] != "1797530400" || steps[0].Headers["X-Key-Id"] != "agent-1" {
					t.Fatalf("signature must be masked and the timestamp visible: %v", steps[0].Headers)
				}
			}
		}
	}
}

func TestSecretsNeverReachLogsErrorsOrOtherHosts(t *testing.T) {
	var logs bytes.Buffer
	previousOutput, previousFlags, previousLogger := log.Writer(), log.Flags(), slog.Default()
	log.SetOutput(&logs)
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		log.SetOutput(previousOutput)
		log.SetFlags(previousFlags)
		slog.SetDefault(previousLogger)
	})
	var texts []string
	note := func(status waf.Status, err error) {
		texts = append(texts, string(encode(t, status)))
		if err != nil {
			texts = append(texts, err.Error())
		}
	}
	r := setup(t, func(m map[string]any) { withProbe(m); absentOn404(m) })
	m, status := r.add()
	note(status, nil)
	for _, failure := range []func(){
		func() { r.fake.FailNext(500, "") },
		func() { r.fake.FailNext(429, "3") },
		func() { r.fake.FailNext(400, "") },
		func() { r.fake.SetShape(customfake.Shape{NotJSON: true}) },
		func() { r.fake.SetShape(customfake.Shape{WrongStateType: true}) },
		func() { r.fake.SetShape(customfake.Shape{}); r.fake.RedirectNext("https://127.0.0.1:1/x") },
		func() { r.fake.DropNextResponse() },
		func() { r.fake.Revoke() },
		func() { r.tenant.secret("custom-waf-demo", "bad value with spaces\r\nX-Evil: 1") },
		func() { r.tenant.drop("custom-waf-demo") },
	} {
		failure()
		note(r.conn.Status(context.Background(), m))
		fresh := member(r.clock)
		fresh.OperationID = "act_demo_000001-again"
		note(r.conn.Add(context.Background(), fresh))
		note(r.conn.Remove(context.Background(), m))
		report, err := r.conn.Test(context.Background(), scope())
		texts = append(texts, string(encode(t, report)))
		if err != nil {
			texts = append(texts, err.Error())
		}
	}
	status, err := r.conn.Status(context.Background(), m)
	want(t, err, waf.Auth, "SECRET_NOT_FOUND")
	empty(t, status)
	r.tenant.secret("custom-waf-demo", "bad value\r\nX-Evil: 1")
	status, err = r.conn.Status(context.Background(), m)
	want(t, err, waf.Auth, "SECRET_MALFORMED")
	empty(t, status)
	all := strings.Join(texts, "\n") + logs.String()
	if leaks(all, bearerSecret, "bad value", "X-Evil", r.tenant.dir, `"data":{`) {
		t.Fatalf("secret value, vault path or raw response leaked:\n%s", all)
	}
	if logs.Len() != 0 {
		t.Fatalf("connector must not write logs: %s", logs.String())
	}
	for _, request := range r.fake.Requests() {
		if request.Header.Get("X-Evil") != "" {
			t.Fatalf("header injection reached the target")
		}
	}
}

func TestSecretRotationNeedsNoRestart(t *testing.T) {
	r := setup(t, nil)
	m, _ := r.add()
	r.tenant.secret("custom-waf-demo", "stale-token")
	status, err := r.conn.Status(context.Background(), m)
	want(t, err, waf.Auth, "AUTH_REJECTED")
	empty(t, status)
	r.tenant.secret("custom-waf-demo", bearerSecret)
	if status, err := r.conn.Status(context.Background(), m); err != nil || status.Presence != waf.Present {
		t.Fatalf("rotated secret must be used without a restart: %+v %v", status, err)
	}
}

func TestTenantsAreIsolated(t *testing.T) {
	c := newClock()
	fakeA := customfake.New(c.Now, customfake.WithBearer("tenant-a-token-1111"))
	fakeB := customfake.New(c.Now, customfake.WithBearer("tenant-b-token-2222"))
	siteA := listen(t, fakeA.Handler(), nil)
	siteB := listen(t, fakeB.Handler(), nil)
	pool := roots(siteA, siteB)
	tenantA, tenantB := newTenant(t, c), newTenant(t, c)
	tenantA.secret("custom-waf-demo", "tenant-a-token-1111")
	tenantB.secret("custom-waf-demo", "tenant-b-token-2222")
	tenantA.secret("only-a", "tenant-a-token-1111")
	templateA := liveTemplate(t, siteA.url("a.example.com"), nil)
	templateB := liveTemplate(t, siteB.url("b.example.com"), nil)
	depsA := tenantA.deps(pool, "a.example.com:"+siteA.port)
	depsB := tenantB.deps(pool, "b.example.com:"+siteB.port)
	connA, errA := custom.New(config(templateA, waf.ModeLive), depsA)
	connB, errB := custom.New(config(templateB, waf.ModeLive), depsB)
	if errA != nil || errB != nil {
		t.Fatalf("tenant connectors could not be built: %v %v", errA, errB)
	}
	if connA.Account() == connB.Account() {
		t.Fatalf("connections with the same id must be on different queues: %s", connA.Account())
	}
	m := member(c)
	statusA, errA := connA.Add(context.Background(), m)
	statusB, errB := connB.Add(context.Background(), m)
	if errA != nil || errB != nil || len(fakeA.Records()) != 1 || len(fakeB.Records()) != 1 {
		t.Fatalf("each tenant must write to its own target: %v %v", errA, errB)
	}
	if leaks(seenText(fakeA.Requests()), "tenant-b-token-2222") || leaks(seenText(fakeB.Requests()), "tenant-a-token-1111") {
		t.Fatalf("tenant secrets were mixed up")
	}
	if _, err := custom.New(config(templateA, waf.ModeLive), depsB); err == nil {
		t.Fatalf("tenant B was able to build a connector for target A")
	}
	stolen := liveTemplate(t, siteB.url("b.example.com"), func(m map[string]any) { at(m, "auth")["secret_ref"] = "agent://secret/only-a" })
	thief, err := custom.New(config(stolen, waf.ModeLive), depsB)
	if err != nil {
		t.Fatalf("connector could not be built: %v", err)
	}
	status, err := thief.Add(context.Background(), m)
	want(t, err, waf.Auth, "SECRET_NOT_FOUND")
	empty(t, status)
	crossed, err := custom.New(config(templateA, waf.ModeLive), waf.Deps{HTTP: depsB.HTTP, Secrets: tenantA.vault, Now: c.Now})
	if err == nil || crossed != nil {
		t.Fatalf("allowlist B must not match target A")
	}
	heldA := held(m, statusA)
	heldA.RemoteRef = statusB.RemoteRef
	fakeA.Purge(statusA.RemoteRef)
	if got, err := connA.Status(context.Background(), heldA); err == nil || got.Presence == waf.Present {
		t.Fatalf("tenant B's record must not appear in connector A: %+v", got)
	}
	before := len(fakeA.Requests())
	if _, err := connB.Status(context.Background(), held(m, statusB)); err != nil || len(fakeA.Requests()) != before {
		t.Fatalf("connector B must only reach its own target: %v", err)
	}
}

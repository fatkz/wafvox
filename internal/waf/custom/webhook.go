package custom

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"wafcore/internal/waf"
)

const (
	HeaderTimestamp = "X-Wafvox-Timestamp"
	HeaderEventID   = "X-Wafvox-Event-Id"
	HeaderSignature = "X-Wafvox-Signature"

	EventStarted = "restriction.started"
	EventEnded   = "restriction.ended"

	Tolerance = 5 * time.Minute

	replayLimit = 100000
	eventLayout = "2006-01-02T15:04:05Z"
)

var (
	eventShape     = regexp.MustCompile(`\A[A-Za-z0-9_-]{8,80}\z`)
	stampShape     = regexp.MustCompile(`\A(0|[1-9][0-9]{0,11})\z`)
	signatureShape = regexp.MustCompile(`\Av1=[0-9a-f]{64}\z`)
)

type Scoped struct {
	Environment string `json:"environment"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	Path        string `json:"path"`
}

type Event struct {
	Version  int    `json:"version"`
	Type     string `json:"type"`
	EventID  string `json:"event_id"`
	ActionID string `json:"action_id"`
	Scope    Scoped `json:"scope"`
	EndsAt   string `json:"ends_at"`
	SentAt   string `json:"sent_at"`
	IP       string `json:"ip,omitempty"`
}

func Sign(key []byte, timestamp, eventID, method, path string, body []byte) string {
	digest := sha256.Sum256(body)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(timestamp + "." + eventID + "." + method + "." + path + "." + hex.EncodeToString(digest[:])))
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

func ParseEvent(body []byte) (Event, error) {
	var event Event
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&event); err != nil || decoder.More() {
		return Event{}, errors.New("event body is not valid")
	}
	_, endErr := time.Parse(eventLayout, event.EndsAt)
	_, sentErr := time.Parse(eventLayout, event.SentAt)
	if event.Version != 1 || (event.Type != EventStarted && event.Type != EventEnded) || !eventShape.MatchString(event.EventID) ||
		!actionShape.MatchString(event.ActionID) || endErr != nil || sentErr != nil {
		return Event{}, errors.New("event fields are not valid")
	}
	if event.IP != "" {
		if address, err := netip.ParseAddr(event.IP); err != nil || address.String() != event.IP {
			return Event{}, errors.New("event address is not valid")
		}
	}
	return event, nil
}

type Verifier struct {
	key []byte
	now func() time.Time

	mu     sync.Mutex
	seen   map[string]time.Time
	pruned time.Time
}

func NewVerifier(key []byte, now func() time.Time) *Verifier {
	return &Verifier{key: append([]byte(nil), key...), now: now, seen: map[string]time.Time{}}
}

func (v *Verifier) Verify(method, path string, header http.Header, body []byte) error {
	if len(v.key) < minimumKey || v.now == nil {
		return waf.Fail(waf.Auth, "WEBHOOK_KEY_MISSING")
	}
	stamps, ids, signatures := header.Values(HeaderTimestamp), header.Values(HeaderEventID), header.Values(HeaderSignature)
	if len(stamps) != 1 || len(ids) != 1 || len(signatures) != 1 {
		return waf.Fail(waf.Auth, "WEBHOOK_SIGNATURE_MISSING")
	}
	stamp, id, signature := stamps[0], ids[0], signatures[0]
	if !eventShape.MatchString(id) {
		return waf.Fail(waf.Auth, "WEBHOOK_EVENT_ID_INVALID")
	}
	if !stampShape.MatchString(stamp) {
		return waf.Fail(waf.Auth, "WEBHOOK_TIMESTAMP_INVALID")
	}
	seconds, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil {
		return waf.Fail(waf.Auth, "WEBHOOK_TIMESTAMP_INVALID")
	}
	now := v.now()
	sent := time.Unix(seconds, 0)
	if drift := now.Sub(sent); drift > Tolerance || drift < -Tolerance {
		return waf.Fail(waf.Auth, "WEBHOOK_TIMESTAMP_STALE")
	}
	expected := Sign(v.key, stamp, id, method, path, body)
	if !signatureShape.MatchString(signature) || !hmac.Equal([]byte(signature), []byte(expected)) {
		return waf.Fail(waf.Auth, "WEBHOOK_SIGNATURE_INVALID")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if until, known := v.seen[id]; known && !now.After(until) {
		return waf.Fail(waf.Conflict, "WEBHOOK_REPLAYED")
	}
	if len(v.seen) >= replayLimit || now.Sub(v.pruned) >= time.Minute || now.Before(v.pruned) {
		for known, until := range v.seen {
			if now.After(until) {
				delete(v.seen, known)
			}
		}
		v.pruned = now
	}
	if len(v.seen) >= replayLimit {
		return waf.Fail(waf.Temporary, "WEBHOOK_REPLAY_CACHE_FULL")
	}
	v.seen[id] = sent.Add(Tolerance)
	return nil
}

type Webhook struct {
	cfg      waf.Config
	deps     waf.Deps
	template *WebhookTemplate
	target   string
	path     string
	lane     string
	wire     wire
}

func newWebhook(cfg waf.Config, deps waf.Deps) (*Webhook, error) {
	template, err := ParseWebhook(cfg.Template)
	if err != nil {
		return nil, err
	}
	if err := agrees(cfg, template.Mode, template.Scope); err != nil {
		return nil, err
	}
	fixed, err := url.Parse(template.URL)
	if err != nil {
		return nil, errors.New("template address could not be resolved")
	}
	root, host, err := rootOf(template.URL, deps.Endpoint, deps.HTTP)
	if err != nil {
		return nil, err
	}
	target, err := url.Parse(root + fixed.Path)
	if err != nil {
		return nil, errors.New("template address could not be resolved")
	}
	return &Webhook{
		cfg: cfg, deps: deps, template: template, target: target.String(), path: target.EscapedPath(), lane: ProviderWebhook + ":" + host,
		wire: wire{client: deps.HTTP, timeout: time.Duration(template.TimeoutMS) * time.Millisecond},
	}, nil
}

func (w *Webhook) Provider() string { return ProviderWebhook }

func (w *Webhook) Account() string { return w.lane }

func (w *Webhook) MaxAttempts() int { return w.template.MaxAttempts }

func (w *Webhook) Timeout() time.Duration { return w.wire.timeout }

func (w *Webhook) Capabilities() waf.Capabilities {
	return waf.Capabilities{
		NotifyOnly: true,
		IPv4:       true,
		IPv6:       true,
		Limits: []waf.Limit{
			{Code: "NOTIFY_ONLY", Detail: "This connector only sends signed notifications; it does not block and cannot prove blocking."},
			{Code: "MEMBERSHIP_NOT_VERIFIABLE", Detail: "A 2xx response from the receiver only shows that the notification was accepted; membership cannot be read."},
			{Code: "MEMBER_LISTING_NOT_SUPPORTED", Detail: "The notification receiver does not offer a record list."},
			{Code: "ROUTE_SCOPE_NOT_SUPPORTED", Detail: "The scope is forwarded only as masked information; its enforcement at the receiver cannot be proven."},
		},
		Permissions: []string{},
	}
}

func (w *Webhook) Test(ctx context.Context, scope waf.Scope) (waf.Report, error) {
	report := waf.Report{Granted: []string{}, Missing: []string{}, ScopeIssues: []waf.Limit{}, Capabilities: w.Capabilities(), CheckedAt: w.deps.Now()}
	if scope != w.cfg.Scope {
		report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: "SCOPE_MISMATCH", Detail: "The tested scope is not the same as the scope of this connection."})
	}
	report.ScopeIssues = append(report.ScopeIssues,
		waf.Limit{Code: "NOTIFY_ONLY", Detail: "A notification connector cannot prove the scope binding."},
		waf.Limit{Code: "PROBE_NOT_AVAILABLE", Detail: "The receiver offers no read-only probe; reachability and credentials cannot be tested without sending an event."},
	)
	return report, nil
}

func (w *Webhook) Members(ctx context.Context) ([]waf.Remote, error) {
	return nil, waf.Fail(waf.Unsupported, "MEMBER_LISTING_NOT_SUPPORTED")
}

func (w *Webhook) Status(ctx context.Context, member waf.Member) (waf.Status, error) {
	return waf.Status{Presence: waf.Pending, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceAccepted, Operation: member.Pending, CheckedAt: w.deps.Now()}, nil
}

func (w *Webhook) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	return w.deliver(ctx, EventStarted, member)
}

func (w *Webhook) Remove(ctx context.Context, member waf.Member) (waf.Status, error) {
	return w.deliver(ctx, EventEnded, member)
}

func maskHost(host string) string {
	first, rest, found := strings.Cut(host, ".")
	if !found || first == "" {
		return "***"
	}
	return first[:1] + "***." + rest
}

func maskPath(path string) string {
	segments := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(segments) < 2 {
		return path
	}
	return "/" + segments[0] + "/*"
}

func (w *Webhook) event(kind, id string, member waf.Member) (Event, error) {
	if member.Validate() != nil {
		return Event{}, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if member.Scope != w.cfg.Scope {
		return Event{}, waf.Fail(waf.Rejected, "SCOPE_MISMATCH")
	}
	if !actionShape.MatchString(member.ActionID) {
		return Event{}, waf.Fail(waf.Rejected, "VARIABLE_INVALID")
	}
	event := Event{
		Version:  1,
		Type:     kind,
		EventID:  id,
		ActionID: member.ActionID,
		Scope:    Scoped{Environment: member.Scope.Environment, Host: maskHost(member.Scope.Host), Method: member.Scope.Method, Path: maskPath(member.Scope.Path)},
		EndsAt:   member.ExpiresAt.UTC().Format(eventLayout),
		SentAt:   w.deps.Now().UTC().Format(eventLayout),
	}
	if w.template.IncludeIP {
		event.IP = member.IP.Unmap().String()
	}
	return event, nil
}

func (w *Webhook) deliver(ctx context.Context, kind string, member waf.Member) (waf.Status, error) {
	var random [16]byte
	rand.Read(random[:])
	id := "evt_" + hex.EncodeToString(random[:])
	event, err := w.event(kind, id, member)
	if err != nil {
		return waf.Status{}, err
	}
	payload, err := marshal(event)
	if err != nil {
		return waf.Status{}, waf.Fail(waf.Rejected, "VARIABLE_INVALID")
	}
	key, err := w.deps.Secrets.Resolve(ctx, w.template.SecretRef)
	if err != nil {
		return waf.Status{}, plain(err, waf.Auth, "CREDENTIAL_UNAVAILABLE")
	}
	if len(key) < minimumKey {
		return waf.Status{}, waf.Fail(waf.Auth, "SECRET_TOO_SHORT")
	}
	now := w.deps.Now()
	stamp := strconv.FormatInt(now.Unix(), 10)
	headers := map[string]string{
		"Content-Type":  "application/json",
		HeaderTimestamp: stamp,
		HeaderEventID:   id,
		HeaderSignature: Sign(key, stamp, id, http.MethodPost, w.path, payload),
	}
	r, err := w.wire.send(ctx, http.MethodPost, w.target, headers, payload, nil)
	if err != nil {
		return waf.Status{}, err
	}
	switch {
	case r.status >= 200 && r.status < 300:
		presence := waf.Pending
		if kind == EventEnded {
			presence = waf.Absent
		}
		return waf.Status{Presence: presence, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceAccepted, Operation: id, CheckedAt: now}, nil
	case r.status >= 300 && r.status < 400:
		return waf.Status{}, waf.Fail(waf.Rejected, "REDIRECT_REFUSED")
	}
	if failure := waf.FromHTTP(r.status, r.retry, now); failure != nil {
		return waf.Status{}, failure
	}
	return waf.Status{}, waf.Fail(waf.Unknown, "UNEXPECTED_STATUS")
}

func (w *Webhook) Preview(operation string, member waf.Member) ([]waf.Step, error) {
	kind := EventStarted
	switch operation {
	case waf.OpAdd:
	case waf.OpRemove:
		kind = EventEnded
	case waf.OpStatus:
		return []waf.Step{}, nil
	default:
		return nil, waf.Fail(waf.Unsupported, "OPERATION_UNKNOWN")
	}
	event, err := w.event(kind, "{event_id}", member)
	if err != nil {
		return nil, err
	}
	return []waf.Step{{
		Operation: kind,
		Method:    http.MethodPost,
		URL:       w.target,
		Headers: map[string]string{
			"Content-Type":  "application/json",
			HeaderTimestamp: strconv.FormatInt(w.deps.Now().Unix(), 10),
			HeaderEventID:   "{event_id}",
			HeaderSignature: "v1=" + masked,
		},
		Body: event,
		Note: "Notification only: a 2xx response from the receiver is not evidence of blocking or membership. The event id is regenerated on every delivery.",
	}}, nil
}

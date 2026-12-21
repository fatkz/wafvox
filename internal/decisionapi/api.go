package decisionapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wafcore/internal/engine"
	"wafcore/internal/ids"
	"wafcore/internal/offence"
	"wafcore/internal/tlsx"
)

type Config struct {
	Scope    Scope
	Snapshot func() *engine.Snapshot
	Store    Store
	Deciders []string
	Managers []string
	Rate     float64
	Burst    int
	Quotas   map[string]float64
	Now      func() time.Time
	NewID    func(prefix string) string
	Enforcer offence.Enforcer
	External External
	Decided  func()
	Sampler  Sampler
}

type External interface {
	Lookup(ctx context.Context, id string) (Action, bool, error)
	Withdraw(ctx context.Context, id, operationID, reason, caller string) (string, Status, error)
}

type Record struct {
	Kind          string    `json:"kind"`
	DecisionID    string    `json:"decision_id"`
	RequestID     string    `json:"request_id"`
	ParentID      string    `json:"parent_id,omitempty"`
	RouteID       string    `json:"route_id"`
	PolicyVersion string    `json:"policy_version"`
	Mode          string    `json:"mode"`
	Action        string    `json:"action"`
	WouldAction   string    `json:"would_action"`
	Origin        string    `json:"origin,omitempty"`
	Severity      string    `json:"severity,omitempty"`
	ReasonCode    string    `json:"reason_code"`
	RuleID        string    `json:"rule_id,omitempty"`
	Family        string    `json:"family,omitempty"`
	Field         string    `json:"field,omitempty"`
	ClientStatus  int       `json:"client_status,omitempty"`
	DecidedAt     time.Time `json:"decided_at"`
	Caller        string    `json:"caller"`
	Host          string    `json:"host,omitempty"`
	Method        string    `json:"method,omitempty"`
	Route         string    `json:"route,omitempty"`
	SessionRef    string    `json:"session_ref,omitempty"`
	ClientAddress string    `json:"client_address,omitempty"`
}

type ResponseDecision struct {
	RequestID     string `json:"request_id"`
	DecisionID    string `json:"decision_id"`
	ParentID      string `json:"parent_decision_id"`
	PolicyVersion string `json:"policy_version"`
	Mode          string `json:"mode"`
	Action        string `json:"action"`
	WouldAction   string `json:"would_action"`
	ReasonCode    string `json:"reason_code"`
}

type Receipt struct {
	ReceiptID string `json:"receipt_id"`
	Status    string `json:"status"`
}

type QueuedOutcome struct {
	ReceiptID     string    `json:"receipt_id"`
	EventID       string    `json:"event_id"`
	DecisionID    string    `json:"decision_id"`
	RequestID     string    `json:"request_id"`
	Kind          string    `json:"kind"`
	Class         string    `json:"class"`
	Applied       string    `json:"applied"`
	HTTPStatus    int       `json:"http_status,omitempty"`
	RouteID       string    `json:"route_id"`
	PolicyVersion string    `json:"policy_version"`
	Mode          string    `json:"mode"`
	Action        string    `json:"action"`
	WouldAction   string    `json:"would_action"`
	Origin        string    `json:"origin,omitempty"`
	Severity      string    `json:"severity,omitempty"`
	ReasonCode    string    `json:"reason_code"`
	RuleID        string    `json:"rule_id,omitempty"`
	Family        string    `json:"family,omitempty"`
	DecidedAt     time.Time `json:"decided_at"`
	ObservedAt    time.Time `json:"observed_at"`
	ReceivedAt    time.Time `json:"received_at"`
	Caller        string    `json:"caller"`
}

const (
	opDecide = iota
	opCheckResponse
	opOutcome
	opAction
	opRevoke
	opCount
)

var opNames = [opCount]string{"decide", "check_response", "outcomes", "action", "revoke"}

var statusCodes = []int{200, 202, 400, 401, 403, 404, 405, 409, 413, 429, 503}

type bucket struct {
	tokens float64
	last   time.Time
}

type Service struct {
	scope    Scope
	snapshot func() *engine.Snapshot
	store    Store
	deciders map[string]bool
	managers map[string]bool
	rate     float64
	burst    float64
	quotas   map[string]float64
	now      func() time.Time
	newID    func(prefix string) string
	enforcer offence.Enforcer
	external External
	decided  func()
	sampler  Sampler
	mu       sync.Mutex
	buckets  map[string]*bucket
	counts   [opCount + 1][11]atomic.Uint64
	replays  atomic.Uint64
}

func New(cfg Config) (*Service, error) {
	if cfg.Scope.Tenant == "" || cfg.Scope.Environment == "" {
		return nil, errors.New("decision service scope is not configured")
	}
	if cfg.Snapshot == nil || cfg.Store == nil {
		return nil, errors.New("decision service requires a policy source and a store")
	}
	s := &Service{scope: cfg.Scope, snapshot: cfg.Snapshot, store: cfg.Store, deciders: map[string]bool{}, managers: map[string]bool{}, quotas: cfg.Quotas, now: cfg.Now, newID: cfg.NewID, buckets: map[string]*bucket{}, enforcer: cfg.Enforcer, external: cfg.External, decided: cfg.Decided, sampler: cfg.Sampler}
	for _, name := range cfg.Deciders {
		if name = strings.TrimSpace(name); name != "" {
			s.deciders[name] = true
		}
	}
	for _, name := range cfg.Managers {
		if name = strings.TrimSpace(name); name != "" {
			s.managers[name] = true
		}
	}
	s.rate = cfg.Rate
	if s.rate <= 0 {
		s.rate = 5000
	}
	s.burst = float64(cfg.Burst)
	if s.now == nil {
		s.now = time.Now
	}
	if s.newID == nil {
		s.newID = ids.New
	}
	return s, nil
}

func (s *Service) admit(name string) bool {
	rate := s.rate
	if custom, ok := s.quotas[name]; ok && custom > 0 {
		rate = custom
	}
	burst := s.burst
	if burst < 1 || burst > rate*2 {
		burst = rate
	}
	if burst < 1 {
		burst = 1
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[name]
	if b == nil {
		b = &bucket{tokens: burst, last: now}
		s.buckets[name] = b
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * rate
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (s *Service) count(op, status int) {
	for index, code := range statusCodes {
		if code == status {
			s.counts[op][index].Add(1)
			return
		}
	}
}

func (s *Service) problem(w http.ResponseWriter, op, status int, trace, code string, retryable bool) {
	s.count(op, status)
	header := w.Header()
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	if retryable {
		header.Set("Retry-After", "1")
	}
	body := make([]byte, 0, 128)
	body = append(body, `{"trace_id":`...)
	body = strconv.AppendQuote(body, trace)
	body = append(body, `,"code":`...)
	body = strconv.AppendQuote(body, code)
	body = append(body, `,"retryable":`...)
	body = strconv.AppendBool(body, retryable)
	body = append(body, '}', '\n')
	header.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	w.Write(body)
}

func (s *Service) reply(w http.ResponseWriter, op, status int, body []byte) {
	s.count(op, status)
	header := w.Header()
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	w.Write(body)
}

func resolve(path string) (int, string, bool) {
	switch path {
	case "/v1/decide":
		return opDecide, "", true
	case "/v1/check-response":
		return opCheckResponse, "", true
	case "/v1/outcomes":
		return opOutcome, "", true
	}
	rest, ok := strings.CutPrefix(path, "/v1/actions/")
	if !ok || rest == "" {
		return 0, "", false
	}
	if id, revoke := strings.CutSuffix(rest, "/revoke"); revoke {
		if id == "" || strings.Contains(id, "/") {
			return 0, "", false
		}
		return opRevoke, id, true
	}
	if strings.Contains(rest, "/") {
		return 0, "", false
	}
	return opAction, rest, true
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	trace := s.newID("trc_")
	w.Header().Set("X-Trace-Id", trace)
	name := tlsx.PeerName(r.TLS)
	if name == "" {
		s.problem(w, opCount, http.StatusUnauthorized, trace, "SERVICE_IDENTITY_REQUIRED", false)
		return
	}
	op, id, ok := resolve(r.URL.Path)
	if !ok {
		s.problem(w, opCount, http.StatusNotFound, trace, "NOT_FOUND", false)
		return
	}
	allowed := s.deciders
	if op == opAction || op == opRevoke {
		allowed = s.managers
	}
	if !allowed[name] {
		s.problem(w, op, http.StatusForbidden, trace, "PERMISSION_DENIED", false)
		return
	}
	want := http.MethodPost
	if op == opAction {
		want = http.MethodGet
	}
	if r.Method != want {
		w.Header().Set("Allow", want)
		s.problem(w, op, http.StatusMethodNotAllowed, trace, "METHOD_NOT_ALLOWED", false)
		return
	}
	if !s.admit(name) {
		s.problem(w, op, http.StatusTooManyRequests, trace, "QUOTA_EXCEEDED", true)
		return
	}
	if op == opAction {
		s.action(w, r, trace, id)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		s.problem(w, op, http.StatusBadRequest, trace, "CONTENT_TYPE_INVALID", false)
		return
	}
	if r.ContentLength > MaxBody {
		s.problem(w, op, http.StatusRequestEntityTooLarge, trace, "BODY_TOO_LARGE", false)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		s.problem(w, op, http.StatusBadRequest, trace, "BODY_INCOMPLETE", false)
		return
	}
	if len(data) > MaxBody {
		s.problem(w, op, http.StatusRequestEntityTooLarge, trace, "BODY_TOO_LARGE", false)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	switch op {
	case opDecide:
		s.decide(ctx, w, trace, name, data)
	case opCheckResponse:
		s.checkResponse(ctx, w, trace, name, data)
	case opOutcome:
		s.outcome(ctx, w, trace, name, data)
	case opRevoke:
		s.revoke(ctx, w, trace, name, id, data)
	}
}

func (s *Service) rejected(w http.ResponseWriter, op int, trace string, err error) {
	var f *fault
	if errors.As(err, &f) {
		s.problem(w, op, http.StatusBadRequest, trace, f.code, false)
		return
	}
	s.problem(w, op, http.StatusServiceUnavailable, trace, "STORE_UNAVAILABLE", true)
}

func (s *Service) decide(ctx context.Context, w http.ResponseWriter, trace, caller string, data []byte) {
	req, err := parseCheck(data)
	if err != nil {
		s.rejected(w, opDecide, trace, err)
		return
	}
	snap := s.snapshot()
	if snap == nil {
		s.problem(w, opDecide, http.StatusServiceUnavailable, trace, "POLICY_UNAVAILABLE", true)
		return
	}
	if !snap.Serves(*req.Host) {
		s.problem(w, opDecide, http.StatusNotFound, trace, "SITE_UNKNOWN", false)
		return
	}
	fingerprint := req.fingerprint()
	now := s.now()
	info, located := snap.Locate(*req.Method, *req.Path)
	session, address := "", ""
	if req.Client.SessionRef != nil {
		session = *req.Client.SessionRef
	}
	if *req.Client.Source != "unverified" && req.Client.Address != nil {
		address = *req.Client.Address
	}
	var decision engine.Decision
	restricted := false
	if s.enforcer != nil && located {
		if _, kind, hit := s.enforcer.Restricted(*req.Host, *req.Method, info.Path, session, address, now); hit {
			decision, restricted = snap.Restricted(*req.RequestID, info.ID, kind+"-restriction-v1"), true
		}
	}
	var raw *engine.Request
	if !restricted {
		raw = req.engine(info.Body)
		decision = snap.Decide(raw)
	}
	decision.ModelState = s.review(ctx, snap, raw, decision, located)
	payload, err := json.Marshal(decision)
	if err != nil {
		s.problem(w, opDecide, http.StatusServiceUnavailable, trace, "DECISION_UNAVAILABLE", true)
		return
	}
	record, _ := json.Marshal(Record{
		Kind: "request", DecisionID: decision.DecisionID, RequestID: decision.RequestID, RouteID: decision.RouteID, PolicyVersion: decision.PolicyVersion,
		Mode: decision.Mode, Action: decision.Action, WouldAction: decision.WouldAction, Origin: decision.Origin, Severity: decision.Severity,
		ReasonCode: decision.ReasonCode, RuleID: decision.RuleID, Family: decision.Family, Field: decision.Field, ClientStatus: decision.ClientStatus,
		DecidedAt: now.UTC(), Caller: caller, Host: *req.Host, Method: *req.Method, Route: info.Path, SessionRef: session, ClientAddress: address,
	})
	reserved, err := s.store.Reserve(ctx, s.scope, *req.RequestID, fingerprint, payload, record, decision.DecisionID)
	if err != nil {
		s.problem(w, opDecide, http.StatusServiceUnavailable, trace, "STORE_UNAVAILABLE", true)
		return
	}
	if !reserved.Won {
		if reserved.Fingerprint != fingerprint {
			s.problem(w, opDecide, http.StatusConflict, trace, "REQUEST_ID_CONFLICT", false)
			return
		}
		s.replays.Add(1)
	} else if s.decided != nil {
		s.decided()
	}
	s.reply(w, opDecide, http.StatusOK, reserved.Payload)
}

func (s *Service) parent(ctx context.Context, id string) (Record, bool, error) {
	data, ok, err := s.store.Record(ctx, s.scope, id)
	if err != nil || !ok {
		return Record{}, false, err
	}
	var record Record
	if err := json.Unmarshal(data, &record); err != nil {
		return Record{}, false, err
	}
	return record, true, nil
}

func (s *Service) checkResponse(ctx context.Context, w http.ResponseWriter, trace, caller string, data []byte) {
	req, err := parseResponseCheck(data)
	if err != nil {
		s.rejected(w, opCheckResponse, trace, err)
		return
	}
	snap := s.snapshot()
	if snap == nil {
		s.problem(w, opCheckResponse, http.StatusServiceUnavailable, trace, "POLICY_UNAVAILABLE", true)
		return
	}
	parent, ok, err := s.parent(ctx, *req.ParentID)
	if err != nil {
		s.problem(w, opCheckResponse, http.StatusServiceUnavailable, trace, "STORE_UNAVAILABLE", true)
		return
	}
	if !ok {
		s.problem(w, opCheckResponse, http.StatusNotFound, trace, "DECISION_UNKNOWN", false)
		return
	}
	mode, known := snap.RouteMode(parent.RouteID)
	switch {
	case parent.Kind != "request" || parent.RequestID != *req.RequestID:
		s.problem(w, opCheckResponse, http.StatusConflict, trace, "DECISION_MISMATCH", false)
		return
	case parent.Action != engine.ActionAllow:
		s.problem(w, opCheckResponse, http.StatusConflict, trace, "DECISION_NOT_ALLOWED", false)
		return
	case parent.PolicyVersion != snap.Version() || !known:
		s.problem(w, opCheckResponse, http.StatusConflict, trace, "POLICY_VERSION_CHANGED", false)
		return
	}
	verdict := snap.CheckResponse(parent.RouteID, req.Body)
	out := ResponseDecision{RequestID: *req.RequestID, DecisionID: s.newID("rsp_"), ParentID: parent.DecisionID, PolicyVersion: parent.PolicyVersion, Mode: mode, Action: "forward", WouldAction: "forward", ReasonCode: verdict.Reason}
	if !verdict.OK {
		out.WouldAction = "hold"
		if mode == engine.ModeEnforce {
			out.Action = "hold"
		}
	}
	record, _ := json.Marshal(Record{
		Kind: "response", DecisionID: out.DecisionID, RequestID: out.RequestID, ParentID: parent.DecisionID, RouteID: parent.RouteID, PolicyVersion: out.PolicyVersion,
		Mode: mode, Action: out.Action, WouldAction: out.WouldAction, ReasonCode: out.ReasonCode, Field: verdict.Field, DecidedAt: s.now().UTC(), Caller: caller,
	})
	if err := s.store.PutRecord(ctx, s.scope, out.DecisionID, record); err != nil {
		s.problem(w, opCheckResponse, http.StatusServiceUnavailable, trace, "STORE_UNAVAILABLE", true)
		return
	}
	body, _ := json.Marshal(out)
	s.reply(w, opCheckResponse, http.StatusOK, body)
}

func classify(record Record, applied string, status int) string {
	switch {
	case applied == "failed":
		return "failed"
	case record.Kind == "response" && applied == "hold":
		return "response_held"
	case record.Kind == "response":
		return "response_forwarded"
	case applied == "block":
		return "waf_block"
	case applied == "rate_limit":
		return "waf_rate_limit"
	case status == http.StatusForbidden:
		return "application_denied"
	}
	return "forwarded"
}

func (s *Service) outcome(ctx context.Context, w http.ResponseWriter, trace, caller string, data []byte) {
	req, err := parseOutcome(data)
	if err != nil {
		s.rejected(w, opOutcome, trace, err)
		return
	}
	record, ok, err := s.parent(ctx, *req.DecisionID)
	if err != nil {
		s.problem(w, opOutcome, http.StatusServiceUnavailable, trace, "STORE_UNAVAILABLE", true)
		return
	}
	if !ok {
		s.problem(w, opOutcome, http.StatusNotFound, trace, "DECISION_UNKNOWN", false)
		return
	}
	if record.RequestID != *req.RequestID {
		s.problem(w, opOutcome, http.StatusConflict, trace, "DECISION_MISMATCH", false)
		return
	}
	applied := *req.Applied
	status := 0
	if req.HTTPStatus != nil {
		status = *req.HTTPStatus
	}
	if applied != "failed" && (applied != record.Action || applied == "block" && status != record.ClientStatus) {
		s.problem(w, opOutcome, http.StatusConflict, trace, "OUTCOME_MISMATCH", false)
		return
	}
	now := s.now().UTC()
	receipt := s.newID("rcp_")
	entry, _ := json.Marshal(QueuedOutcome{
		ReceiptID: receipt, EventID: *req.EventID, DecisionID: record.DecisionID, RequestID: record.RequestID, Kind: record.Kind, Class: classify(record, applied, status),
		Applied: applied, HTTPStatus: status, RouteID: record.RouteID, PolicyVersion: record.PolicyVersion, Mode: record.Mode, Action: record.Action, WouldAction: record.WouldAction,
		Origin: record.Origin, Severity: record.Severity, ReasonCode: record.ReasonCode, RuleID: record.RuleID, Family: record.Family,
		DecidedAt: record.DecidedAt, ObservedAt: req.observed, ReceivedAt: now, Caller: caller,
	})
	content := digest{}
	content.text(record.DecisionID)
	content.text(record.RequestID)
	content.text(applied)
	content.text(strconv.Itoa(status))
	full := digest{}
	full.text(*req.EventID)
	full.text(record.DecisionID)
	full.text(record.RequestID)
	full.text(applied)
	full.text(strconv.Itoa(status))
	full.text(req.observed.Format(time.RFC3339Nano))
	stored, state, err := s.store.Enqueue(ctx, s.scope, OutcomeEntry{EventID: *req.EventID, DecisionID: record.DecisionID, Fingerprint: full.hex(), Content: content.hex(), Receipt: receipt, Entry: entry})
	if err != nil {
		s.problem(w, opOutcome, http.StatusServiceUnavailable, trace, "STORE_UNAVAILABLE", true)
		return
	}
	if s.enforcer != nil && record.Kind == "request" && record.Route != "" && (state == Accepted || state == Duplicate) {
		answer := s.enforcer.Report(ctx, offence.Event{
			EventID: *req.EventID, RequestID: record.RequestID, DecisionID: record.DecisionID, At: record.DecidedAt, Host: record.Host, Method: record.Method, Route: record.Route,
			Family: record.Family, Severity: record.Severity, Session: record.SessionRef, IP: record.ClientAddress, IPVerified: record.ClientAddress != "",
			Mode: record.Mode, Origin: record.Origin, Action: record.Action, Applied: applied,
		})
		if answer == offence.StoreUnavailable {
			s.problem(w, opOutcome, http.StatusServiceUnavailable, trace, "STORE_UNAVAILABLE", true)
			return
		}
	}
	s.receipt(w, opOutcome, trace, stored, state, "EVENT_CONFLICT", "DECISION_UNKNOWN")
}

func (s *Service) receipt(w http.ResponseWriter, op int, trace, id string, state Status, conflict, missing string) {
	switch state {
	case Accepted, Duplicate:
		label := "accepted"
		if state == Duplicate {
			label = "duplicate"
		}
		body, _ := json.Marshal(Receipt{ReceiptID: id, Status: label})
		s.reply(w, op, http.StatusAccepted, body)
	case Conflict:
		s.problem(w, op, http.StatusConflict, trace, conflict, false)
	case Missing:
		s.problem(w, op, http.StatusNotFound, trace, missing, false)
	default:
		s.problem(w, op, http.StatusServiceUnavailable, trace, "QUEUE_FULL", true)
	}
}

func (s *Service) action(w http.ResponseWriter, r *http.Request, trace, id string) {
	if !identifier(id) {
		s.problem(w, opAction, http.StatusBadRequest, trace, "ACTION_ID_INVALID", false)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	var found Action
	var ok bool
	var err error
	if s.external != nil {
		found, ok, err = s.external.Lookup(ctx, id)
	}
	if err == nil && !ok {
		found, ok, err = s.store.Action(ctx, s.scope, id, s.now())
	}
	if err != nil {
		s.problem(w, opAction, http.StatusServiceUnavailable, trace, "STORE_UNAVAILABLE", true)
		return
	}
	if !ok {
		s.problem(w, opAction, http.StatusNotFound, trace, "ACTION_UNKNOWN", false)
		return
	}
	body, _ := json.Marshal(found)
	s.reply(w, opAction, http.StatusOK, body)
}

func (s *Service) revoke(ctx context.Context, w http.ResponseWriter, trace, caller, id string, data []byte) {
	if !identifier(id) {
		s.problem(w, opRevoke, http.StatusBadRequest, trace, "ACTION_ID_INVALID", false)
		return
	}
	req, err := parseRevoke(data)
	if err != nil {
		s.rejected(w, opRevoke, trace, err)
		return
	}
	if s.external != nil {
		_, known, err := s.external.Lookup(ctx, id)
		if err != nil {
			s.problem(w, opRevoke, http.StatusServiceUnavailable, trace, "STORE_UNAVAILABLE", true)
			return
		}
		if known {
			stored, state, err := s.external.Withdraw(ctx, id, *req.OperationID, *req.Reason, caller)
			if err != nil {
				s.problem(w, opRevoke, http.StatusServiceUnavailable, trace, "STORE_UNAVAILABLE", true)
				return
			}
			s.receipt(w, opRevoke, trace, stored, state, "OPERATION_CONFLICT", "ACTION_UNKNOWN")
			return
		}
	}
	d := digest{}
	d.text(id)
	d.text(*req.Reason)
	stored, state, err := s.store.Revoke(ctx, s.scope, RevokeRequest{ActionID: id, OperationID: *req.OperationID, Fingerprint: d.hex(), Receipt: s.newID("rcp_"), Reason: *req.Reason, Caller: caller, Now: s.now()})
	if err != nil {
		s.problem(w, opRevoke, http.StatusServiceUnavailable, trace, "STORE_UNAVAILABLE", true)
		return
	}
	s.receipt(w, opRevoke, trace, stored, state, "OPERATION_CONFLICT", "ACTION_UNKNOWN")
}

func (s *Service) Run(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pass, cancel := context.WithTimeout(ctx, 2*time.Second)
			s.store.Settle(pass, s.scope, s.now())
			cancel()
		}
	}
}

func (s *Service) Ready(ctx context.Context) error {
	return s.store.Ping(ctx)
}

type seed struct {
	RouteID    *string `json:"route_id"`
	ReasonCode *string `json:"reason_code"`
	TTLSeconds *int    `json:"ttl_seconds"`
}

func (s *Service) Admin() http.Handler {
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, status int, value any) {
		body, _ := json.Marshal(value)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		w.Write(body)
	}
	mux.HandleFunc("POST /internal/v1/actions", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		var in seed
		if err != nil || strict(data, &in) != nil || in.RouteID == nil || in.TTLSeconds == nil || *in.TTLSeconds < 1 || *in.TTLSeconds > 86400 || len(*in.RouteID) == 0 || len(*in.RouteID) > 100 {
			write(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		snap := s.snapshot()
		if snap == nil {
			write(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
			return
		}
		if _, known := snap.RouteMode(*in.RouteID); !known {
			write(w, http.StatusNotFound, map[string]string{"error": "route_unknown"})
			return
		}
		reason := "MANUAL"
		if in.ReasonCode != nil && *in.ReasonCode != "" && len(*in.ReasonCode) <= 100 {
			reason = *in.ReasonCode
		}
		now := s.now().UTC()
		action := Action{ActionID: s.newID("act_"), Provider: "local", RouteID: *in.RouteID, State: StatePending, VerificationLevel: "none", ReasonCode: reason, ExpiresAt: now.Add(time.Duration(*in.TTLSeconds) * time.Second).Truncate(time.Millisecond)}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if created, err := s.store.PutAction(ctx, s.scope, action); err != nil || !created {
			write(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
			return
		}
		write(w, http.StatusCreated, action)
	})
	mux.HandleFunc("GET /internal/v1/outcomes", func(w http.ResponseWriter, r *http.Request) {
		limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
		if err != nil || limit < 1 || limit > 500 {
			limit = 50
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		items, err := s.store.Outcomes(ctx, s.scope, limit)
		if err != nil {
			write(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
			return
		}
		out := make([]json.RawMessage, 0, len(items))
		for _, item := range items {
			out = append(out, item)
		}
		write(w, http.StatusOK, map[string]any{"items": out})
	})
	mux.HandleFunc("GET /internal/v1/api/decisions/{request}", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		payload, ok, err := s.store.Replay(ctx, s.scope, r.PathValue("request"))
		if err != nil {
			write(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
			return
		}
		if !ok {
			write(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(payload)
	})
	return mux
}

func (s *Service) WriteMetrics(w io.Writer) {
	fmt.Fprintln(w, "# TYPE waf_api_requests_total counter")
	for op := range opCount + 1 {
		name := "unrouted"
		if op < opCount {
			name = opNames[op]
		}
		for index, code := range statusCodes {
			if value := s.counts[op][index].Load(); value > 0 || op == opDecide && code == http.StatusOK {
				fmt.Fprintf(w, "waf_api_requests_total{operation=%q,status=\"%d\"} %d\n", name, code, value)
			}
		}
	}
	fmt.Fprintln(w, "# TYPE waf_api_replays_total counter")
	fmt.Fprintf(w, "waf_api_replays_total %d\n", s.replays.Load())
}

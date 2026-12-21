package crowdsecfake

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const bodyLimit = 1 << 20

type Option func(*Server)

func WithPrefix(prefix string) Option {
	return func(s *Server) { s.prefix = strings.TrimRight(prefix, "/") }
}

type Decision struct {
	ID        int64
	AlertID   int64
	Origin    string
	Type      string
	Scope     string
	Value     string
	Scenario  string
	Until     time.Time
	Simulated bool
}

type Call struct {
	Method string
	Path   string
	Query  string
	Body   string
}

type alert struct {
	id          int64
	machine     string
	created     time.Time
	scenario    string
	hash        string
	version     string
	message     string
	events      int32
	startAt     string
	stopAt      string
	capacity    int32
	leakspeed   string
	simulated   bool
	remediation bool
	scope       string
	value       string
	decisions   []*Decision
}

type Server struct {
	mu           sync.Mutex
	now          func() time.Time
	prefix       string
	secret       []byte
	ttl          time.Duration
	machines     map[string]string
	alerts       []*alert
	alertSeq     int64
	decisionSeq  int64
	failStatus   int
	failRetry    string
	dropWrite    bool
	dieAfter     bool
	down         bool
	corrupt      bool
	allowed      map[string]bool
	logins       int
	writes       int
	bulkDeletes  int
	alertDeletes int
	calls        []Call
}

func fresh() []byte {
	secret := make([]byte, 32)
	rand.Read(secret)
	return secret
}

func New(now func() time.Time, options ...Option) *Server {
	s := &Server{now: now, secret: fresh(), ttl: time.Hour, machines: map[string]string{}, allowed: map[string]bool{}}
	for _, option := range options {
		option(s)
	}
	return s
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

func (s *Server) AddMachine(id, password string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.machines[id] = password
}

func (s *Server) RevokeMachine(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.machines, id)
}

func (s *Server) SetTokenTTL(ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ttl = ttl
}

func (s *Server) InvalidateTokens() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secret = fresh()
}

func (s *Server) FailNext(status int, retryAfter string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failStatus, s.failRetry = status, retryAfter
}

func (s *Server) DropResponse(dieAfter bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropWrite, s.dieAfter = true, dieAfter
}

func (s *Server) Revive() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down = false
}

func (s *Server) Allowlist(value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allowed[value] = true
}

func (s *Server) CorruptDurations() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.corrupt = true
}

func normalize(scope string) string {
	switch strings.ToLower(scope) {
	case "ip":
		return "Ip"
	case "range":
		return "Range"
	}
	return scope
}

func (s *Server) insert(machine, scenario, message, scope, value string, decisions []*Decision) *alert {
	s.alertSeq++
	now := s.now().UTC()
	item := &alert{
		id: s.alertSeq, machine: machine, created: now, scenario: scenario, message: message, events: 1,
		startAt: now.Format(time.RFC3339), stopAt: now.Format(time.RFC3339), leakspeed: "0", remediation: true,
		scope: normalize(scope), value: value,
	}
	for _, decision := range decisions {
		s.decisionSeq++
		decision.ID, decision.AlertID = s.decisionSeq, item.id
		decision.Scope = normalize(decision.Scope)
		item.decisions = append(item.decisions, decision)
	}
	s.alerts = append(s.alerts, item)
	return item
}

func (s *Server) Seed(origin, scenario, scope, value, kind string, duration time.Duration) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	decision := &Decision{Origin: origin, Type: kind, Scope: scope, Value: value, Scenario: scenario, Until: s.now().Add(duration)}
	s.insert("customer-machine", scenario, scenario, scope, value, []*Decision{decision})
	return decision.ID
}

func (s *Server) Expire(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, item := range s.alerts {
		for _, decision := range item.decisions {
			if decision.ID == id {
				decision.Until = s.now()
			}
		}
	}
}

func (s *Server) Decisions() []Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Decision{}
	for _, item := range s.alerts {
		for _, decision := range item.decisions {
			out = append(out, *decision)
		}
	}
	return out
}

func (s *Server) Active() []Decision {
	now := s.now()
	out := []Decision{}
	for _, decision := range s.Decisions() {
		if decision.Until.After(now) {
			out = append(out, decision)
		}
	}
	return out
}

func (s *Server) Logins() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins
}

func (s *Server) Writes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writes
}

func (s *Server) BulkDeletes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bulkDeletes + s.alertDeletes
}

func (s *Server) Calls() []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Call(nil), s.calls...)
}

func (s *Server) ResetCalls() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = nil
}

func encode(part []byte) string {
	return base64.RawURLEncoding.EncodeToString(part)
}

func (s *Server) sign(payload string) string {
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(payload))
	return encode(mac.Sum(nil))
}

func (s *Server) issue(machine string) (string, time.Time) {
	expire := s.now().Add(s.ttl).UTC().Truncate(time.Second)
	claims, _ := json.Marshal(map[string]any{"exp": expire.Unix(), "id": machine, "orig_iat": s.now().Unix()})
	payload := encode([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + encode(claims)
	return payload + "." + s.sign(payload), expire
}

func (s *Server) bearer(r *http.Request) (string, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return "", false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || !hmac.Equal([]byte(s.sign(parts[0]+"."+parts[1])), []byte(parts[2])) {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var claims struct {
		Exp int64  `json:"exp"`
		ID  string `json:"id"`
	}
	if json.Unmarshal(raw, &claims) != nil || !time.Unix(claims.Exp, 0).After(s.now()) {
		return "", false
	}
	if _, known := s.machines[claims.ID]; !known {
		return "", false
	}
	return claims.ID, true
}

type outcome struct {
	status int
	retry  string
	body   any
	abort  bool
}

func message(status int, text string) outcome {
	return outcome{status: status, body: map[string]string{"message": text}}
}

func coded(status int, text string) outcome {
	return outcome{status: status, body: map[string]any{"code": status, "message": text}}
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, bodyLimit))
	out := s.handle(r, raw)
	if out.abort {
		panic(http.ErrAbortHandler)
	}
	if out.retry != "" {
		w.Header().Set("Retry-After", out.retry)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(out.status)
	if out.body != nil {
		json.NewEncoder(w).Encode(out.body)
	}
}

func strict(raw []byte, out any) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

func (s *Server) finish(out outcome) outcome {
	s.writes++
	if s.dropWrite {
		s.dropWrite = false
		s.down = s.dieAfter
		return outcome{abort: true}
	}
	return out
}

func (s *Server) handle(r *http.Request, raw []byte) outcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down {
		return outcome{abort: true}
	}
	path, ok := strings.CutPrefix(r.URL.Path, s.prefix)
	if !ok || !strings.HasPrefix(path, "/") {
		return message(http.StatusNotFound, "page not found")
	}
	s.calls = append(s.calls, Call{Method: r.Method, Path: path, Query: r.URL.RawQuery, Body: string(raw)})
	if s.failStatus != 0 {
		out := message(s.failStatus, "simulated failure")
		out.retry = s.failRetry
		s.failStatus, s.failRetry = 0, ""
		return out
	}
	hasBody := r.Method == http.MethodPost
	if hasBody && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return message(http.StatusBadRequest, "content type must be application/json")
	}
	if path == "/v1/watchers/login" {
		if r.Method != http.MethodPost {
			return message(http.StatusNotFound, "page not found")
		}
		return s.login(raw)
	}
	if path == "/v1/decisions" && r.Method == http.MethodGet {
		return message(http.StatusForbidden, "access forbidden")
	}
	machine, ok := s.bearer(r)
	if !ok {
		return coded(http.StatusUnauthorized, "cookie token is empty")
	}
	switch {
	case path == "/v1/alerts" && r.Method == http.MethodPost:
		return s.push(machine, raw)
	case path == "/v1/alerts" && r.Method == http.MethodGet:
		return s.search(r)
	case path == "/v1/alerts" && r.Method == http.MethodDelete:
		s.alertDeletes++
		s.alerts = nil
		return s.finish(outcome{status: http.StatusOK, body: map[string]string{"nbDeleted": "0"}})
	case strings.HasPrefix(path, "/v1/alerts/"):
		id, err := strconv.ParseInt(strings.TrimPrefix(path, "/v1/alerts/"), 10, 64)
		if err != nil {
			return message(http.StatusBadRequest, "alert_id must be valid integer")
		}
		for i, item := range s.alerts {
			if item.id != id {
				continue
			}
			if r.Method == http.MethodGet {
				return outcome{status: http.StatusOK, body: s.render(item)}
			}
			if r.Method == http.MethodDelete {
				s.alertDeletes++
				s.alerts = append(s.alerts[:i:i], s.alerts[i+1:]...)
				return s.finish(outcome{status: http.StatusOK, body: map[string]string{"nbDeleted": "1"}})
			}
		}
		return message(http.StatusNotFound, "object not found")
	case path == "/v1/decisions" && r.Method == http.MethodDelete:
		s.bulkDeletes++
		deleted := 0
		query := r.URL.Query()
		target := query.Get("ip")
		if target == "" {
			target = query.Get("value")
		}
		for _, item := range s.alerts {
			for _, decision := range item.decisions {
				if decision.Until.After(s.now()) && (target == "" || decision.Value == target) {
					decision.Until = s.now()
					deleted++
				}
			}
		}
		return s.finish(outcome{status: http.StatusOK, body: map[string]string{"nbDeleted": strconv.Itoa(deleted)}})
	case strings.HasPrefix(path, "/v1/decisions/") && r.Method == http.MethodDelete:
		text := strings.TrimPrefix(path, "/v1/decisions/")
		id, err := strconv.ParseInt(text, 10, 64)
		if err != nil || strconv.FormatInt(id, 10) != text || r.URL.RawQuery != "" {
			return message(http.StatusBadRequest, "decision_id must be valid integer")
		}
		for _, item := range s.alerts {
			for _, decision := range item.decisions {
				if decision.ID == id && decision.Until.After(s.now()) {
					decision.Until = s.now()
					return s.finish(outcome{status: http.StatusOK, body: map[string]string{"nbDeleted": "1"}})
				}
			}
		}
		return message(http.StatusNotFound, "object not found")
	}
	return message(http.StatusNotFound, "page not found")
}

func (s *Server) login(raw []byte) outcome {
	var in struct {
		MachineID *string  `json:"machine_id"`
		Password  *string  `json:"password"`
		Scenarios []string `json:"scenarios"`
	}
	if !strict(raw, &in) || in.MachineID == nil || in.Password == nil {
		return message(http.StatusBadRequest, "missing: invalid login request")
	}
	password, known := s.machines[*in.MachineID]
	if !known || subtle.ConstantTimeCompare([]byte(password), []byte(*in.Password)) != 1 {
		return coded(http.StatusForbidden, "incorrect Username or Password")
	}
	s.logins++
	token, expire := s.issue(*in.MachineID)
	return outcome{status: http.StatusOK, body: map[string]any{"code": 200, "expire": expire.Format(time.RFC3339), "token": token}}
}

type decisionIn struct {
	ID        *int64  `json:"id"`
	UUID      *string `json:"uuid"`
	Origin    *string `json:"origin"`
	Type      *string `json:"type"`
	Scope     *string `json:"scope"`
	Value     *string `json:"value"`
	Duration  *string `json:"duration"`
	Until     *string `json:"until"`
	Scenario  *string `json:"scenario"`
	Simulated *bool   `json:"simulated"`
}

type sourceIn struct {
	Scope     *string  `json:"scope"`
	Value     *string  `json:"value"`
	IP        *string  `json:"ip"`
	Range     *string  `json:"range"`
	AsNumber  *string  `json:"as_number"`
	AsName    *string  `json:"as_name"`
	Cn        *string  `json:"cn"`
	Latitude  *float64 `json:"latitude"`
	Longitude *float64 `json:"longitude"`
}

type eventIn struct {
	Timestamp *string `json:"timestamp"`
	Meta      *[]struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"meta"`
}

type alertIn struct {
	ID              *int64       `json:"id"`
	UUID            *string      `json:"uuid"`
	MachineID       *string      `json:"machine_id"`
	CreatedAt       *string      `json:"created_at"`
	Scenario        *string      `json:"scenario"`
	ScenarioHash    *string      `json:"scenario_hash"`
	ScenarioVersion *string      `json:"scenario_version"`
	Message         *string      `json:"message"`
	EventsCount     *int32       `json:"events_count"`
	StartAt         *string      `json:"start_at"`
	StopAt          *string      `json:"stop_at"`
	Capacity        *int32       `json:"capacity"`
	Leakspeed       *string      `json:"leakspeed"`
	Simulated       *bool        `json:"simulated"`
	Events          *[]eventIn   `json:"events"`
	Remediation     *bool        `json:"remediation"`
	Decisions       []decisionIn `json:"decisions"`
	Source          *sourceIn    `json:"source"`
	Meta            *[]struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"meta"`
	Labels []string `json:"labels"`
	Kind   *string  `json:"kind"`
}

func covers(scope, value string) (netip.Prefix, bool) {
	switch scope {
	case "Ip":
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.Zone() != "" {
			return netip.Prefix{}, false
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), true
	case "Range":
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return netip.Prefix{}, false
		}
		return prefix.Masked(), true
	}
	return netip.Prefix{}, false
}

func (s *Server) push(machine string, raw []byte) outcome {
	var in []alertIn
	if !strict(raw, &in) || len(in) == 0 {
		return message(http.StatusBadRequest, "invalid alerts request")
	}
	type prepared struct {
		in        alertIn
		decisions []*Decision
	}
	var batch []prepared
	for _, item := range in {
		if item.Scenario == nil || item.ScenarioHash == nil || item.ScenarioVersion == nil || item.Message == nil ||
			item.EventsCount == nil || item.StartAt == nil || item.StopAt == nil || item.Capacity == nil ||
			item.Leakspeed == nil || item.Simulated == nil || item.Events == nil || item.Source == nil ||
			item.Source.Scope == nil || item.Source.Value == nil {
			return message(http.StatusBadRequest, "validation failure list: required alert field is missing")
		}
		if _, err := time.Parse(time.RFC3339, *item.StartAt); err != nil {
			return message(http.StatusBadRequest, "start_at is not a valid date")
		}
		if _, err := time.Parse(time.RFC3339, *item.StopAt); err != nil {
			return message(http.StatusBadRequest, "stop_at is not a valid date")
		}
		ready := prepared{in: item}
		for _, d := range item.Decisions {
			if d.Origin == nil || d.Type == nil || d.Scope == nil || d.Value == nil || d.Duration == nil || d.Scenario == nil {
				return message(http.StatusBadRequest, "validation failure list: required decision field is missing")
			}
			duration, err := time.ParseDuration(*d.Duration)
			if err != nil || duration <= 0 {
				return message(http.StatusBadRequest, "duration is not valid")
			}
			scope := normalize(*d.Scope)
			if scope == "Ip" || scope == "Range" {
				if _, ok := covers(scope, *d.Value); !ok {
					return message(http.StatusBadRequest, "decision value is not valid for its scope")
				}
			}
			if s.allowed[*d.Value] {
				continue
			}
			ready.decisions = append(ready.decisions, &Decision{
				Origin: *d.Origin, Type: *d.Type, Scope: scope, Value: *d.Value, Scenario: *d.Scenario,
				Until: s.now().Add(duration), Simulated: *item.Simulated,
			})
		}
		batch = append(batch, ready)
	}
	ids := []string{}
	for _, ready := range batch {
		created := s.insert(machine, *ready.in.Scenario, *ready.in.Message, *ready.in.Source.Scope, *ready.in.Source.Value, ready.decisions)
		created.hash, created.version = *ready.in.ScenarioHash, *ready.in.ScenarioVersion
		created.events, created.capacity, created.leakspeed = *ready.in.EventsCount, *ready.in.Capacity, *ready.in.Leakspeed
		created.startAt, created.stopAt, created.simulated = *ready.in.StartAt, *ready.in.StopAt, *ready.in.Simulated
		created.remediation = ready.in.Remediation != nil && *ready.in.Remediation
		ids = append(ids, strconv.FormatInt(created.id, 10))
	}
	return s.finish(outcome{status: http.StatusCreated, body: ids})
}

func (s *Server) render(item *alert) map[string]any {
	decisions := []map[string]any{}
	for _, decision := range item.decisions {
		duration := decision.Until.Sub(s.now()).Round(time.Second).String()
		if s.corrupt {
			duration = "tomorrow"
		}
		decisions = append(decisions, map[string]any{
			"id": decision.ID, "origin": decision.Origin, "type": decision.Type, "scope": decision.Scope,
			"value": decision.Value, "duration": duration, "scenario": decision.Scenario, "simulated": decision.Simulated,
		})
	}
	source := map[string]any{"scope": item.scope, "value": item.value}
	if item.scope == "Ip" {
		source["ip"] = item.value
	}
	if item.scope == "Range" {
		source["range"] = item.value
	}
	return map[string]any{
		"id": item.id, "machine_id": item.machine, "created_at": item.created.Format(time.RFC3339),
		"scenario": item.scenario, "scenario_hash": item.hash, "scenario_version": item.version, "message": item.message,
		"events_count": item.events, "start_at": item.startAt, "stop_at": item.stopAt, "capacity": item.capacity,
		"leakspeed": item.leakspeed, "simulated": item.simulated, "events": []any{}, "remediation": item.remediation,
		"source": source, "decisions": decisions, "meta": []any{}, "labels": nil,
	}
}

var searchable = map[string]bool{
	"scope": true, "value": true, "scenario": true, "ip": true, "range": true, "since": true, "until": true,
	"simulated": true, "has_active_decision": true, "decision_type": true, "limit": true, "origin": true,
}

func flag(text string) (bool, bool) {
	switch text {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

func (s *Server) search(r *http.Request) outcome {
	query := r.URL.Query()
	for name, values := range query {
		if !searchable[name] || len(values) != 1 {
			return message(http.StatusBadRequest, "unexpected query parameter")
		}
	}
	limit := 100
	if query.Has("limit") {
		number, err := strconv.Atoi(query.Get("limit"))
		if err != nil || number < 0 {
			return message(http.StatusBadRequest, "bad limit in parameters")
		}
		limit = number
	}
	var address netip.Addr
	if query.Has("ip") {
		parsed, err := netip.ParseAddr(query.Get("ip"))
		if err != nil || parsed.Zone() != "" {
			return message(http.StatusBadRequest, "unable to convert ip to int")
		}
		address = parsed.Unmap()
	}
	var block netip.Prefix
	if query.Has("range") {
		parsed, err := netip.ParsePrefix(query.Get("range"))
		if err != nil {
			return message(http.StatusBadRequest, "unable to convert range to int")
		}
		block = parsed.Masked()
	}
	active, simulated := false, false
	for name, into := range map[string]*bool{"has_active_decision": &active, "simulated": &simulated} {
		if !query.Has(name) {
			continue
		}
		value, ok := flag(query.Get(name))
		if !ok {
			return message(http.StatusBadRequest, "bad boolean in parameters")
		}
		*into = value
	}
	var since, until time.Duration
	for name, into := range map[string]*time.Duration{"since": &since, "until": &until} {
		if !query.Has(name) {
			continue
		}
		value, err := time.ParseDuration(query.Get(name))
		if err != nil {
			return message(http.StatusBadRequest, "bad duration in parameters")
		}
		*into = value
	}
	now := s.now()
	var found []*alert
	for _, item := range s.alerts {
		source, sourced := covers(item.scope, item.value)
		switch {
		case address.IsValid() && (!sourced || !source.Contains(address)):
			continue
		case block.IsValid() && (!sourced || source != block):
			continue
		case query.Has("scope") && item.scope != normalize(query.Get("scope")):
			continue
		case query.Has("value") && item.value != query.Get("value"):
			continue
		case query.Has("scenario") && item.scenario != query.Get("scenario"):
			continue
		case item.simulated && !simulated:
			continue
		case query.Has("since") && item.created.Before(now.Add(-since)):
			continue
		case query.Has("until") && item.created.After(now.Add(-until)):
			continue
		}
		live, kind, origin := false, !query.Has("decision_type"), !query.Has("origin")
		for _, decision := range item.decisions {
			live = live || decision.Until.After(now)
			kind = kind || decision.Type == query.Get("decision_type")
			origin = origin || decision.Origin == query.Get("origin")
		}
		if (active && !live) || !kind || !origin {
			continue
		}
		found = append(found, item)
	}
	sort.SliceStable(found, func(i, j int) bool {
		if !found[i].created.Equal(found[j].created) {
			return found[i].created.After(found[j].created)
		}
		return found[i].id > found[j].id
	})
	if limit > 0 && len(found) > limit {
		found = found[:limit]
	}
	var out []map[string]any
	for _, item := range found {
		out = append(out, s.render(item))
	}
	s.corrupt = false
	return outcome{status: http.StatusOK, body: out}
}

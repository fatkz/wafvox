package akamaifake

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxBody    = 1 << 20
	signedBody = 131072
	stampForm  = "20060102T15:04:05-0700"
	problems   = "https://problems.luna.akamaiapis.net/"
)

type Option func(*Server)

func WithPrefix(prefix string) Option {
	return func(s *Server) {
		s.prefix = "/" + strings.Trim(prefix, "/")
		if s.prefix == "/" {
			s.prefix = ""
		}
	}
}

type Item struct {
	Value          string
	Description    string
	ExpirationDate string
	CreatedVersion int64
}

type Condition struct {
	Type          string
	PositiveMatch bool
	Value         []string
	UseXFF        bool
	ValueWildcard bool
}

type CustomRule struct {
	ID           int64
	Name         string
	Operation    string
	Conditions   []Condition
	Expired      bool
	StagingOnly  bool
	SamplingRate int
}

type Config struct {
	ID                int64
	StagingVersion    int64
	ProductionVersion int64
	Policies          []string
	Rules             []CustomRule
	Actions           map[string]map[int64]string
	BlockedLists      map[string][]string
}

type Activation struct {
	ID      int64
	ListID  string
	Network string
	Version int64
	Status  string
	Comment string
}

type Request struct {
	Method string
	Path   string
	Header http.Header
	Body   []byte
}

type client struct {
	secret string
	access string
}

type network struct {
	activeVersion int64
	active        []string
	failed        bool
}

type list struct {
	name       string
	kind       string
	contract   string
	group      int64
	version    int64
	items      []Item
	readOnly   bool
	deprecated bool
	networks   map[string]*network
}

type Server struct {
	mu             sync.Mutex
	now            func() time.Time
	prefix         string
	clients        map[string]client
	revoked        map[string]bool
	nonces         map[string]bool
	lists          map[string]*list
	configs        []Config
	activations    []*Activation
	requests       []Request
	itemWrites     int
	quota          int
	truncate       int
	delay          bool
	hold           string
	failStatus     int
	failRetry      string
	dropItems      bool
	dropActivation bool
}

func New(now func() time.Time, options ...Option) *Server {
	s := &Server{now: now, clients: map[string]client{}, revoked: map[string]bool{}, nonces: map[string]bool{}, lists: map[string]*list{}, truncate: -1}
	for _, option := range options {
		option(s)
	}
	return s
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

func (s *Server) AddClient(clientToken, clientSecret, accessToken string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients[clientToken] = client{secret: clientSecret, access: accessToken}
	delete(s.revoked, clientToken)
}

func (s *Server) Revoke(clientToken string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked[clientToken] = true
}

func (s *Server) SeedList(id, contract string, group int64, kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lists[id] = &list{name: "wafvox-block", kind: kind, contract: contract, group: group, version: 1, networks: map[string]*network{"STAGING": {}, "PRODUCTION": {}}}
}

func (s *Server) SeedItem(id string, item Item) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.lists[id]
	if l == nil {
		return
	}
	l.version++
	item.CreatedVersion = l.version
	l.items = append(l.items, item)
	for _, n := range l.networks {
		n.activeVersion = l.version
		n.active = values(l.items)
	}
}

func (s *Server) SetReadOnly(id string, readOnly bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.lists[id]; l != nil {
		l.readOnly = readOnly
	}
}

func (s *Server) SetConfig(config Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.configs {
		if s.configs[i].ID == config.ID {
			s.configs[i] = config
			return
		}
	}
	s.configs = append(s.configs, config)
}

func (s *Server) DelayActivation(delay bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delay = delay
}

func (s *Server) CompleteActivations() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, activation := range s.activations {
		if activation.Status == "PENDING_ACTIVATION" {
			s.complete(activation)
		}
	}
}

func (s *Server) HoldActivation(status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hold = status
}

func (s *Server) FailNext(status int, retryAfter string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failStatus, s.failRetry = status, retryAfter
}

func (s *Server) DropNextWrite() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropItems = true
}

func (s *Server) DropNextActivation() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropActivation = true
}

func (s *Server) SetQuota(items int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.quota = items
}

func (s *Server) TruncateItems(items int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.truncate = items
}

func (s *Server) Items(id string) []Item {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.lists[id]; l != nil {
		return append([]Item(nil), l.items...)
	}
	return nil
}

func (s *Server) Active(id, networkName string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.lists[id]; l != nil && l.networks[networkName] != nil {
		return append([]string(nil), l.networks[networkName].active...)
	}
	return nil
}

func (s *Server) Activations() []Activation {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Activation, 0, len(s.activations))
	for _, activation := range s.activations {
		out = append(out, *activation)
	}
	return out
}

func (s *Server) Writes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.itemWrites
}

func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

func values(items []Item) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.Value)
	}
	return out
}

func (s *Server) complete(activation *Activation) {
	activation.Status = "ACTIVE"
	l := s.lists[activation.ListID]
	n := l.networks[activation.Network]
	n.activeVersion = activation.Version
	n.failed = false
	n.active = n.active[:0]
	for _, item := range l.items {
		if item.CreatedVersion <= activation.Version {
			n.active = append(n.active, item.Value)
		}
	}
}

func (s *Server) pending(id, networkName string) *Activation {
	for i := len(s.activations) - 1; i >= 0; i-- {
		activation := s.activations[i]
		if activation.ListID == id && activation.Network == networkName && activation.Status == "PENDING_ACTIVATION" {
			return activation
		}
	}
	return nil
}

func (s *Server) latest(id, networkName string) *Activation {
	for i := len(s.activations) - 1; i >= 0; i-- {
		if s.activations[i].ListID == id && s.activations[i].Network == networkName {
			return s.activations[i]
		}
	}
	return nil
}

func (s *Server) networkStatus(id string, l *list, networkName string) string {
	n := l.networks[networkName]
	switch {
	case s.pending(id, networkName) != nil:
		return "PENDING_ACTIVATION"
	case n.failed:
		return "FAILED"
	case n.activeVersion == 0:
		return "INACTIVE"
	case n.activeVersion < l.version:
		return "MODIFIED"
	}
	return "ACTIVE"
}

func (s *Server) itemStatus(id string, l *list, networkName string, item Item) string {
	n := l.networks[networkName]
	if n.activeVersion > 0 && n.activeVersion >= item.CreatedVersion {
		return "ACTIVE"
	}
	if activation := s.pending(id, networkName); activation != nil && activation.Version >= item.CreatedVersion {
		return "PENDING_ACTIVATION"
	}
	return "INACTIVE"
}

type reply struct {
	status int
	header map[string]string
	body   any
	drop   bool
}

func problem(status int, kind, title string) reply {
	return reply{status: status, body: map[string]any{"type": problems + kind, "title": title, "status": status, "detail": "fake " + title, "instance": problems + "instance/1"}}
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		http.Error(w, "body", http.StatusRequestEntityTooLarge)
		return
	}
	target := r.URL.RequestURI()
	if s.prefix != "" && !strings.HasPrefix(r.URL.Path, s.prefix) {
		target = s.prefix + target
	}
	path := strings.TrimPrefix(r.URL.Path, s.prefix)
	s.mu.Lock()
	recorded := Request{Method: r.Method, Path: r.URL.RequestURI(), Header: r.Header.Clone(), Body: body}
	recorded.Header.Set("Host", r.Host)
	s.requests = append(s.requests, recorded)
	var out reply
	switch {
	case s.failStatus != 0:
		out = problem(s.failStatus, "-/resource-impl/injected", "Injected failure")
		if s.failRetry != "" {
			out.header = map[string]string{"Retry-After": s.failRetry}
		}
		s.failStatus, s.failRetry = 0, ""
	default:
		if !s.authenticate(r, target, body) {
			out = problem(http.StatusUnauthorized, "-/pep-authn/deny", "Not authorized")
		} else {
			out = s.route(r, path, body)
		}
	}
	s.mu.Unlock()
	if out.drop {
		if hijacker, ok := w.(http.Hijacker); ok {
			if conn, _, err := hijacker.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
		panic(http.ErrAbortHandler)
	}
	for name, value := range out.header {
		w.Header().Set(name, value)
	}
	if out.status >= 400 {
		w.Header().Set("Content-Type", "application/problem+json")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(out.status)
	_ = json.NewEncoder(w).Encode(out.body)
}

func mac(key, message string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(message))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func (s *Server) authenticate(r *http.Request, target string, body []byte) bool {
	const scheme = "EG1-HMAC-SHA256 "
	authorization := r.Header.Get("Authorization")
	if !strings.HasPrefix(authorization, scheme) {
		return false
	}
	parts := strings.Split(authorization[len(scheme):], ";")
	names := []string{"client_token", "access_token", "timestamp", "nonce", "signature"}
	if len(parts) != len(names) {
		return false
	}
	fields := map[string]string{}
	for i, part := range parts {
		name, value, ok := strings.Cut(part, "=")
		if !ok || name != names[i] || value == "" {
			return false
		}
		fields[name] = value
	}
	known, ok := s.clients[fields["client_token"]]
	if !ok || s.revoked[fields["client_token"]] || known.access != fields["access_token"] {
		return false
	}
	at, err := time.Parse(stampForm, fields["timestamp"])
	if err != nil {
		return false
	}
	if skew := s.now().Sub(at); skew > 30*time.Second || skew < -30*time.Second {
		return false
	}
	if s.nonces[fields["nonce"]] || len(fields["nonce"]) != 36 {
		return false
	}
	s.nonces[fields["nonce"]] = true
	scheme2 := "http"
	if r.TLS != nil {
		scheme2 = "https"
	}
	hash := ""
	if r.Method == http.MethodPost && len(body) > 0 {
		signed := body
		if len(signed) > signedBody {
			signed = signed[:signedBody]
		}
		sum := sha256.Sum256(signed)
		hash = base64.StdEncoding.EncodeToString(sum[:])
	}
	unsigned := authorization[:strings.LastIndex(authorization, "signature=")]
	data := strings.Join([]string{r.Method, scheme2, r.Host, target, "", hash, unsigned}, "\t")
	expected := mac(mac(known.secret, fields["timestamp"]), data)
	return hmac.Equal([]byte(expected), []byte(fields["signature"]))
}

func (s *Server) route(r *http.Request, path string, body []byte) reply {
	segments := strings.Split(strings.Trim(path, "/"), "/")
	get, post := r.Method == http.MethodGet, r.Method == http.MethodPost
	switch {
	case len(segments) < 3:
	case segments[0] == "client-list" && segments[1] == "v1":
		rest := segments[2:]
		switch {
		case len(rest) == 2 && rest[0] == "lists" && get:
			return s.getList(rest[1], r.URL.Query().Get("includeItems") == "true")
		case len(rest) == 3 && rest[0] == "lists" && rest[2] == "items" && post:
			return s.postItems(rest[1], body)
		case len(rest) == 3 && rest[0] == "lists" && rest[2] == "activations" && post:
			return s.postActivation(rest[1], body)
		case len(rest) == 5 && rest[0] == "lists" && rest[2] == "environments" && rest[4] == "status" && get:
			return s.getStatus(rest[1], rest[3])
		case len(rest) == 2 && rest[0] == "activations" && get:
			return s.getActivation(rest[1])
		}
	case segments[0] == "appsec" && segments[1] == "v1" && segments[2] == "configs" && get:
		return s.appsec(segments[3:])
	}
	return problem(http.StatusNotFound, "-/resource-impl/not-found", "Not found")
}

func (s *Server) getList(id string, includeItems bool) reply {
	l := s.lists[id]
	if l == nil {
		return problem(http.StatusNotFound, "client-list/not-found", "Not found")
	}
	body := map[string]any{"listId": id, "name": l.name, "type": l.kind, "notes": "", "tags": []string{}, "version": l.version, "itemsCount": len(l.items), "createDate": "2026-01-01T00:00:00.000+00:00", "createdBy": "customer", "updateDate": "2026-01-01T00:00:00.000+00:00", "updatedBy": "customer", "productionActivationStatus": s.networkStatus(id, l, "PRODUCTION"), "stagingActivationStatus": s.networkStatus(id, l, "STAGING"), "productionActiveVersion": l.networks["PRODUCTION"].activeVersion, "stagingActiveVersion": l.networks["STAGING"].activeVersion, "listType": "CL", "shared": false, "readOnly": l.readOnly, "deprecated": l.deprecated, "contractId": l.contract, "groupId": l.group, "groupName": "wafvox"}
	if includeItems {
		items := []map[string]any{}
		for i, item := range l.items {
			if s.truncate >= 0 && i >= s.truncate {
				break
			}
			items = append(items, map[string]any{"value": item.Value, "tags": []string{}, "description": item.Description, "expirationDate": item.ExpirationDate, "createDate": "2026-01-01T00:00:00.000+00:00", "createdBy": "x", "createdVersion": item.CreatedVersion, "productionStatus": s.itemStatus(id, l, "PRODUCTION", item), "stagingStatus": s.itemStatus(id, l, "STAGING", item), "type": l.kind, "updateDate": "2026-01-01T00:00:00.000+00:00", "updatedBy": "x"})
		}
		body["items"] = items
	}
	return reply{status: http.StatusOK, body: body}
}

type itemPayload struct {
	Value          *string  `json:"value"`
	Description    string   `json:"description"`
	ExpirationDate string   `json:"expirationDate"`
	Tags           []string `json:"tags"`
}

func (s *Server) postItems(id string, body []byte) reply {
	l := s.lists[id]
	if l == nil {
		return problem(http.StatusNotFound, "client-list/not-found", "Not found")
	}
	var request struct {
		Append *[]itemPayload `json:"append"`
		Update *[]itemPayload `json:"update"`
		Delete *[]itemPayload `json:"delete"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || request.Append == nil || request.Update == nil || request.Delete == nil {
		return problem(http.StatusBadRequest, "client-list/invalid-request", "Invalid request")
	}
	if l.readOnly || l.deprecated {
		return problem(http.StatusForbidden, "client-list/read-only", "Read only")
	}
	next := append([]Item(nil), l.items...)
	find := func(value string) int {
		for i := range next {
			if next[i].Value == value {
				return i
			}
		}
		return -1
	}
	for _, entry := range *request.Delete {
		if entry.Value == nil {
			return problem(http.StatusBadRequest, "client-list/invalid-request", "Invalid request")
		}
		if i := find(*entry.Value); i >= 0 {
			next = append(next[:i], next[i+1:]...)
		}
	}
	for _, entry := range *request.Append {
		if entry.Value == nil || find(*entry.Value) >= 0 {
			return problem(http.StatusBadRequest, "client-list/invalid-request", "Invalid request")
		}
		if _, err := netip.ParseAddr(*entry.Value); err != nil {
			if _, err := netip.ParsePrefix(*entry.Value); err != nil {
				return problem(http.StatusBadRequest, "client-list/invalid-request", "Invalid request")
			}
		}
		if entry.ExpirationDate != "" {
			at, err := time.Parse(time.RFC3339, entry.ExpirationDate)
			if err != nil || !at.After(s.now()) {
				return problem(http.StatusBadRequest, "client-list/invalid-request", "Invalid request")
			}
		}
		next = append(next, Item{Value: *entry.Value, Description: entry.Description, ExpirationDate: entry.ExpirationDate, CreatedVersion: l.version + 1})
	}
	if len(*request.Update) != 0 {
		return problem(http.StatusBadRequest, "client-list/invalid-request", "Invalid request")
	}
	if s.quota > 0 && len(next) > s.quota && len(next) > len(l.items) {
		return problem(http.StatusBadRequest, "client-list/items-limit-exceeded", "Items limit exceeded")
	}
	l.items = next
	l.version++
	s.itemWrites++
	if s.dropItems {
		s.dropItems = false
		return reply{drop: true}
	}
	return reply{status: http.StatusOK, body: map[string]any{"appended": []any{}, "updated": []any{}, "deleted": []any{}}}
}

func (s *Server) activationBody(a *Activation) map[string]any {
	return map[string]any{"action": "ACTIVATE", "activationId": a.ID, "activationStatus": a.Status, "comments": a.Comment, "createDate": "2027-02-03T10:00:00.000+00:00", "createdBy": "wafvox", "listId": a.ListID, "network": a.Network, "notificationRecipients": []string{}, "siebelTicketId": "", "version": a.Version, "fast": true, "initialActivation": false}
}

func (s *Server) postActivation(id string, body []byte) reply {
	l := s.lists[id]
	if l == nil {
		return problem(http.StatusNotFound, "client-list/not-found", "Not found")
	}
	var request struct {
		Action                 *string   `json:"action"`
		Network                *string   `json:"network"`
		Comments               string    `json:"comments"`
		NotificationRecipients *[]string `json:"notificationRecipients"`
		SiebelTicketID         string    `json:"siebelTicketId"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || request.Action == nil || request.Network == nil || request.NotificationRecipients == nil || *request.Action != "ACTIVATE" {
		return problem(http.StatusBadRequest, "client-list/invalid-request", "Invalid request")
	}
	n := l.networks[*request.Network]
	if n == nil {
		return problem(http.StatusBadRequest, "client-list/invalid-request", "Invalid request")
	}
	if s.pending(id, *request.Network) != nil {
		return problem(http.StatusConflict, "client-list/activation-in-progress", "Activation in progress")
	}
	if n.activeVersion == l.version && !n.failed {
		return problem(http.StatusBadRequest, "client-list/nothing-to-activate", "Nothing to activate")
	}
	activation := &Activation{ID: int64(len(s.activations) + 1001), ListID: id, Network: *request.Network, Version: l.version, Status: "PENDING_ACTIVATION", Comment: request.Comments}
	s.activations = append(s.activations, activation)
	switch {
	case s.hold != "":
		activation.Status = s.hold
		n.failed = true
		s.hold = ""
	case !s.delay:
		s.complete(activation)
	}
	if s.dropActivation {
		s.dropActivation = false
		return reply{drop: true}
	}
	return reply{status: http.StatusOK, body: s.activationBody(activation)}
}

func (s *Server) getStatus(id, networkName string) reply {
	l := s.lists[id]
	if l == nil || l.networks[networkName] == nil {
		return problem(http.StatusNotFound, "client-list/not-found", "Not found")
	}
	activation := s.latest(id, networkName)
	if activation == nil {
		return reply{status: http.StatusOK, body: map[string]any{"action": "ACTIVATE", "activationStatus": s.networkStatus(id, l, networkName), "listId": id, "network": networkName, "version": l.networks[networkName].activeVersion}}
	}
	return reply{status: http.StatusOK, body: s.activationBody(activation)}
}

func (s *Server) getActivation(raw string) reply {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return problem(http.StatusBadRequest, "client-list/invalid-request", "Invalid request")
	}
	for _, activation := range s.activations {
		if activation.ID == id {
			return reply{status: http.StatusOK, body: s.activationBody(activation)}
		}
	}
	return problem(http.StatusNotFound, "client-list/not-found", "Not found")
}

func (s *Server) appsec(rest []string) reply {
	notFound := problem(http.StatusNotFound, "appsec/not-found", "Not found")
	if len(rest) == 0 {
		configurations := []map[string]any{}
		for _, config := range s.configs {
			item := map[string]any{"id": config.ID, "name": "config", "latestVersion": max(config.StagingVersion, config.ProductionVersion, 1)}
			if config.StagingVersion > 0 {
				item["stagingVersion"] = config.StagingVersion
			}
			if config.ProductionVersion > 0 {
				item["productionVersion"] = config.ProductionVersion
			}
			configurations = append(configurations, item)
		}
		return reply{status: http.StatusOK, body: map[string]any{"configurations": configurations}}
	}
	id, err := strconv.ParseInt(rest[0], 10, 64)
	if err != nil {
		return notFound
	}
	var config *Config
	for i := range s.configs {
		if s.configs[i].ID == id {
			config = &s.configs[i]
		}
	}
	if config == nil {
		return notFound
	}
	rest = rest[1:]
	if len(rest) >= 1 && rest[0] == "custom-rules" {
		if len(rest) == 1 {
			rules := []map[string]any{}
			for _, rule := range config.Rules {
				rules = append(rules, map[string]any{"id": rule.ID, "link": "/appsec/v1/configs/" + strconv.FormatInt(id, 10) + "/custom-rules/" + strconv.FormatInt(rule.ID, 10), "name": rule.Name, "status": "published", "version": 1})
			}
			return reply{status: http.StatusOK, body: map[string]any{"customRules": rules}}
		}
		ruleID, err := strconv.ParseInt(rest[1], 10, 64)
		if err != nil || len(rest) != 2 {
			return notFound
		}
		for _, rule := range config.Rules {
			if rule.ID != ruleID {
				continue
			}
			conditions := []map[string]any{}
			for _, condition := range rule.Conditions {
				item := map[string]any{"type": condition.Type, "positiveMatch": condition.PositiveMatch, "value": condition.Value}
				if condition.UseXFF {
					item["useXForwardForHeaders"] = true
				}
				if condition.ValueWildcard {
					item["valueWildcard"] = true
				}
				conditions = append(conditions, item)
			}
			body := map[string]any{"id": rule.ID, "name": rule.Name, "description": "", "version": 1, "ruleActivated": true, "structured": true, "tag": []string{}, "operation": rule.Operation, "conditions": conditions}
			if rule.Expired {
				body["effectiveTimePeriod"] = map[string]any{"startDate": "2021-08-05T01:00:00.000Z", "endDate": "2021-11-02T01:00:00.000Z", "status": "expired"}
			}
			if rule.StagingOnly {
				body["stagingOnly"] = true
			}
			if rule.SamplingRate > 0 {
				body["samplingRate"] = rule.SamplingRate
			}
			return reply{status: http.StatusOK, body: body}
		}
		return notFound
	}
	if len(rest) < 3 || rest[0] != "versions" || rest[2] != "security-policies" {
		return notFound
	}
	version, err := strconv.ParseInt(rest[1], 10, 64)
	if err != nil || version < 1 || (version != config.StagingVersion && version != config.ProductionVersion) {
		return notFound
	}
	rest = rest[3:]
	if len(rest) == 0 {
		policies := []map[string]any{}
		for _, policy := range config.Policies {
			policies = append(policies, map[string]any{"policyId": policy, "policyName": "policy " + policy})
		}
		return reply{status: http.StatusOK, body: map[string]any{"configId": id, "version": version, "policies": policies}}
	}
	known := false
	for _, policy := range config.Policies {
		known = known || policy == rest[0]
	}
	if !known || len(rest) != 2 {
		return notFound
	}
	switch rest[1] {
	case "custom-rules":
		rules := []map[string]any{}
		for _, rule := range config.Rules {
			action := config.Actions[rest[0]][rule.ID]
			if action == "" {
				action = "none"
			}
			rules = append(rules, map[string]any{"action": action, "id": rule.ID, "link": "/appsec/v1/configs/x/custom-rules/y", "name": rule.Name})
		}
		return reply{status: http.StatusOK, body: map[string]any{"customRules": rules}}
	case "ip-geo-firewall":
		blocked := config.BlockedLists[rest[0]]
		if blocked == nil {
			blocked = []string{}
		}
		return reply{status: http.StatusOK, body: map[string]any{"block": "blockSpecificIPGeo", "geoControls": map[string]any{"blockedIPNetworkLists": map[string]any{"action": "deny", "networkList": []string{"72138_GEO"}}}, "ipControls": map[string]any{"allowedIPNetworkLists": map[string]any{"networkList": []string{"56921_ALLOW"}}, "blockedIPNetworkLists": map[string]any{"action": "deny", "networkList": blocked}}}}
	}
	return notFound
}

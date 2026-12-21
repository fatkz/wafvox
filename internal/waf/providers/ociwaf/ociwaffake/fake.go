package ociwaffake

import (
	"crypto"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	base    = "/20210930"
	maxBody = 1 << 20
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

type Action struct {
	Name string
	Type string
	Code int
}

type Rule struct {
	Module     string
	Name       string
	ActionName string
	Condition  string
}

type Policy struct {
	ID          string
	Compartment string
	State       string
	Actions     []Action
	Rules       []Rule
}

type Request struct {
	Method string
	Path   string
	Header http.Header
	Body   []byte
}

type list struct {
	compartment string
	kind        string
	state       string
	addresses   []string
	version     int
}

type work struct {
	list   string
	status string
	polls  int
}

type firewall struct {
	id          string
	policy      string
	compartment string
	state       string
}

type Server struct {
	mu         sync.Mutex
	now        func() time.Time
	prefix     string
	keys       map[string]*rsa.PublicKey
	revoked    map[string]bool
	lists      map[string]*list
	policies   map[string]*Policy
	order      []string
	firewalls  []firewall
	works      map[string]*work
	requests   []Request
	writes     int
	sequence   int
	quota      int
	pageSize   int
	delay      int
	failWork   bool
	failStatus int
	failRetry  string
	dropWrite  bool
	conflict   bool
}

func New(now func() time.Time, options ...Option) *Server {
	s := &Server{now: now, keys: map[string]*rsa.PublicKey{}, revoked: map[string]bool{}, lists: map[string]*list{}, policies: map[string]*Policy{}, works: map[string]*work{}, pageSize: 100}
	for _, option := range options {
		option(s)
	}
	return s
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

func Fingerprint(public *rsa.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(public)
	sum := md5.Sum(der)
	parts := make([]string, 0, len(sum))
	for _, b := range sum {
		parts = append(parts, hex.EncodeToString([]byte{b}))
	}
	return strings.Join(parts, ":")
}

func (s *Server) Principal(tenancy, user string) []byte {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	fingerprint := Fingerprint(&key.PublicKey)
	s.AddKey(tenancy+"/"+user+"/"+fingerprint, &key.PublicKey)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	encoded, _ := json.Marshal(map[string]string{"tenancy": tenancy, "user": user, "fingerprint": fingerprint, "private_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	return encoded
}

func (s *Server) AddKey(keyID string, public *rsa.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[keyID] = public
	delete(s.revoked, keyID)
}

func (s *Server) Revoke(keyID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked[keyID] = true
}

func (s *Server) RevokeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.keys {
		s.revoked[id] = true
	}
}

func (s *Server) SeedList(id, compartment string, addresses ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lists[id] = &list{compartment: compartment, kind: "ADDRESSES", state: "ACTIVE", addresses: append([]string(nil), addresses...), version: 1}
}

func (s *Server) SeedAddress(id, address string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.lists[id]; l != nil {
		l.addresses = append(l.addresses, address)
		l.version++
	}
}

func (s *Server) SetListState(id, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.lists[id]; l != nil {
		l.state = state
	}
}

func (s *Server) SetListType(id, kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.lists[id]; l != nil {
		l.kind = kind
	}
}

func (s *Server) SetPolicy(policy Policy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.policies[policy.ID]; !exists {
		s.order = append(s.order, policy.ID)
	}
	copied := policy
	s.policies[policy.ID] = &copied
}

func (s *Server) AttachFirewall(policyID, compartment, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sequence++
	s.firewalls = append(s.firewalls, firewall{id: "ocid1.webappfirewall.oc1.eu-frankfurt-1.fake" + strconv.Itoa(s.sequence), policy: policyID, compartment: compartment, state: state})
}

func (s *Server) DetachFirewalls(policyID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.firewalls[:0]
	for _, f := range s.firewalls {
		if f.policy != policyID {
			kept = append(kept, f)
		}
	}
	s.firewalls = kept
}

func (s *Server) DelayWork(polls int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delay = polls
}

func (s *Server) CompleteWork() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.works {
		s.finish(w)
	}
}

func (s *Server) FailNextWork() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failWork = true
}

func (s *Server) FailNext(status int, retryAfter string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failStatus, s.failRetry = status, retryAfter
}

func (s *Server) DropNextWrite() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropWrite = true
}

func (s *Server) ForceConflict() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conflict = true
}

func (s *Server) SetQuota(addresses int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.quota = addresses
}

func (s *Server) SetPageSize(items int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pageSize = items
}

func (s *Server) Addresses(id string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.lists[id]; l != nil {
		return append([]string(nil), l.addresses...)
	}
	return nil
}

func (s *Server) ETag(id string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.lists[id]; l != nil {
		return etag(l)
	}
	return ""
}

func (s *Server) Writes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writes
}

func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

func (s *Server) finish(w *work) {
	if w.status != "ACCEPTED" && w.status != "IN_PROGRESS" {
		return
	}
	w.status = "SUCCEEDED"
	if l := s.lists[w.list]; l != nil && l.state == "UPDATING" {
		l.state = "ACTIVE"
	}
}

type reply struct {
	status int
	header map[string]string
	body   any
	drop   bool
}

func problem(status int, code string) reply {
	return reply{status: status, body: map[string]string{"code": code, "message": "fake " + code}}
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
	path := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, s.prefix), base)
	s.mu.Lock()
	recorded := Request{Method: r.Method, Path: r.URL.RequestURI(), Header: r.Header.Clone(), Body: body}
	recorded.Header.Set("Host", r.Host)
	s.requests = append(s.requests, recorded)
	var out reply
	switch {
	case s.failStatus != 0:
		out = problem(s.failStatus, "InjectedFailure")
		if s.failStatus == http.StatusTooManyRequests {
			out = problem(s.failStatus, "TooManyRequests")
		}
		if s.failRetry != "" {
			out.header = map[string]string{"Retry-After": s.failRetry}
		}
		s.failStatus, s.failRetry = 0, ""
	case !strings.HasPrefix(strings.TrimPrefix(r.URL.Path, s.prefix), base+"/"):
		out = problem(http.StatusNotFound, "NotAuthorizedOrNotFound")
	default:
		if denied := s.authenticate(r, target, body); denied != "" {
			out = problem(http.StatusUnauthorized, denied)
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
	w.Header().Set("opc-request-id", "fake-request")
	if out.body == nil {
		w.WriteHeader(out.status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(out.status)
	_ = json.NewEncoder(w).Encode(out.body)
}

func (s *Server) authenticate(r *http.Request, target string, body []byte) string {
	const scheme = "Signature "
	authorization := r.Header.Get("Authorization")
	if !strings.HasPrefix(authorization, scheme) {
		return "NotAuthenticated"
	}
	fields := map[string]string{}
	for part := range strings.SplitSeq(authorization[len(scheme):], ",") {
		name, value, ok := strings.Cut(part, "=")
		if !ok || len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
			return "NotAuthenticated"
		}
		fields[name] = value[1 : len(value)-1]
	}
	if fields["version"] != "1" || fields["algorithm"] != "rsa-sha256" || len(fields) != 5 {
		return "NotAuthenticated"
	}
	public := s.keys[fields["keyId"]]
	if public == nil || s.revoked[fields["keyId"]] {
		return "NotAuthenticated"
	}
	at, err := http.ParseTime(r.Header.Get("Date"))
	if err != nil {
		return "NotAuthenticated"
	}
	if skew := s.now().Sub(at); skew > 5*time.Minute || skew < -5*time.Minute {
		return "NotAuthenticated"
	}
	required := map[string]bool{"(request-target)": false, "host": false, "date": false}
	if r.Method == http.MethodPut || r.Method == http.MethodPost {
		required["content-length"], required["content-type"], required["x-content-sha256"] = false, false, false
		sum := sha256.Sum256(body)
		if r.Header.Get("X-Content-Sha256") != base64.StdEncoding.EncodeToString(sum[:]) || r.Header.Get("Content-Type") != "application/json" || r.ContentLength != int64(len(body)) {
			return "NotAuthenticated"
		}
	}
	lines := []string{}
	for name := range strings.SplitSeq(fields["headers"], " ") {
		if _, ok := required[name]; ok {
			required[name] = true
		}
		switch name {
		case "(request-target)":
			lines = append(lines, name+": "+strings.ToLower(r.Method)+" "+target)
		case "host":
			lines = append(lines, "host: "+r.Host)
		case "content-length":
			lines = append(lines, "content-length: "+strconv.FormatInt(r.ContentLength, 10))
		default:
			value := r.Header.Get(name)
			if value == "" || name != strings.ToLower(name) {
				return "NotAuthenticated"
			}
			lines = append(lines, name+": "+value)
		}
	}
	for _, present := range required {
		if !present {
			return "NotAuthenticated"
		}
	}
	signature, err := base64.StdEncoding.DecodeString(fields["signature"])
	if err != nil {
		return "NotAuthenticated"
	}
	hashed := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	if rsa.VerifyPKCS1v15(public, crypto.SHA256, hashed[:], signature) != nil {
		return "NotAuthenticated"
	}
	return ""
}

func (s *Server) route(r *http.Request, path string, body []byte) reply {
	segments := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case len(segments) == 2 && segments[0] == "networkAddressLists" && r.Method == http.MethodGet:
		return s.getList(segments[1])
	case len(segments) == 2 && segments[0] == "networkAddressLists" && r.Method == http.MethodPut:
		return s.putList(r, segments[1], body)
	case len(segments) == 2 && segments[0] == "workRequests" && r.Method == http.MethodGet:
		return s.getWork(segments[1])
	case len(segments) == 2 && segments[0] == "webAppFirewallPolicies" && r.Method == http.MethodGet:
		return s.getPolicy(segments[1])
	case len(segments) == 1 && segments[0] == "webAppFirewallPolicies" && r.Method == http.MethodGet:
		return s.listPolicies(r)
	case len(segments) == 1 && segments[0] == "webAppFirewalls" && r.Method == http.MethodGet:
		return s.listFirewalls(r)
	}
	return problem(http.StatusNotFound, "NotAuthorizedOrNotFound")
}

func etag(l *list) string {
	return fmt.Sprintf("%08x--gzip", l.version*2654435761%4294967291)
}

func (s *Server) getList(id string) reply {
	l := s.lists[id]
	if l == nil {
		return problem(http.StatusNotFound, "NotAuthorizedOrNotFound")
	}
	body := map[string]any{"id": id, "displayName": "wafvox-block", "compartmentId": l.compartment, "timeCreated": "2026-01-01T00:00:00Z", "lifecycleState": l.state, "type": l.kind, "freeformTags": map[string]string{}, "definedTags": map[string]any{}, "systemTags": map[string]any{}}
	if l.kind == "ADDRESSES" {
		body["addresses"] = append([]string{}, l.addresses...)
	} else {
		body["vcnAddresses"] = []any{}
	}
	return reply{status: http.StatusOK, header: map[string]string{"etag": etag(l)}, body: body}
}

func (s *Server) putList(r *http.Request, id string, body []byte) reply {
	l := s.lists[id]
	if l == nil {
		return problem(http.StatusNotFound, "NotAuthorizedOrNotFound")
	}
	var request struct {
		Type         *string           `json:"type"`
		Addresses    *[]string         `json:"addresses"`
		DisplayName  *string           `json:"displayName"`
		FreeformTags map[string]string `json:"freeformTags"`
		DefinedTags  map[string]any    `json:"definedTags"`
		SystemTags   map[string]any    `json:"systemTags"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || request.Type == nil || *request.Type != "ADDRESSES" || request.Addresses == nil {
		return problem(http.StatusBadRequest, "InvalidParameter")
	}
	match := r.Header.Get("If-Match")
	if match == "" {
		return problem(http.StatusBadRequest, "InvalidParameter")
	}
	if s.conflict {
		s.conflict = false
		l.version++
	}
	if match != etag(l) {
		return problem(http.StatusPreconditionFailed, "NoEtagMatch")
	}
	if l.state != "ACTIVE" {
		return problem(http.StatusConflict, "IncorrectState")
	}
	for _, address := range *request.Addresses {
		if _, err := netip.ParsePrefix(address); err != nil {
			if _, err := netip.ParseAddr(address); err != nil {
				return problem(http.StatusBadRequest, "InvalidParameter")
			}
		}
	}
	if s.quota > 0 && len(*request.Addresses) > s.quota && len(*request.Addresses) > len(l.addresses) {
		return problem(http.StatusBadRequest, "LimitExceeded")
	}
	s.sequence++
	workID := "ocid1.webappfirewallworkrequest.oc1.eu-frankfurt-1.fakework" + strconv.Itoa(s.sequence)
	item := &work{list: id, status: "ACCEPTED", polls: s.delay}
	s.works[workID] = item
	if s.failWork {
		s.failWork = false
		item.status = "FAILED"
	} else {
		l.addresses = append([]string(nil), *request.Addresses...)
		l.version++
		l.state = "UPDATING"
		s.writes++
		if s.delay == 0 {
			s.finish(item)
		}
	}
	if s.dropWrite {
		s.dropWrite = false
		return reply{drop: true}
	}
	return reply{status: http.StatusAccepted, header: map[string]string{"opc-work-request-id": workID}}
}

func (s *Server) getWork(id string) reply {
	w := s.works[id]
	if w == nil {
		return problem(http.StatusNotFound, "NotAuthorizedOrNotFound")
	}
	if w.status == "ACCEPTED" || w.status == "IN_PROGRESS" {
		if w.polls > 0 {
			w.polls--
			w.status = "IN_PROGRESS"
		} else {
			s.finish(w)
		}
	}
	return reply{status: http.StatusOK, body: map[string]any{"id": id, "operationType": "UPDATE_NETWORK_ADDRESS_LIST", "status": w.status, "compartmentId": s.lists[w.list].compartment, "resources": []any{}, "percentComplete": 50, "timeAccepted": "2027-02-03T10:00:00Z"}}
}

func (s *Server) getPolicy(id string) reply {
	p := s.policies[id]
	if p == nil {
		return problem(http.StatusNotFound, "NotAuthorizedOrNotFound")
	}
	actions := []map[string]any{}
	for _, action := range p.Actions {
		item := map[string]any{"type": action.Type, "name": action.Name}
		if action.Type == "RETURN_HTTP_RESPONSE" {
			item["code"] = action.Code
			item["headers"] = []any{}
		}
		actions = append(actions, item)
	}
	modules := map[string][]map[string]any{}
	for _, rule := range p.Rules {
		module := rule.Module
		if module == "" {
			module = "requestAccessControl"
		}
		kind := "ACCESS_CONTROL"
		switch module {
		case "requestRateLimiting":
			kind = "REQUEST_RATE_LIMITING"
		case "requestProtection", "responseProtection":
			kind = "PROTECTION"
		}
		modules[module] = append(modules[module], map[string]any{"type": kind, "name": rule.Name, "actionName": rule.ActionName, "condition": rule.Condition, "conditionLanguage": "JMESPATH"})
	}
	body := map[string]any{"id": p.ID, "displayName": "policy", "compartmentId": p.Compartment, "lifecycleState": p.State, "timeCreated": "2026-01-01T00:00:00Z", "actions": actions, "freeformTags": map[string]string{}}
	names := make([]string, 0, len(modules))
	for name := range modules {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		module := map[string]any{"rules": modules[name]}
		if name == "requestAccessControl" || name == "responseAccessControl" {
			module["defaultActionName"] = "allow"
		}
		body[name] = module
	}
	return reply{status: http.StatusOK, header: map[string]string{"etag": "policy-etag"}, body: body}
}

func (s *Server) page(r *http.Request, total int) (int, int, string, bool) {
	query := r.URL.Query()
	limit := s.pageSize
	if raw := query.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 1000 {
			return 0, 0, "", false
		}
		if parsed < limit {
			limit = parsed
		}
	}
	offset := 0
	if raw := query.Get("page"); raw != "" {
		parsed, err := strconv.Atoi(strings.TrimPrefix(raw, "page-"))
		if err != nil || parsed < 0 || !strings.HasPrefix(raw, "page-") {
			return 0, 0, "", false
		}
		offset = parsed
	}
	end := min(offset+limit, total)
	next := ""
	if end < total {
		next = "page-" + strconv.Itoa(end)
	}
	return min(offset, total), end, next, true
}

func (s *Server) listPolicies(r *http.Request) reply {
	compartment := r.URL.Query().Get("compartmentId")
	if compartment == "" {
		return problem(http.StatusBadRequest, "MissingParameter")
	}
	all := []map[string]any{}
	for _, id := range s.order {
		if p := s.policies[id]; p.Compartment == compartment {
			all = append(all, map[string]any{"id": p.ID, "displayName": "policy", "compartmentId": p.Compartment, "lifecycleState": p.State})
		}
	}
	from, to, next, ok := s.page(r, len(all))
	if !ok {
		return problem(http.StatusBadRequest, "InvalidParameter")
	}
	out := reply{status: http.StatusOK, body: map[string]any{"items": all[from:to]}}
	if next != "" {
		out.header = map[string]string{"opc-next-page": next}
	}
	return out
}

func (s *Server) listFirewalls(r *http.Request) reply {
	compartment := r.URL.Query().Get("compartmentId")
	if compartment == "" {
		return problem(http.StatusBadRequest, "MissingParameter")
	}
	policy := r.URL.Query().Get("webAppFirewallPolicyId")
	all := []map[string]any{}
	for _, f := range s.firewalls {
		if f.compartment == compartment && (policy == "" || f.policy == policy) {
			all = append(all, map[string]any{"id": f.id, "displayName": "firewall", "compartmentId": f.compartment, "webAppFirewallPolicyId": f.policy, "lifecycleState": f.state, "backendType": "LOAD_BALANCER"})
		}
	}
	from, to, next, ok := s.page(r, len(all))
	if !ok {
		return problem(http.StatusBadRequest, "InvalidParameter")
	}
	out := reply{status: http.StatusOK, body: map[string]any{"items": all[from:to]}}
	if next != "" {
		out.header = map[string]string{"opc-next-page": next}
	}
	return out
}

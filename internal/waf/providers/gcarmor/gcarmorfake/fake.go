package gcarmorfake

import (
	"bytes"
	"crypto"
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
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	Project     = "wafvox-demo"
	Location    = "global"
	Group       = "wafvox-blocklist"
	Policy      = "shop-policy"
	Priority    = 1000
	Host        = "shop.example.com"
	Method      = "GET"
	Path        = "/search"
	IdentityRef = "agent://secret/gcp-demo"
	Audience    = "https://oauth2.googleapis.com/token"
	Scope       = "https://www.googleapis.com/auth/cloud-platform"
	GrantType   = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	Email       = "wafvox-agent@wafvox-demo.iam.gserviceaccount.com"
	KeyID       = "5f0c1d2e3a4b5c6d7e8f90112233445566778899"
)

var requestIDShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type Request struct {
	Method string
	Path   string
	Query  string
	Header http.Header
	Body   string
}

type Rule struct {
	Priority   int64
	Action     string
	Expression string
	Preview    bool
}

type Reference struct {
	FirewallPolicy string
	SecurityPolicy string
	RulePriority   int64
}

type Assertion struct {
	Algorithm string
	Type      string
	KeyID     string
	Issuer    string
	Scope     string
	Audience  string
	IssuedAt  int64
	Expires   int64
}

type Option func(*Server)

func WithPrefix(prefix string) Option {
	return func(s *Server) { s.prefix = strings.TrimRight(prefix, "/") }
}

func WithKey(key *rsa.PrivateKey) Option {
	return func(s *Server) { s.key = key }
}

type operation struct {
	name    string
	verb    string
	items   []string
	readyAt time.Time
	done    bool
	failure int
}

type Server struct {
	mu         sync.Mutex
	now        func() time.Time
	prefix     string
	key        *rsa.PrivateKey
	kind       string
	capacity   int
	purpose    []string
	items      []string
	tier       string
	policyType string
	rules      []Rule
	references []Reference
	pageSize   int
	tokens     map[string]time.Time
	lifetime   time.Duration
	revoked    bool
	denied     map[string]bool
	operations map[string]*operation
	byRequest  map[string]string
	sequence   int
	delay      time.Duration
	failStatus int
	failAfter  string
	failSkip   int
	failWrite  int
	failOp     int
	drop       bool
	conflict   bool
	writes     int
	tokenCalls int
	requests   []Request
	assertion  Assertion
}

func New(now func() time.Time, options ...Option) *Server {
	s := &Server{
		now:        now,
		kind:       "IPV4",
		capacity:   100,
		purpose:    []string{"CLOUD_ARMOR"},
		tier:       "CA_ENTERPRISE_PAYGO",
		policyType: "CLOUD_ARMOR",
		pageSize:   1,
		tokens:     map[string]time.Time{},
		lifetime:   3599 * time.Second,
		denied:     map[string]bool{},
		operations: map[string]*operation{},
		byRequest:  map[string]string{},
	}
	s.rules = []Rule{
		{Priority: Priority, Action: "deny(403)", Expression: Expression(Group, Host, Method, Path)},
		{Priority: 2147483647, Action: "allow"},
	}
	s.references = []Reference{{SecurityPolicy: PolicyURL(Policy), RulePriority: Priority}}
	for _, option := range options {
		option(s)
	}
	if s.key == nil {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		s.key = key
	}
	return s
}

func Expression(group, host, method, path string) string {
	return fmt.Sprintf("evaluateAddressGroup('%s', origin.ip) && request.headers['host'] == '%s' && request.method == '%s' && request.path == '%s'", group, host, method, path)
}

func PolicyURL(policy string) string {
	return "https://www.googleapis.com/compute/v1/projects/" + Project + "/global/securityPolicies/" + policy
}

func (s *Server) Settings() map[string]string {
	return map[string]string{
		"project":      Project,
		"location":     Location,
		"group_name":   Group,
		"policy":       Policy,
		"priority":     strconv.Itoa(Priority),
		"identity_ref": IdentityRef,
	}
}

func (s *Server) KeyJSON() []byte {
	der, err := x509.MarshalPKCS8PrivateKey(s.key)
	if err != nil {
		panic(err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	out, _ := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     Project,
		"private_key_id": KeyID,
		"private_key":    string(block),
		"client_email":   Email,
		"client_id":      "104857600000000000001",
		"auth_uri":       "https://accounts.google.com/o/oauth2/auth",
		"token_uri":      Audience,
	})
	return out
}

func (s *Server) Seed(items ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = append(s.items, items...)
}

func (s *Server) Items() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
	return append([]string(nil), s.items...)
}

func (s *Server) Writes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writes
}

func (s *Server) TokenCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokenCalls
}

func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

func (s *Server) LastAssertion() Assertion {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.assertion
}

func (s *Server) Tokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.tokens))
	for token := range s.tokens {
		out = append(out, token)
	}
	sort.Strings(out)
	return out
}

func (s *Server) SetType(kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kind = kind
}

func (s *Server) SetCapacity(capacity int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.capacity = capacity
}

func (s *Server) SetPurpose(purpose ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purpose = purpose
}

func (s *Server) SetTier(tier string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tier = tier
}

func (s *Server) SetPolicyType(kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policyType = kind
}

func (s *Server) SetRule(rule Rule) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rules {
		if s.rules[i].Priority == rule.Priority {
			s.rules[i] = rule
			return
		}
	}
	s.rules = append(s.rules, rule)
}

func (s *Server) RemoveRule(priority int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.rules[:0]
	for _, rule := range s.rules {
		if rule.Priority != priority {
			kept = append(kept, rule)
		}
	}
	s.rules = kept
}

func (s *Server) AddReference(reference Reference) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.references = append(s.references, reference)
}

func (s *Server) SetTokenLifetime(lifetime time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lifetime = lifetime
}

func (s *Server) Delay(delay time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delay = delay
}

func (s *Server) FailNext(status int, retryAfter string) {
	s.FailAfter(0, status, retryAfter)
}

func (s *Server) FailAfter(skip, status int, retryAfter string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failSkip, s.failStatus, s.failAfter = skip, status, retryAfter
}

func (s *Server) FailNextWrite(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failWrite = status
}

func (s *Server) FailNextOperation(code int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failOp = code
}

func (s *Server) DropNextWrite() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop = true
}

func (s *Server) ConflictNextWrite() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conflict = true
}

func (s *Server) Revoke() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = true
	s.tokens = map[string]time.Time{}
}

func (s *Server) Deny(permission string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.denied[permission] = true
}

func (s *Server) Restart() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
	s.tokens = map[string]time.Time{}
	s.operations = map[string]*operation{}
	s.byRequest = map[string]string{}
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	s.mu.Lock()
	defer s.mu.Unlock()
	path, ok := strings.CutPrefix(r.URL.Path, s.prefix)
	if !ok || !strings.HasPrefix(path, "/") {
		problem(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	s.requests = append(s.requests, Request{Method: r.Method, Path: path, Query: r.URL.RawQuery, Header: r.Header.Clone(), Body: string(body)})
	s.settle()
	if path == "/token" {
		s.token(w, r, body)
		return
	}
	if s.failStatus != 0 {
		if s.failSkip > 0 {
			s.failSkip--
		} else {
			status := s.failStatus
			s.failStatus = 0
			if s.failAfter != "" {
				w.Header().Set("Retry-After", s.failAfter)
			}
			problem(w, status, "UNAVAILABLE")
			return
		}
	}
	if !s.authorized(r) {
		problem(w, http.StatusUnauthorized, "UNAUTHENTICATED")
		return
	}
	group := "/v1/projects/" + Project + "/locations/" + Location + "/addressGroups/" + Group
	operations := "/v1/projects/" + Project + "/locations/" + Location + "/operations/"
	compute := "/compute/v1/projects/" + Project
	switch {
	case path == group && r.Method == http.MethodGet:
		s.readGroup(w, r)
	case path == group+":addItems" && r.Method == http.MethodPost:
		s.mutate(w, r, body, "add")
	case path == group+":removeItems" && r.Method == http.MethodPost:
		s.mutate(w, r, body, "remove")
	case path == group+":testIamPermissions" && r.Method == http.MethodPost:
		s.permissions(w, r, body)
	case path == group+":listReferences" && r.Method == http.MethodGet:
		s.listReferences(w, r)
	case strings.HasPrefix(path, operations) && r.Method == http.MethodGet:
		s.readOperation(w, r, strings.TrimPrefix(path, "/v1/"))
	case path == compute+"/global/securityPolicies/"+Policy && r.Method == http.MethodGet:
		s.readPolicy(w, r)
	case path == compute && r.Method == http.MethodGet:
		s.readProject(w, r)
	default:
		problem(w, http.StatusNotFound, "NOT_FOUND")
	}
}

func (s *Server) settle() {
	now := s.now()
	names := make([]string, 0, len(s.operations))
	for name := range s.operations {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		op := s.operations[name]
		if op.done || now.Before(op.readyAt) {
			continue
		}
		op.done = true
		if op.failure != 0 {
			continue
		}
		for _, item := range op.items {
			prefix, _ := parse(item)
			index := -1
			for i, existing := range s.items {
				if other, ok := parse(existing); ok && other == prefix {
					index = i
					break
				}
			}
			switch {
			case op.verb == "add" && index < 0:
				s.items = append(s.items, item)
			case op.verb == "remove" && index >= 0:
				s.items = append(s.items[:index], s.items[index+1:]...)
			}
		}
	}
}

func parse(item string) (netip.Prefix, bool) {
	if strings.Contains(item, "/") {
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			return netip.Prefix{}, false
		}
		return prefix.Masked(), true
	}
	addr, err := netip.ParseAddr(item)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

func (s *Server) authorized(r *http.Request) bool {
	value := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(value, "Bearer ")
	if !ok || s.revoked {
		return false
	}
	expiry, known := s.tokens[token]
	return known && s.now().Before(expiry)
}

func (s *Server) token(w http.ResponseWriter, r *http.Request, body []byte) {
	s.tokenCalls++
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Authorization") != "" {
		grant(w, http.StatusBadRequest, "invalid_request")
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil || len(form) != 2 || form.Get("grant_type") != GrantType {
		grant(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	assertion, ok := s.verify(form.Get("assertion"))
	if !ok || s.revoked {
		grant(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	s.assertion = assertion
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	token := "ya29." + hex.EncodeToString(raw)
	s.tokens[token] = s.now().Add(s.lifetime)
	send(w, http.StatusOK, map[string]any{"access_token": token, "expires_in": int(s.lifetime / time.Second), "token_type": "Bearer"})
}

func (s *Server) verify(token string) (Assertion, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Assertion{}, false
	}
	head, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	claims, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	signature, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return Assertion{}, false
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}
	var set struct {
		Iss   string `json:"iss"`
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
		Iat   int64  `json:"iat"`
		Exp   int64  `json:"exp"`
	}
	if strict(head, &header) != nil || strict(claims, &set) != nil {
		return Assertion{}, false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(&s.key.PublicKey, crypto.SHA256, sum[:], signature) != nil {
		return Assertion{}, false
	}
	now := s.now().Unix()
	if header.Alg != "RS256" || header.Typ != "JWT" || header.Kid != KeyID || set.Iss != Email || set.Scope != Scope || set.Aud != Audience {
		return Assertion{}, false
	}
	if set.Iat > now+60 || set.Exp <= now || set.Exp-set.Iat > 3600 || set.Exp <= set.Iat {
		return Assertion{}, false
	}
	return Assertion{Algorithm: header.Alg, Type: header.Typ, KeyID: header.Kid, Issuer: set.Iss, Scope: set.Scope, Audience: set.Aud, IssuedAt: set.Iat, Expires: set.Exp}, true
}

func strict(data []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if decoder.More() {
		return fmt.Errorf("surplus data")
	}
	return nil
}

func queryOnly(r *http.Request, allowed ...string) bool {
	for name := range r.URL.Query() {
		known := false
		for _, candidate := range allowed {
			known = known || candidate == name
		}
		if !known {
			return false
		}
	}
	return true
}

func (s *Server) readGroup(w http.ResponseWriter, r *http.Request) {
	if !queryOnly(r) {
		problem(w, http.StatusBadRequest, "INVALID_ARGUMENT")
		return
	}
	if s.denied["networksecurity.addressGroups.get"] {
		problem(w, http.StatusForbidden, "PERMISSION_DENIED")
		return
	}
	send(w, http.StatusOK, map[string]any{
		"name":        "projects/" + Project + "/locations/" + Location + "/addressGroups/" + Group,
		"description": "wafvox",
		"createTime":  "2026-12-01T10:00:00Z",
		"updateTime":  "2026-12-01T10:00:00.045123456Z",
		"type":        s.kind,
		"items":       append([]string{}, s.items...),
		"capacity":    s.capacity,
		"selfLink":    "https://networksecurity.googleapis.com/v1/projects/" + Project + "/locations/" + Location + "/addressGroups/" + Group,
		"purpose":     s.purpose,
	})
}

func (s *Server) mutate(w http.ResponseWriter, r *http.Request, body []byte, verb string) {
	var in struct {
		Items     []string `json:"items"`
		RequestID string   `json:"requestId"`
	}
	if !queryOnly(r) || r.Header.Get("Content-Type") != "application/json" || strict(body, &in) != nil || len(in.Items) == 0 {
		problem(w, http.StatusBadRequest, "INVALID_ARGUMENT")
		return
	}
	if !requestIDShape.MatchString(in.RequestID) || in.RequestID == "00000000-0000-0000-0000-000000000000" {
		problem(w, http.StatusBadRequest, "INVALID_ARGUMENT")
		return
	}
	for _, item := range in.Items {
		prefix, ok := parse(item)
		if !ok || prefix.Addr().Is4() != (s.kind == "IPV4") {
			problem(w, http.StatusBadRequest, "INVALID_ARGUMENT")
			return
		}
	}
	if s.denied["networksecurity.addressGroups.update"] {
		problem(w, http.StatusForbidden, "PERMISSION_DENIED")
		return
	}
	if s.failWrite != 0 {
		status := s.failWrite
		s.failWrite = 0
		problem(w, status, "FAILED_PRECONDITION")
		return
	}
	if s.conflict {
		s.conflict = false
		problem(w, http.StatusConflict, "ABORTED")
		return
	}
	key := verb + "|" + in.RequestID
	if name, seen := s.byRequest[key]; seen {
		s.reply(w, s.operations[name])
		return
	}
	if verb == "add" {
		fresh := 0
		for _, item := range in.Items {
			prefix, _ := parse(item)
			found := false
			for _, existing := range s.items {
				other, ok := parse(existing)
				found = found || ok && other == prefix
			}
			if !found {
				fresh++
			}
		}
		if len(s.items)+fresh > s.capacity {
			problem(w, http.StatusRequestEntityTooLarge, "RESOURCE_EXHAUSTED")
			return
		}
	}
	s.writes++
	s.sequence++
	op := &operation{
		name:    fmt.Sprintf("projects/%s/locations/%s/operations/operation-%d-%04d", Project, Location, s.now().UnixMilli(), s.sequence),
		verb:    verb,
		items:   append([]string(nil), in.Items...),
		readyAt: s.now().Add(s.delay),
		failure: s.failOp,
	}
	s.failOp = 0
	s.operations[op.name] = op
	s.byRequest[key] = op.name
	s.reply(w, op)
}

func (s *Server) reply(w http.ResponseWriter, op *operation) {
	if s.drop {
		s.drop = false
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			panic(http.ErrAbortHandler)
		}
		conn, _, err := hijacker.Hijack()
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		conn.Close()
		return
	}
	send(w, http.StatusOK, s.describe(op))
}

func (s *Server) describe(op *operation) map[string]any {
	out := map[string]any{
		"name":     op.name,
		"metadata": map[string]any{"@type": "type.googleapis.com/google.cloud.networksecurity.v1.OperationMetadata", "verb": "update", "apiVersion": "v1"},
		"done":     op.done,
	}
	switch {
	case op.done && op.failure != 0:
		out["error"] = map[string]any{"code": op.failure, "message": "operation failed", "details": []any{}}
	case op.done:
		out["response"] = map[string]any{"@type": "type.googleapis.com/google.cloud.networksecurity.v1.AddressGroup"}
	}
	return out
}

func (s *Server) readOperation(w http.ResponseWriter, r *http.Request, name string) {
	op, ok := s.operations[name]
	if !ok || !queryOnly(r) {
		problem(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	send(w, http.StatusOK, s.describe(op))
}

func (s *Server) permissions(w http.ResponseWriter, r *http.Request, body []byte) {
	var in struct {
		Permissions []string `json:"permissions"`
	}
	if !queryOnly(r) || r.Header.Get("Content-Type") != "application/json" || strict(body, &in) != nil || len(in.Permissions) == 0 {
		problem(w, http.StatusBadRequest, "INVALID_ARGUMENT")
		return
	}
	granted := []string{}
	for _, permission := range in.Permissions {
		if !strings.HasPrefix(permission, "networksecurity.addressGroups.") {
			problem(w, http.StatusBadRequest, "INVALID_ARGUMENT")
			return
		}
		if !s.denied[permission] {
			granted = append(granted, permission)
		}
	}
	send(w, http.StatusOK, map[string]any{"permissions": granted})
}

func (s *Server) listReferences(w http.ResponseWriter, r *http.Request) {
	if !queryOnly(r, "pageSize", "pageToken") {
		problem(w, http.StatusBadRequest, "INVALID_ARGUMENT")
		return
	}
	if s.denied["references"] {
		problem(w, http.StatusForbidden, "PERMISSION_DENIED")
		return
	}
	start := 0
	if token := r.URL.Query().Get("pageToken"); token != "" {
		offset, err := strconv.Atoi(strings.TrimPrefix(token, "ref-"))
		if err != nil || !strings.HasPrefix(token, "ref-") || offset <= 0 || offset >= len(s.references) {
			problem(w, http.StatusBadRequest, "INVALID_ARGUMENT")
			return
		}
		start = offset
	}
	size := s.pageSize
	if text := r.URL.Query().Get("pageSize"); text != "" {
		wanted, err := strconv.Atoi(text)
		if err != nil || wanted < 0 {
			problem(w, http.StatusBadRequest, "INVALID_ARGUMENT")
			return
		}
		if wanted > 0 && wanted < size {
			size = wanted
		}
	}
	end := min(start+size, len(s.references))
	list := []map[string]any{}
	for _, reference := range s.references[start:end] {
		entry := map[string]any{}
		if reference.FirewallPolicy != "" {
			entry["firewallPolicy"] = reference.FirewallPolicy
			entry["ruleType"] = "FIREWALL_POLICY"
		}
		if reference.SecurityPolicy != "" {
			entry["securityPolicy"] = reference.SecurityPolicy
		}
		entry["rulePriority"] = reference.RulePriority
		list = append(list, entry)
	}
	out := map[string]any{"addressGroupReferences": list}
	if end < len(s.references) {
		out["nextPageToken"] = "ref-" + strconv.Itoa(end)
	}
	send(w, http.StatusOK, out)
}

func (s *Server) readPolicy(w http.ResponseWriter, r *http.Request) {
	if !queryOnly(r, "fields") {
		problem(w, http.StatusBadRequest, "INVALID_ARGUMENT")
		return
	}
	if s.denied["compute.securityPolicies.get"] {
		problem(w, http.StatusForbidden, "PERMISSION_DENIED")
		return
	}
	rules := []map[string]any{}
	for _, rule := range s.rules {
		entry := map[string]any{"kind": "compute#securityPolicyRule", "priority": rule.Priority, "action": rule.Action, "preview": rule.Preview}
		if rule.Expression != "" {
			entry["match"] = map[string]any{"expr": map[string]any{"expression": rule.Expression}}
		} else {
			entry["match"] = map[string]any{"versionedExpr": "SRC_IPS_V1", "config": map[string]any{"srcIpRanges": []string{"*"}}}
		}
		rules = append(rules, entry)
	}
	send(w, http.StatusOK, map[string]any{"kind": "compute#securityPolicy", "name": Policy, "type": s.policyType, "rules": rules})
}

func (s *Server) readProject(w http.ResponseWriter, r *http.Request) {
	if !queryOnly(r, "fields") {
		problem(w, http.StatusBadRequest, "INVALID_ARGUMENT")
		return
	}
	if s.denied["compute.projects.get"] {
		problem(w, http.StatusForbidden, "PERMISSION_DENIED")
		return
	}
	out := map[string]any{"kind": "compute#project", "name": Project}
	if s.tier != "" {
		out["cloudArmorTier"] = s.tier
	}
	send(w, http.StatusOK, out)
}

func send(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func problem(w http.ResponseWriter, status int, state string) {
	send(w, status, map[string]any{"error": map[string]any{"code": status, "message": "request failed", "status": state}})
}

func grant(w http.ResponseWriter, status int, code string) {
	send(w, status, map[string]any{"error": code, "error_description": "Invalid grant"})
}

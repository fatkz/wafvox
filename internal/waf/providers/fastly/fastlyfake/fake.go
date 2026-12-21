package fastlyfake

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ServiceID     = "SU1Z0isxPaozGVKXdv0eY"
	ACLID         = "6tUXdegLTf5BCig0zGFrU3"
	ACLName       = "wafvox_blocklist"
	ConditionName = "wafvox block search"
	Token         = "example-fastly-token-0123456789abcdefghij"
	TokenRef      = "agent://secret/fastly-demo"
	Host          = "shop.example.com"
	Method        = "GET"
	Path          = "/search"
	ActiveVersion = 7
	DefaultQuota  = 1000
)

type Request struct {
	Method string
	Path   string
	Query  string
	Header http.Header
	Body   string
}

type Entry struct {
	ID      string
	IP      string
	Subnet  int
	Negated bool
	Comment string
	visible time.Time
}

type Condition struct {
	Name      string
	Statement string
	Type      string
}

type ResponseObject struct {
	Name             string
	Status           string
	RequestCondition string
	CacheCondition   string
}

type Option func(*Server)

func WithPrefix(prefix string) Option {
	return func(s *Server) { s.prefix = strings.TrimRight(prefix, "/") }
}

type Server struct {
	mu          sync.Mutex
	now         func() time.Time
	prefix      string
	entries     []Entry
	sequence    int
	active      int
	aclName     string
	aclPresent  bool
	conditions  []Condition
	responses   []ResponseObject
	snippets    []string
	vcls        []string
	mainVCL     bool
	quota       int
	scope       string
	services    []string
	revoked     bool
	delay       time.Duration
	failStatus  int
	failAfter   string
	failReset   time.Time
	failSkip    int
	drop        bool
	beforeWrite func(s *Server)
	writes      int
	requests    []Request
}

func New(now func() time.Time, options ...Option) *Server {
	s := &Server{
		now:        now,
		active:     ActiveVersion,
		aclName:    ACLName,
		aclPresent: true,
		quota:      DefaultQuota,
		scope:      "global",
		conditions: []Condition{{Name: ConditionName, Statement: Statement(ACLName, Host, Method, Path), Type: "REQUEST"}, {Name: "is-api", Statement: `req.url.path ~ "^/api/"`, Type: "REQUEST"}},
		responses:  []ResponseObject{{Name: "wafvox deny", Status: "403", RequestCondition: ConditionName}},
		snippets:   []string{`set req.http.X-Shop = "1";`},
	}
	for _, option := range options {
		option(s)
	}
	return s
}

func Statement(acl, host, method, path string) string {
	return fmt.Sprintf(`client.ip ~ %s && req.http.host == "%s" && req.method == "%s" && req.url.path == "%s"`, acl, host, method, path)
}

func (s *Server) Settings() map[string]string {
	return map[string]string{"service_id": ServiceID, "acl_id": ACLID, "condition_id": ConditionName, "token_ref": TokenRef}
}

func (s *Server) Seed(ip string, subnet int, negated bool, comment string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.insert(ip, subnet, negated, comment, time.Time{})
}

func (s *Server) insert(ip string, subnet int, negated bool, comment string, visible time.Time) string {
	s.sequence++
	id := fmt.Sprintf("ENT%019d", s.sequence)
	s.entries = append(s.entries, Entry{ID: id, IP: ip, Subnet: subnet, Negated: negated, Comment: comment, visible: visible})
	return id
}

func (s *Server) Entries() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Entry(nil), s.entries...)
}

func (s *Server) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.remove(id)
}

func (s *Server) remove(id string) bool {
	for i, entry := range s.entries {
		if entry.ID == id {
			s.entries = append(s.entries[:i], s.entries[i+1:]...)
			return true
		}
	}
	return false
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

func (s *Server) SetActiveVersion(version int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active = version
}

func (s *Server) SetACL(name string, present bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aclName, s.aclPresent = name, present
}

func (s *Server) SetCondition(condition Condition) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.conditions {
		if s.conditions[i].Name == condition.Name {
			s.conditions[i] = condition
			return
		}
	}
	s.conditions = append(s.conditions, condition)
}

func (s *Server) RemoveCondition(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.conditions[:0]
	for _, condition := range s.conditions {
		if condition.Name != name {
			kept = append(kept, condition)
		}
	}
	s.conditions = kept
}

func (s *Server) SetResponseObjects(objects ...ResponseObject) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.responses = objects
}

func (s *Server) AddSnippet(content string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snippets = append(s.snippets, content)
}

func (s *Server) AddVCL(main bool, content string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vcls = append(s.vcls, content)
	s.mainVCL = s.mainVCL || main
}

func (s *Server) SetTokenScope(scope string, services ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scope, s.services = scope, services
}

func (s *Server) SetQuota(quota int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.quota = quota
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
	s.failSkip, s.failStatus, s.failAfter, s.failReset = skip, status, retryAfter, time.Time{}
}

func (s *Server) LimitUntil(reset time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failSkip, s.failStatus, s.failAfter, s.failReset = 0, http.StatusTooManyRequests, "", reset
}

func (s *Server) DropNextWrite() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop = true
}

func (s *Server) BeforeNextWrite(change func(s *Server)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.beforeWrite = change
}

func (s *Server) SeedLocked(ip string, subnet int, negated bool, comment string) string {
	return s.insert(ip, subnet, negated, comment, time.Time{})
}

func (s *Server) DeleteLocked(id string) {
	s.remove(id)
}

func (s *Server) Revoke() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = true
}

func (s *Server) Restart() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failStatus, s.drop, s.beforeWrite = 0, false, nil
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
		fault(w, http.StatusNotFound, "Record not found")
		return
	}
	s.requests = append(s.requests, Request{Method: r.Method, Path: path, Query: r.URL.RawQuery, Header: r.Header.Clone(), Body: string(body)})
	if s.failStatus != 0 {
		if s.failSkip > 0 {
			s.failSkip--
		} else {
			status := s.failStatus
			s.failStatus = 0
			if s.failAfter != "" {
				w.Header().Set("Retry-After", s.failAfter)
			}
			if !s.failReset.IsZero() {
				w.Header().Set("Fastly-RateLimit-Remaining", "0")
				w.Header().Set("Fastly-RateLimit-Reset", strconv.FormatInt(s.failReset.Unix(), 10))
			}
			fault(w, status, "Too many requests")
			return
		}
	}
	if s.revoked || r.Header.Get("Fastly-Key") != Token {
		fault(w, http.StatusUnauthorized, "Provided credentials are missing or invalid")
		return
	}
	if path == "/tokens/self" && r.Method == http.MethodGet && r.URL.RawQuery == "" {
		services := append([]string{}, s.services...)
		send(w, http.StatusOK, map[string]any{"id": "5Yo3XXnrQpjc20u0ybrf2g", "name": "wafvox", "user_id": "4y5K5trZocEAQYkesWlk7M", "scope": s.scope, "services": services, "created_at": "2026-12-01T10:00:00Z", "last_used_at": "2026-12-18T09:00:00Z", "expires_at": nil, "ip": "192.0.2.10", "user_agent": "wafvox"})
		return
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) < 2 || parts[0] != "service" || parts[1] != ServiceID {
		fault(w, http.StatusNotFound, "Record not found")
		return
	}
	rest := parts[2:]
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet && r.URL.RawQuery == "":
		s.service(w)
	case len(rest) == 3 && rest[0] == "version" && r.Method == http.MethodGet && r.URL.RawQuery == "":
		s.versioned(w, rest[1], rest[2])
	case len(rest) == 3 && rest[0] == "acl" && rest[1] == ACLID && rest[2] == "entries" && r.Method == http.MethodGet:
		s.list(w, r)
	case len(rest) == 3 && rest[0] == "acl" && rest[1] == ACLID && rest[2] == "entry" && r.Method == http.MethodPost && r.URL.RawQuery == "":
		s.create(w, r, body)
	case len(rest) == 4 && rest[0] == "acl" && rest[1] == ACLID && rest[2] == "entry" && r.URL.RawQuery == "":
		s.single(w, r, rest[3])
	default:
		fault(w, http.StatusNotFound, "Record not found")
	}
}

func (s *Server) service(w http.ResponseWriter) {
	versions := []map[string]any{}
	for number := ActiveVersion - 2; number <= ActiveVersion+1; number++ {
		versions = append(versions, map[string]any{"number": number, "active": number == s.active, "locked": number <= ActiveVersion, "service_id": ServiceID, "staging": false, "testing": false, "deployed": false, "comment": ""})
	}
	send(w, http.StatusOK, map[string]any{"id": ServiceID, "name": "shop", "customer_id": "4mp6jxxJa2bDPCmgkk1cEP", "type": "vcl", "comment": "", "paused": false, "versions": versions})
}

func (s *Server) versioned(w http.ResponseWriter, number, kind string) {
	version, err := strconv.Atoi(number)
	if err != nil || version < ActiveVersion-2 || version > ActiveVersion+1 {
		fault(w, http.StatusNotFound, "Record not found")
		return
	}
	current := version == ActiveVersion
	list := []map[string]any{}
	base := func() map[string]any {
		return map[string]any{"service_id": ServiceID, "version": number, "created_at": "2026-12-01T10:00:00Z", "updated_at": "2026-12-01T10:00:00Z", "deleted_at": nil}
	}
	switch kind {
	case "acl":
		if current && s.aclPresent {
			entry := base()
			entry["id"], entry["name"] = ACLID, s.aclName
			list = append(list, entry)
		}
	case "condition":
		for _, condition := range s.conditions {
			if !current {
				continue
			}
			entry := base()
			entry["name"], entry["statement"], entry["type"], entry["priority"], entry["comment"] = condition.Name, condition.Statement, condition.Type, "10", ""
			list = append(list, entry)
		}
	case "response_object":
		for _, object := range s.responses {
			if !current {
				continue
			}
			entry := base()
			entry["name"], entry["status"], entry["response"], entry["content"], entry["content_type"] = object.Name, object.Status, "Forbidden", "", ""
			entry["request_condition"], entry["cache_condition"] = object.RequestCondition, object.CacheCondition
			list = append(list, entry)
		}
	case "snippet":
		for i, content := range s.snippets {
			if !current {
				continue
			}
			entry := base()
			entry["id"], entry["name"], entry["type"], entry["dynamic"], entry["priority"], entry["content"] = fmt.Sprintf("SNP%019d", i+1), fmt.Sprintf("snippet-%d", i+1), "recv", "0", "100", content
			list = append(list, entry)
		}
	case "vcl":
		for i, content := range s.vcls {
			if !current {
				continue
			}
			entry := base()
			entry["name"], entry["main"], entry["content"] = fmt.Sprintf("vcl-%d", i+1), s.mainVCL && i == 0, content
			list = append(list, entry)
		}
	default:
		fault(w, http.StatusNotFound, "Record not found")
		return
	}
	send(w, http.StatusOK, list)
}

func (s *Server) render(entry Entry) map[string]any {
	negated := "0"
	if entry.Negated {
		negated = "1"
	}
	out := map[string]any{"id": entry.ID, "acl_id": ACLID, "service_id": ServiceID, "ip": entry.IP, "negated": negated, "comment": entry.Comment, "created_at": "2026-12-18T09:00:00Z", "updated_at": "2026-12-18T09:00:00Z", "deleted_at": nil}
	if entry.Subnet >= 0 {
		out["subnet"] = entry.Subnet
	} else {
		out["subnet"] = nil
	}
	return out
}

func (s *Server) shown() []Entry {
	now := s.now()
	out := make([]Entry, 0, len(s.entries))
	for _, entry := range s.entries {
		if !entry.visible.After(now) {
			out = append(out, entry)
		}
	}
	return out
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	page, size := 1, 20
	for name, values := range query {
		if len(values) != 1 {
			fault(w, http.StatusBadRequest, "Bad request")
			return
		}
		value := values[0]
		number, err := strconv.Atoi(value)
		switch {
		case name == "page" && err == nil && number >= 1:
			page = number
		case name == "per_page" && err == nil && number >= 1 && number <= 1000:
			size = number
		case name == "sort" && (value == "created" || value == "ip"):
		case name == "direction" && (value == "ascend" || value == "descend"):
		default:
			fault(w, http.StatusBadRequest, "Bad request")
			return
		}
	}
	if query.Get("sort") == "ip" || query.Get("direction") == "descend" {
		fault(w, http.StatusNotImplemented, "Sort order not modelled")
		return
	}
	all := s.shown()
	from := min((page-1)*size, len(all))
	to := min(from+size, len(all))
	list := []map[string]any{}
	for _, entry := range all[from:to] {
		list = append(list, s.render(entry))
	}
	send(w, http.StatusOK, list)
}

func (s *Server) create(w http.ResponseWriter, r *http.Request, body []byte) {
	var in struct {
		IP      *string `json:"ip"`
		Subnet  *int    `json:"subnet"`
		Negated *int    `json:"negated"`
		Comment *string `json:"comment"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if r.Header.Get("Content-Type") != "application/json" || decoder.Decode(&in) != nil || decoder.More() || in.IP == nil {
		fault(w, http.StatusBadRequest, "Bad request")
		return
	}
	address, err := netip.ParseAddr(*in.IP)
	if err != nil || in.Negated != nil && *in.Negated != 0 && *in.Negated != 1 || in.Subnet != nil && (*in.Subnet < 0 || *in.Subnet > address.BitLen()) {
		fault(w, http.StatusBadRequest, "Bad request")
		return
	}
	if change := s.beforeWrite; change != nil {
		s.beforeWrite = nil
		change(s)
	}
	subnet := -1
	if in.Subnet != nil {
		subnet = *in.Subnet
	}
	for _, entry := range s.entries {
		if entry.IP == *in.IP && bits(entry) == bitsOf(address, subnet) {
			fault(w, http.StatusConflict, "Duplicate record")
			return
		}
	}
	if len(s.entries) >= s.quota {
		fault(w, http.StatusBadRequest, "Exceeding max ACL entries")
		return
	}
	comment := ""
	if in.Comment != nil {
		comment = *in.Comment
	}
	s.writes++
	s.insert(*in.IP, subnet, in.Negated != nil && *in.Negated == 1, comment, s.now().Add(s.delay))
	if s.delay == 0 {
		s.entries[len(s.entries)-1].visible = time.Time{}
	}
	if s.dropped(w) {
		return
	}
	w.Header().Set("Fastly-RateLimit-Remaining", "998")
	w.Header().Set("Fastly-RateLimit-Reset", strconv.FormatInt(s.now().Add(time.Hour).Unix(), 10))
	send(w, http.StatusOK, s.render(s.entries[len(s.entries)-1]))
}

func bits(entry Entry) int {
	address, err := netip.ParseAddr(entry.IP)
	if err != nil {
		return -1
	}
	return bitsOf(address, entry.Subnet)
}

func bitsOf(address netip.Addr, subnet int) int {
	if subnet < 0 {
		return address.BitLen()
	}
	return subnet
}

func (s *Server) dropped(w http.ResponseWriter) bool {
	if !s.drop {
		return false
	}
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
	return true
}

func (s *Server) single(w http.ResponseWriter, r *http.Request, id string) {
	switch r.Method {
	case http.MethodGet:
		for _, entry := range s.shown() {
			if entry.ID == id {
				send(w, http.StatusOK, s.render(entry))
				return
			}
		}
		fault(w, http.StatusNotFound, "Record not found")
	case http.MethodDelete:
		if r.ContentLength > 0 {
			fault(w, http.StatusBadRequest, "Bad request")
			return
		}
		if change := s.beforeWrite; change != nil {
			s.beforeWrite = nil
			change(s)
		}
		if !s.remove(id) {
			fault(w, http.StatusNotFound, "Record not found")
			return
		}
		s.writes++
		if s.dropped(w) {
			return
		}
		send(w, http.StatusOK, map[string]any{"status": "ok"})
	default:
		fault(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func send(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func fault(w http.ResponseWriter, status int, message string) {
	send(w, status, map[string]any{"msg": message, "detail": message + " (fastly fake)"})
}

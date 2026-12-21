package cloudflarefake

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	AccountID = "023e105f4ecef8ad9ca31a8372d0c353"
	ZoneID    = "abf9b32d38c5f572afde3336ec0ce302"
	ListID    = "2c0fc9fa937b11eaa1b71c4d701ab86e"
	RuleID    = "3a03d665bac047339bb530ecb439a90d"
	ListName  = "wafvox_block"
	Token     = "local-fake-token-" + "0123456789abcdef"
	Host      = "shop.example.com"
	Method    = "GET"
	Path      = "/search"
	Phase     = "http_request_firewall_custom"
)

type Item struct {
	ID      string
	IP      string
	Comment string
}

type Rule struct {
	ID          string
	Action      string
	Enabled     bool
	Expression  string
	Description string
}

type Call struct {
	Method string
	Path   string
	Query  string
	Header http.Header
	Body   string
}

type Option func(*Server)

func WithPrefix(prefix string) Option {
	return func(s *Server) {
		s.prefix = strings.TrimRight(prefix, "/")
	}
}

type entry struct {
	id       string
	prefix   netip.Prefix
	text     string
	comment  string
	created  time.Time
	modified time.Time
}

type operation struct {
	id       string
	apply    func() string
	left     int
	polls    int
	done     bool
	failure  string
	finished time.Time
}

type cursor struct {
	search string
	offset int
}

type failure struct {
	status  int
	retry   string
	message string
	write   bool
}

type Server struct {
	mu       sync.Mutex
	now      func() time.Time
	prefix   string
	revoked  bool
	owned    bool
	state    string
	denied   map[string]bool
	kind     string
	external int
	entries  []*entry
	rules    []Rule
	ops      map[string]*operation
	cursors  map[string]cursor
	serial   int
	quota    int
	pageCap  int
	delay    int
	fail     *failure
	opError  string
	drop     bool
	truncate int
	writes   int
	replaces int
	calls    []Call
	lists    []named
	zones    []named
}

var (
	hexID   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	listUse = regexp.MustCompile(`\$` + ListName + `($|[^A-Za-z0-9_.])`)
)

func New(now func() time.Time, options ...Option) *Server {
	s := &Server{
		now:     now,
		state:   "active",
		denied:  map[string]bool{},
		kind:    "ip",
		ops:     map[string]*operation{},
		cursors: map[string]cursor{},
	}
	for _, option := range options {
		option(s)
	}
	s.rules = []Rule{{ID: RuleID, Action: "block", Enabled: true, Expression: Expression(Host, Method, Path, ListName), Description: "wafvox"}}
	return s
}

func Expression(host, method, path, list string) string {
	return fmt.Sprintf(`(http.host eq %q and http.request.method eq %q and http.request.uri.path eq %q and ip.src in $%s)`, host, method, path, list)
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

func (s *Server) Seed(ip, comment string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	prefix, text, ok := parse(ip)
	if !ok {
		panic("fake server: seed address is invalid")
	}
	return s.put(prefix, text, comment)
}

func (s *Server) SeedRaw(text, comment string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	prefix, _, ok := parse(text)
	if !ok {
		panic("fake server: seed address is invalid")
	}
	return s.put(prefix, text, comment)
}

func (s *Server) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop1(id)
}

func (s *Server) Delay(polls int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delay = polls
}

func (s *Server) Release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delay = 0
	for _, op := range s.ops {
		s.complete(op)
	}
}

func (s *Server) FailNext(status int, retryAfter string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = &failure{status: status, retry: retryAfter, message: "fake error"}
}

func (s *Server) FailWrite(status int, retryAfter, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = &failure{status: status, retry: retryAfter, message: message, write: true}
}

func (s *Server) FailOperation(message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opError = message
}

func (s *Server) DropResponse() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop = true
}

func (s *Server) TruncatePage(nth int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.truncate = nth
}

func (s *Server) Revoke() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = true
}

func (s *Server) AccountOwnedToken(owned bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.owned = owned
}

func (s *Server) SetTokenStatus(status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = status
}

func (s *Server) Deny(area string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.denied[area] = true
}

func (s *Server) SetQuota(items int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.quota = items
}

func (s *Server) PageCap(items int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pageCap = items
}

func (s *Server) SetScope(host, method, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules = []Rule{{ID: RuleID, Action: "block", Enabled: true, Expression: Expression(host, method, path, ListName), Description: "wafvox"}}
}

func (s *Server) SetRules(rules ...Rule) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules = append([]Rule(nil), rules...)
}

func (s *Server) SetListKind(kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kind = kind
}

func (s *Server) ExternalReferences(count int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.external = count
}

func (s *Server) Restart() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ops = map[string]*operation{}
	s.cursors = map[string]cursor{}
	s.fail = nil
	s.drop = false
	s.truncate = 0
}

func (s *Server) Items() []Item {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Item, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, Item{ID: e.id, IP: e.text, Comment: e.comment})
	}
	return out
}

func (s *Server) Writes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writes
}

func (s *Server) Replaces() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.replaces
}

func (s *Server) Pending() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, op := range s.ops {
		if !op.done {
			count++
		}
	}
	return count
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

func parse(text string) (netip.Prefix, string, bool) {
	if prefix, err := netip.ParsePrefix(text); err == nil {
		low, high := 8, 32
		if prefix.Addr().Is6() {
			low, high = 12, 128
		}
		if prefix.Addr().Is4In6() || prefix.Bits() < low || prefix.Bits() > high || prefix != prefix.Masked() {
			return netip.Prefix{}, "", false
		}
		if prefix.IsSingleIP() {
			return prefix, prefix.Addr().String(), true
		}
		return prefix, prefix.String(), true
	}
	addr, err := netip.ParseAddr(text)
	if err != nil || addr.Zone() != "" || addr.Is4In6() {
		return netip.Prefix{}, "", false
	}
	return netip.PrefixFrom(addr, addr.BitLen()), addr.String(), true
}

func (s *Server) next() int {
	s.serial++
	return s.serial
}

func (s *Server) put(prefix netip.Prefix, text, comment string) string {
	at := s.now().UTC()
	for _, e := range s.entries {
		if e.prefix == prefix {
			e.comment = comment
			e.modified = at
			return e.id
		}
	}
	e := &entry{id: fmt.Sprintf("1%031x", s.next()), prefix: prefix, text: text, comment: comment, created: at, modified: at}
	s.entries = append(s.entries, e)
	sort.SliceStable(s.entries, func(i, j int) bool {
		a, b := s.entries[i].prefix, s.entries[j].prefix
		if order := a.Addr().Compare(b.Addr()); order != 0 {
			return order < 0
		}
		return a.Bits() < b.Bits()
	})
	return e.id
}

func (s *Server) drop1(id string) {
	kept := s.entries[:0]
	for _, e := range s.entries {
		if e.id != id {
			kept = append(kept, e)
		}
	}
	s.entries = kept
}

func (s *Server) busy() bool {
	for _, op := range s.ops {
		if !op.done {
			return true
		}
	}
	return false
}

func (s *Server) complete(op *operation) {
	if op.done {
		return
	}
	op.failure = op.apply()
	op.done = true
	op.left = 0
	op.finished = s.now().UTC()
}

func (s *Server) launch(apply func() string) *operation {
	if s.opError != "" {
		message := s.opError
		s.opError = ""
		apply = func() string { return message }
	}
	op := &operation{id: fmt.Sprintf("0b%030x", s.next()), apply: apply, left: s.delay}
	s.ops[op.id] = op
	s.writes++
	if op.left == 0 || s.drop {
		s.complete(op)
	}
	return op
}

func (s *Server) reply(w http.ResponseWriter, status int, result, info any) {
	payload := map[string]any{"success": true, "errors": []any{}, "messages": []any{}, "result": result}
	if info != nil {
		payload["result_info"] = info
	}
	raw, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func (s *Server) refuse(w http.ResponseWriter, status, code int, message string) {
	raw, _ := json.Marshal(map[string]any{
		"success":  false,
		"errors":   []any{map[string]any{"code": code, "message": message}},
		"messages": []any{},
		"result":   nil,
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func (s *Server) authorized(r *http.Request) bool {
	return !s.revoked && r.Header.Get("Authorization") == "Bearer "+Token
}

func jsonBody(r *http.Request) bool {
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && kind == "application/json"
}

func strict(raw []byte, out any) bool {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil {
		return false
	}
	var extra any
	return decoder.Decode(&extra) == io.EOF
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	path := r.URL.Path
	if s.prefix != "" {
		if rest, ok := strings.CutPrefix(path, s.prefix); ok {
			path = rest
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, Call{Method: r.Method, Path: path, Query: r.URL.RawQuery, Header: r.Header.Clone(), Body: string(body)})
	if f := s.fail; f != nil && (!f.write || r.Method == http.MethodPost || r.Method == http.MethodDelete) {
		s.fail = nil
		if f.retry != "" {
			w.Header().Set("Retry-After", f.retry)
		}
		s.refuse(w, f.status, 10000, f.message)
		return
	}
	if r.Method == http.MethodGet && (len(body) > 0 || r.Header.Get("Content-Type") != "") {
		s.refuse(w, http.StatusBadRequest, 10005, "GET request must not carry a body")
		return
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	verify := len(parts) == 3 && parts[0] == "user" && parts[1] == "tokens" && parts[2] == "verify"
	scoped := len(parts) == 4 && parts[0] == "accounts" && parts[2] == "tokens" && parts[3] == "verify"
	if verify || scoped {
		s.verify(w, r, parts, scoped)
		return
	}
	if !s.authorized(r) {
		s.refuse(w, http.StatusForbidden, 10000, "Authentication error")
		return
	}
	switch {
	case len(parts) == 6 && parts[0] == "accounts" && parts[1] == AccountID && parts[2] == "rules" && parts[3] == "lists" && parts[4] == "bulk_operations":
		s.status(w, r, parts[5])
	case len(parts) == 5 && parts[0] == "accounts" && parts[1] == AccountID && parts[2] == "rules" && parts[3] == "lists" && parts[4] == ListID:
		s.list(w, r)
	case len(parts) == 6 && parts[0] == "accounts" && parts[1] == AccountID && parts[2] == "rules" && parts[3] == "lists" && parts[4] == ListID && parts[5] == "items":
		s.items(w, r, body)
	case len(parts) == 6 && parts[0] == "zones" && parts[1] == ZoneID && parts[2] == "rulesets" && parts[3] == "phases" && parts[4] == Phase && parts[5] == "entrypoint":
		s.ruleset(w, r)
	case len(parts) == 1 && parts[0] == "accounts":
		s.accounts(w, r)
	case len(parts) == 1 && parts[0] == "zones":
		s.zoneList(w, r)
	case len(parts) == 4 && parts[0] == "accounts" && parts[1] == AccountID && parts[2] == "rules" && parts[3] == "lists":
		s.listIndex(w, r)
	default:
		s.refuse(w, http.StatusNotFound, 7003, "No route for the URI")
	}
}

func (s *Server) verify(w http.ResponseWriter, r *http.Request, parts []string, scoped bool) {
	if r.Method != http.MethodGet {
		s.refuse(w, http.StatusMethodNotAllowed, 7001, "Method not allowed")
		return
	}
	if !s.authorized(r) || scoped != s.owned || (scoped && parts[1] != AccountID) {
		s.refuse(w, http.StatusUnauthorized, 1000, "Invalid API Token")
		return
	}
	s.reply(w, http.StatusOK, map[string]any{"id": "ed17574386854bf78a67040be0a770b0", "status": s.state}, nil)
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.refuse(w, http.StatusMethodNotAllowed, 7001, "Method not allowed")
		return
	}
	if s.denied["lists"] {
		s.refuse(w, http.StatusForbidden, 10000, "Authentication error")
		return
	}
	references := s.external
	for _, rule := range s.rules {
		if listUse.MatchString(rule.Expression) {
			references++
		}
	}
	s.reply(w, http.StatusOK, map[string]any{
		"id":                      ListID,
		"name":                    ListName,
		"description":             "wafvox",
		"kind":                    s.kind,
		"num_items":               len(s.entries),
		"num_referencing_filters": references,
		"created_on":              "2026-01-01T08:00:00Z",
		"modified_on":             s.now().UTC().Format(time.RFC3339),
	}, nil)
}

func (s *Server) ruleset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.refuse(w, http.StatusMethodNotAllowed, 7001, "Method not allowed")
		return
	}
	if s.denied["rulesets"] {
		s.refuse(w, http.StatusForbidden, 10000, "Authentication error")
		return
	}
	rules := make([]any, 0, len(s.rules))
	for _, rule := range s.rules {
		out := map[string]any{
			"id":           rule.ID,
			"ref":          rule.ID,
			"version":      "1",
			"action":       rule.Action,
			"enabled":      rule.Enabled,
			"expression":   rule.Expression,
			"description":  rule.Description,
			"last_updated": "2026-01-01T08:00:00.000000Z",
		}
		if rule.Action == "skip" {
			out["action_parameters"] = map[string]any{"ruleset": "current"}
			out["logging"] = map[string]any{"enabled": true}
		}
		rules = append(rules, out)
	}
	s.reply(w, http.StatusOK, map[string]any{
		"id":           "2f2feab2026849078ba485f918791bdc",
		"name":         "default",
		"description":  "",
		"kind":         "zone",
		"phase":        Phase,
		"version":      "7",
		"last_updated": "2026-01-01T08:00:00.000000Z",
		"rules":        rules,
	}, nil)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		s.refuse(w, http.StatusMethodNotAllowed, 7001, "Method not allowed")
		return
	}
	if s.denied["lists"] {
		s.refuse(w, http.StatusForbidden, 10000, "Authentication error")
		return
	}
	op := s.ops[id]
	if op == nil {
		s.refuse(w, http.StatusNotFound, 10009, "bulk operation not found")
		return
	}
	if !op.done && op.left != 0 {
		state := "pending"
		if op.polls > 0 {
			state = "running"
		}
		op.polls++
		if op.left > 0 {
			op.left--
		}
		s.reply(w, http.StatusOK, map[string]any{"id": op.id, "status": state}, nil)
		return
	}
	s.complete(op)
	out := map[string]any{"id": op.id, "status": "completed", "completed": op.finished.Format(time.RFC3339)}
	if op.failure != "" {
		out["status"] = "failed"
		out["error"] = op.failure
	}
	s.reply(w, http.StatusOK, out, nil)
}

func (s *Server) items(w http.ResponseWriter, r *http.Request, body []byte) {
	if s.denied["lists"] {
		s.refuse(w, http.StatusForbidden, 10000, "Authentication error")
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.page(w, r)
	case http.MethodPost:
		s.create(w, r, body)
	case http.MethodDelete:
		s.remove(w, r, body)
	case http.MethodPut:
		s.replaces++
		s.refuse(w, http.StatusBadRequest, 10020, "replace-all refused by the local test server")
	default:
		s.refuse(w, http.StatusMethodNotAllowed, 7001, "Method not allowed")
	}
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	for key, values := range query {
		if (key != "search" && key != "cursor" && key != "per_page") || len(values) != 1 {
			s.refuse(w, http.StatusBadRequest, 10005, "invalid query")
			return
		}
	}
	size := 25
	if query.Has("per_page") {
		n, err := strconv.Atoi(query.Get("per_page"))
		if err != nil || n < 1 || n > 500 {
			s.refuse(w, http.StatusBadRequest, 10005, "invalid per_page")
			return
		}
		size = n
	}
	if s.pageCap > 0 && size > s.pageCap {
		size = s.pageCap
	}
	search := query.Get("search")
	offset := 0
	if query.Has("cursor") {
		at, ok := s.cursors[query.Get("cursor")]
		if !ok || at.search != search {
			s.refuse(w, http.StatusBadRequest, 10005, "invalid cursor")
			return
		}
		offset = at.offset
	}
	matched := make([]*entry, 0, len(s.entries))
	for _, e := range s.entries {
		if strings.HasPrefix(e.text, search) {
			matched = append(matched, e)
		}
	}
	if offset > len(matched) {
		offset = len(matched)
	}
	end := min(offset+size, len(matched))
	result := make([]any, 0, end-offset)
	for _, e := range matched[offset:end] {
		out := map[string]any{
			"id":          e.id,
			"ip":          e.text,
			"created_on":  e.created.Format(time.RFC3339),
			"modified_on": e.modified.Format(time.RFC3339),
		}
		if e.comment != "" {
			out["comment"] = e.comment
		}
		result = append(result, out)
	}
	cursors := map[string]any{}
	if offset > 0 {
		cursors["before"] = s.mark(search, max(offset-size, 0))
	}
	if end < len(matched) {
		cursors["after"] = s.mark(search, end)
	}
	raw, _ := json.Marshal(map[string]any{
		"success":     true,
		"errors":      []any{},
		"messages":    []any{},
		"result":      result,
		"result_info": map[string]any{"cursors": cursors},
	})
	w.Header().Set("Content-Type", "application/json")
	if s.truncate > 0 {
		s.truncate--
		if s.truncate == 0 {
			w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw[:len(raw)/2])
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			panic(http.ErrAbortHandler)
		}
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) mark(search string, offset int) string {
	token := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("cursor-%06d", s.next())))
	s.cursors[token] = cursor{search: search, offset: offset}
	return token
}

func (s *Server) create(w http.ResponseWriter, r *http.Request, body []byte) {
	var in []struct {
		IP      *string `json:"ip"`
		Comment *string `json:"comment"`
	}
	if !jsonBody(r) || !strict(body, &in) || len(in) == 0 {
		s.refuse(w, http.StatusBadRequest, 10005, "invalid request body")
		return
	}
	type fresh struct {
		prefix  netip.Prefix
		text    string
		comment string
	}
	batch := make([]fresh, 0, len(in))
	for _, one := range in {
		if one.IP == nil {
			s.refuse(w, http.StatusBadRequest, 10005, "ip is required")
			return
		}
		prefix, text, ok := parse(*one.IP)
		if !ok {
			s.refuse(w, http.StatusBadRequest, 10005, "invalid ip")
			return
		}
		comment := ""
		if one.Comment != nil {
			comment = *one.Comment
		}
		batch = append(batch, fresh{prefix: prefix, text: text, comment: comment})
	}
	if s.busy() {
		s.refuse(w, http.StatusTooManyRequests, 10031, "another bulk operation is still being processed")
		return
	}
	op := s.launch(func() string {
		added := 0
		for _, one := range batch {
			known := false
			for _, e := range s.entries {
				known = known || e.prefix == one.prefix
			}
			if !known {
				added++
			}
		}
		if s.quota > 0 && len(s.entries)+added > s.quota {
			return "exceeded the maximum number of items allowed across all lists"
		}
		for _, one := range batch {
			s.put(one.prefix, one.text, one.comment)
		}
		return ""
	})
	s.finish(w, http.StatusCreated, op)
}

func (s *Server) remove(w http.ResponseWriter, r *http.Request, body []byte) {
	var in struct {
		Items *[]struct {
			ID *string `json:"id"`
		} `json:"items"`
	}
	if !jsonBody(r) || !strict(body, &in) || in.Items == nil || len(*in.Items) == 0 {
		s.refuse(w, http.StatusBadRequest, 10005, "invalid request body")
		return
	}
	ids := make([]string, 0, len(*in.Items))
	for _, one := range *in.Items {
		if one.ID == nil || !hexID.MatchString(*one.ID) {
			s.refuse(w, http.StatusBadRequest, 10005, "invalid item id")
			return
		}
		ids = append(ids, *one.ID)
	}
	if s.busy() {
		s.refuse(w, http.StatusTooManyRequests, 10031, "another bulk operation is still being processed")
		return
	}
	op := s.launch(func() string {
		for _, id := range ids {
			s.drop1(id)
		}
		return ""
	})
	s.finish(w, http.StatusOK, op)
}

func (s *Server) finish(w http.ResponseWriter, status int, op *operation) {
	if s.drop {
		s.drop = false
		panic(http.ErrAbortHandler)
	}
	s.reply(w, status, map[string]any{"operation_id": op.id}, nil)
}

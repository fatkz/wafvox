package edgeonefake

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	Version       = "2022-09-01"
	maxBody       = 1 << 20
	defaultInline = 2000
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

type Entry struct {
	Value  string
	Expire time.Time
}

type Rule struct {
	ID        string
	Name      string
	Condition string
	Action    string
	BlockIP   bool
	Enabled   string
	RuleType  string
	Entity    string
	Host      string
}

type Reference struct {
	EntityType    string
	EntityID      string
	SubEntityType string
	SubEntityID   string
	SubEntityName string
}

type Request struct {
	Method string
	Path   string
	Action string
	Header http.Header
	Body   []byte
}

type group struct {
	name    string
	entries []Entry
}

type zone struct {
	groups map[int64]*group
	rules  []Rule
	extra  map[int64][]Reference
}

type Server struct {
	mu          sync.Mutex
	now         func() time.Time
	prefix      string
	keys        map[string]string
	revoked     map[string]bool
	zones       map[string]*zone
	requests    []Request
	writes      int
	inline      int
	quota       int
	failStatus  int
	failRetry   string
	failCode    string
	dropWrite   bool
	staleReads  int
	stale       map[string][]Entry
	pageLimit   int
	brokenPage  int
	brokenArmed bool
	shrinkTotal bool
}

func New(now func() time.Time, options ...Option) *Server {
	s := &Server{now: now, keys: map[string]string{}, revoked: map[string]bool{}, zones: map[string]*zone{}, inline: defaultInline, stale: map[string][]Entry{}}
	for _, option := range options {
		option(s)
	}
	return s
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

func (s *Server) AddCredential(secretID, secretKey string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[secretID] = secretKey
	delete(s.revoked, secretID)
}

func (s *Server) Revoke(secretID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked[secretID] = true
}

func (s *Server) zone(id string) *zone {
	z := s.zones[id]
	if z == nil {
		z = &zone{groups: map[int64]*group{}, extra: map[int64][]Reference{}}
		s.zones[id] = z
	}
	return z
}

func (s *Server) SeedGroup(zoneID string, groupID int64, name string, values ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := &group{name: name}
	for _, value := range values {
		g.entries = append(g.entries, Entry{Value: value})
	}
	s.zone(zoneID).groups[groupID] = g
}

func (s *Server) SeedEntry(zoneID string, groupID int64, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g := s.zone(zoneID).groups[groupID]; g != nil {
		g.entries = append(g.entries, Entry{Value: value})
	}
}

func (s *Server) DeleteEntry(zoneID string, groupID int64, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g := s.zone(zoneID).groups[groupID]; g != nil {
		g.entries = without(g.entries, value)
	}
}

func (s *Server) SetRule(zoneID string, rule Rule) {
	s.mu.Lock()
	defer s.mu.Unlock()
	z := s.zone(zoneID)
	for i := range z.rules {
		if z.rules[i].ID == rule.ID {
			z.rules[i] = rule
			return
		}
	}
	z.rules = append(z.rules, rule)
}

func (s *Server) RemoveRule(zoneID, ruleID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	z := s.zone(zoneID)
	kept := z.rules[:0]
	for _, rule := range z.rules {
		if rule.ID != ruleID {
			kept = append(kept, rule)
		}
	}
	z.rules = kept
}

func (s *Server) AddReference(zoneID string, groupID int64, reference Reference) {
	s.mu.Lock()
	defer s.mu.Unlock()
	z := s.zone(zoneID)
	z.extra[groupID] = append(z.extra[groupID], reference)
}

func (s *Server) FailNext(status int, retryAfter string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failStatus, s.failRetry = status, retryAfter
}

func (s *Server) FailNextCode(code string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failCode = code
}

func (s *Server) DropNextWrite() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropWrite = true
}

func (s *Server) SetQuota(entries int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.quota = entries
}

func (s *Server) SetInlineLimit(entries int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inline = entries
}

func (s *Server) SetPageLimit(entries int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pageLimit = entries
}

func (s *Server) DelayVisibility(reads int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.staleReads = reads
}

func (s *Server) BreakPage(offset int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.brokenPage, s.brokenArmed = offset, true
}

func (s *Server) ShrinkTotalWhilePaging() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shrinkTotal = true
}

func (s *Server) Entries(zoneID string, groupID int64) []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.zone(zoneID).groups[groupID]
	if g == nil {
		return nil
	}
	return append([]Entry(nil), s.live(g)...)
}

func (s *Server) Values(zoneID string, groupID int64) []string {
	entries := s.Entries(zoneID, groupID)
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		out = append(out, entry.Value)
	}
	return out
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

func (s *Server) ResetRequests() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = nil
}

func (s *Server) live(g *group) []Entry {
	now := s.now()
	kept := g.entries[:0]
	for _, entry := range g.entries {
		if entry.Expire.IsZero() || entry.Expire.After(now) {
			kept = append(kept, entry)
		}
	}
	g.entries = kept
	return kept
}

func without(entries []Entry, value string) []Entry {
	kept := entries[:0]
	for _, entry := range entries {
		if entry.Value != value {
			kept = append(kept, entry)
		}
	}
	return kept
}

type apiError struct {
	code    string
	message string
}

func fail(code, message string) *apiError {
	return &apiError{code: code, message: message}
}

func requestID() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if s.prefix != "" && strings.HasPrefix(path, s.prefix) {
		path = strings.TrimPrefix(path, s.prefix)
	}
	if path != "/" && path != "" {
		http.NotFound(w, r)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		http.Error(w, "body", http.StatusRequestEntityTooLarge)
		return
	}
	action := r.Header.Get("X-TC-Action")
	s.mu.Lock()
	s.requests = append(s.requests, Request{Method: r.Method, Path: r.URL.RequestURI(), Action: action, Header: r.Header.Clone(), Body: body})
	s.requests[len(s.requests)-1].Header.Set("Host", r.Host)
	if s.failStatus != 0 {
		status, retry := s.failStatus, s.failRetry
		s.failStatus, s.failRetry = 0, ""
		s.mu.Unlock()
		if retry != "" {
			w.Header().Set("Retry-After", retry)
		}
		w.WriteHeader(status)
		return
	}
	result, drop, failure := s.dispatch(r, action, body)
	s.mu.Unlock()
	if drop {
		if hijacker, ok := w.(http.Hijacker); ok {
			if conn, _, err := hijacker.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
		panic(http.ErrAbortHandler)
	}
	id := requestID()
	w.Header().Set("Content-Type", "application/json")
	if failure != nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"Error": map[string]string{"Code": failure.code, "Message": failure.message}, "RequestId": id}})
		return
	}
	result["RequestId"] = id
	_ = json.NewEncoder(w).Encode(map[string]any{"Response": result})
}

func (s *Server) dispatch(r *http.Request, action string, body []byte) (map[string]any, bool, *apiError) {
	if r.Method != http.MethodPost {
		return nil, false, fail("UnsupportedProtocol", "only POST")
	}
	if failure := s.authenticate(r, body); failure != nil {
		return nil, false, failure
	}
	if r.Header.Get("X-TC-Version") != Version {
		return nil, false, fail("NoSuchVersion", "version")
	}
	if s.failCode != "" {
		code := s.failCode
		s.failCode = ""
		return nil, false, fail(code, "injected")
	}
	switch action {
	case "DescribeSecurityIPGroup":
		return s.describeGroups(body)
	case "DescribeSecurityIPGroupContent":
		return s.describeContent(body)
	case "DescribeIPGroupReferences":
		return s.describeReferences(body)
	case "DescribeSecurityPolicy":
		return s.describePolicy(body)
	case "ModifySecurityIPGroup":
		return s.modify(body)
	}
	return nil, false, fail("InvalidAction", "action")
}

func sign(key []byte, message string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(message))
	return mac.Sum(nil)
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *Server) authenticate(r *http.Request, body []byte) *apiError {
	const scheme = "TC3-HMAC-SHA256 "
	authorization := r.Header.Get("Authorization")
	if !strings.HasPrefix(authorization, scheme) {
		return fail("AuthFailure.InvalidAuthorization", "scheme")
	}
	fields := map[string]string{}
	for part := range strings.SplitSeq(authorization[len(scheme):], ",") {
		name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return fail("AuthFailure.InvalidAuthorization", "field")
		}
		fields[name] = value
	}
	credential := strings.Split(fields["Credential"], "/")
	if len(credential) != 4 || credential[2] != "teo" || credential[3] != "tc3_request" || len(fields) != 3 {
		return fail("AuthFailure.InvalidAuthorization", "credential")
	}
	stamp, err := strconv.ParseInt(r.Header.Get("X-TC-Timestamp"), 10, 64)
	if err != nil {
		return fail("MissingParameter", "timestamp")
	}
	skew := s.now().Unix() - stamp
	if skew > 300 || skew < -300 {
		return fail("AuthFailure.SignatureExpire", "timestamp")
	}
	date := time.Unix(stamp, 0).UTC().Format("2006-01-02")
	if credential[1] != date {
		return fail("AuthFailure.SignatureFailure", "date")
	}
	secret, known := s.keys[credential[0]]
	if !known || s.revoked[credential[0]] {
		return fail("AuthFailure.SecretIdNotFound", "secret id")
	}
	names := strings.Split(fields["SignedHeaders"], ";")
	if !sort.StringsAreSorted(names) {
		return fail("AuthFailure.SignatureFailure", "header order")
	}
	seen := map[string]bool{}
	var headers strings.Builder
	for _, name := range names {
		value := r.Header.Get(name)
		if name == "host" {
			value = r.Host
		}
		if value == "" || name != strings.ToLower(name) {
			return fail("AuthFailure.SignatureFailure", "signed header")
		}
		seen[name] = true
		headers.WriteString(name + ":" + strings.ToLower(strings.TrimSpace(value)) + "\n")
	}
	if !seen["content-type"] || !seen["host"] {
		return fail("AuthFailure.SignatureFailure", "required headers")
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return fail("InvalidRequest", "content type")
	}
	canonical := "POST\n/\n\n" + headers.String() + "\n" + fields["SignedHeaders"] + "\n" + digest(body)
	scope := date + "/teo/tc3_request"
	toSign := "TC3-HMAC-SHA256\n" + strconv.FormatInt(stamp, 10) + "\n" + scope + "\n" + digest([]byte(canonical))
	key := sign(sign(sign([]byte("TC3"+secret), date), "teo"), "tc3_request")
	expected := hex.EncodeToString(sign(key, toSign))
	if !hmac.Equal([]byte(expected), []byte(fields["Signature"])) {
		return fail("AuthFailure.SignatureFailure", "signature")
	}
	return nil
}

func strict(body []byte, into any) *apiError {
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return fail("UnknownParameter", "body")
	}
	return nil
}

func (s *Server) view(zoneID string, id int64, g *group) []Entry {
	key := zoneID + "/" + strconv.FormatInt(id, 10)
	if stale, ok := s.stale[key]; ok {
		return stale
	}
	return s.live(g)
}

func (s *Server) describeGroups(body []byte) (map[string]any, bool, *apiError) {
	var request struct {
		ZoneID   *string `json:"ZoneId"`
		GroupIDs []int64 `json:"GroupIds"`
	}
	if failure := strict(body, &request); failure != nil {
		return nil, false, failure
	}
	if request.ZoneID == nil {
		return nil, false, fail("MissingParameter", "ZoneId")
	}
	z := s.zones[*request.ZoneID]
	if z == nil {
		return nil, false, fail("ResourceNotFound", "zone")
	}
	ids := request.GroupIDs
	if len(ids) == 0 {
		for id := range z.groups {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	}
	groups := []map[string]any{}
	for _, id := range ids {
		g := z.groups[id]
		if g == nil {
			continue
		}
		entries := s.view(*request.ZoneID, id, g)
		content := []string{}
		expiry := map[string][]string{}
		for i, entry := range entries {
			if i < s.inline {
				content = append(content, entry.Value)
			}
			if !entry.Expire.IsZero() {
				stamp := entry.Expire.UTC().Format(time.RFC3339)
				expiry[stamp] = append(expiry[stamp], entry.Value)
			}
		}
		stamps := make([]string, 0, len(expiry))
		for stamp := range expiry {
			stamps = append(stamps, stamp)
		}
		sort.Strings(stamps)
		info := []map[string]any{}
		for _, stamp := range stamps {
			info = append(info, map[string]any{"ExpireTime": stamp, "IPList": expiry[stamp]})
		}
		groups = append(groups, map[string]any{"GroupId": id, "Name": g.name, "IPTotalCount": len(entries), "Content": content, "IPExpireInfo": info})
	}
	if s.staleReads > 0 && len(s.stale) > 0 {
		s.staleReads--
		if s.staleReads == 0 {
			s.stale = map[string][]Entry{}
		}
	}
	return map[string]any{"IPGroups": groups}, false, nil
}

func (s *Server) describeContent(body []byte) (map[string]any, bool, *apiError) {
	var request struct {
		ZoneID  *string `json:"ZoneId"`
		GroupID *int64  `json:"GroupId"`
		Limit   *int    `json:"Limit"`
		Offset  *int    `json:"Offset"`
	}
	if failure := strict(body, &request); failure != nil {
		return nil, false, failure
	}
	if request.ZoneID == nil || request.GroupID == nil {
		return nil, false, fail("MissingParameter", "ZoneId/GroupId")
	}
	z := s.zones[*request.ZoneID]
	if z == nil || z.groups[*request.GroupID] == nil {
		return nil, false, fail("ResourceNotFound", "group")
	}
	limit, offset := 2000, 0
	if request.Limit != nil {
		limit = *request.Limit
	}
	if request.Offset != nil {
		offset = *request.Offset
	}
	if limit < 1 || limit > 100000 || offset < 0 {
		return nil, false, fail("InvalidParameterValue", "paging")
	}
	if s.pageLimit > 0 && limit > s.pageLimit {
		limit = s.pageLimit
	}
	entries := s.view(*request.ZoneID, *request.GroupID, z.groups[*request.GroupID])
	total := len(entries)
	list := []string{}
	if !(s.brokenArmed && offset == s.brokenPage) {
		for i := offset; i < total && i < offset+limit; i++ {
			list = append(list, entries[i].Value)
		}
	}
	if s.shrinkTotal && offset > 0 {
		total--
	}
	return map[string]any{"IPTotalCount": total, "IPList": list}, false, nil
}

func referenced(condition, zoneID string, id int64) bool {
	return strings.Contains(condition, "security.ip_group['"+strconv.FormatInt(id, 10)+"'@'"+zoneID+"']")
}

func (s *Server) describeReferences(body []byte) (map[string]any, bool, *apiError) {
	var request struct {
		ZoneID  *string `json:"ZoneId"`
		GroupID *int64  `json:"GroupId"`
		Limit   *int    `json:"Limit"`
		Offset  *int    `json:"Offset"`
	}
	if failure := strict(body, &request); failure != nil {
		return nil, false, failure
	}
	if request.ZoneID == nil || request.GroupID == nil {
		return nil, false, fail("MissingParameter", "ZoneId/GroupId")
	}
	z := s.zones[*request.ZoneID]
	if z == nil || z.groups[*request.GroupID] == nil {
		return nil, false, fail("ResourceNotFound", "group")
	}
	limit, offset := 20, 0
	if request.Limit != nil {
		limit = *request.Limit
	}
	if request.Offset != nil {
		offset = *request.Offset
	}
	if limit < 1 || limit > 200 || offset < 0 {
		return nil, false, fail("InvalidParameterValue", "paging")
	}
	all := []map[string]any{}
	for _, rule := range z.rules {
		if !referenced(rule.Condition, *request.ZoneID, *request.GroupID) {
			continue
		}
		entityType, entityID := "WebSec.ZonePolicy", *request.ZoneID
		if rule.Entity == "Host" {
			entityType, entityID = "WebSec.HostPolicy", rule.Host
		}
		all = append(all, map[string]any{"ZoneId": *request.ZoneID, "EntityType": entityType, "EntityId": entityID, "EntityName": "", "SubEntityType": "WebSec." + rule.RuleType, "SubEntityId": rule.ID, "SubEntityName": rule.Name})
	}
	for _, reference := range z.extra[*request.GroupID] {
		all = append(all, map[string]any{"ZoneId": *request.ZoneID, "EntityType": reference.EntityType, "EntityId": reference.EntityID, "EntityName": "", "SubEntityType": reference.SubEntityType, "SubEntityId": reference.SubEntityID, "SubEntityName": reference.SubEntityName})
	}
	page := []map[string]any{}
	for i := offset; i < len(all) && i < offset+limit; i++ {
		page = append(page, all[i])
	}
	return map[string]any{"References": page, "TotalCount": len(all)}, false, nil
}

func (s *Server) describePolicy(body []byte) (map[string]any, bool, *apiError) {
	var request struct {
		ZoneID     *string `json:"ZoneId"`
		Entity     string  `json:"Entity"`
		Host       string  `json:"Host"`
		TemplateID string  `json:"TemplateId"`
	}
	if failure := strict(body, &request); failure != nil {
		return nil, false, failure
	}
	if request.ZoneID == nil {
		return nil, false, fail("MissingParameter", "ZoneId")
	}
	z := s.zones[*request.ZoneID]
	if z == nil {
		return nil, false, fail("ResourceNotFound", "zone")
	}
	entity := request.Entity
	if entity == "" {
		entity = "ZoneDefaultPolicy"
	}
	if entity != "ZoneDefaultPolicy" && entity != "Host" {
		return nil, false, fail("InvalidParameterValue", "Entity")
	}
	if entity == "Host" && request.Host == "" {
		return nil, false, fail("MissingParameter", "Host")
	}
	rules := []map[string]any{}
	for _, rule := range z.rules {
		ruleEntity := rule.Entity
		if ruleEntity == "" {
			ruleEntity = "ZoneDefaultPolicy"
		}
		if ruleEntity != entity || (entity == "Host" && rule.Host != request.Host) {
			continue
		}
		action := map[string]any{"Name": rule.Action}
		if rule.BlockIP {
			action["DenyActionParameters"] = map[string]any{"BlockIp": "on", "BlockIpDuration": "120s"}
		}
		rules = append(rules, map[string]any{"Id": rule.ID, "Name": rule.Name, "Condition": rule.Condition, "Action": action, "Enabled": rule.Enabled, "RuleType": rule.RuleType, "Priority": 50})
	}
	return map[string]any{"SecurityPolicy": map[string]any{"CustomRules": map[string]any{"Rules": rules}, "ManagedRules": map[string]any{"Enabled": "on"}}}, false, nil
}

func canonical(value string) (string, bool) {
	if addr, err := netip.ParseAddr(value); err == nil {
		return addr.String(), true
	}
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Masked().String(), true
	}
	return "", false
}

func (s *Server) modify(body []byte) (map[string]any, bool, *apiError) {
	var request struct {
		ZoneID  *string `json:"ZoneId"`
		Mode    *string `json:"Mode"`
		IPGroup *struct {
			GroupID      *int64   `json:"GroupId"`
			Name         *string  `json:"Name"`
			Content      []string `json:"Content"`
			IPExpireInfo []struct {
				ExpireTime string   `json:"ExpireTime"`
				IPList     []string `json:"IPList"`
			} `json:"IPExpireInfo"`
		} `json:"IPGroup"`
	}
	if failure := strict(body, &request); failure != nil {
		return nil, false, failure
	}
	if request.ZoneID == nil || request.Mode == nil || request.IPGroup == nil || request.IPGroup.GroupID == nil || request.IPGroup.Name == nil || request.IPGroup.Content == nil {
		return nil, false, fail("MissingParameter", "IPGroup")
	}
	z := s.zones[*request.ZoneID]
	if z == nil || z.groups[*request.IPGroup.GroupID] == nil {
		return nil, false, fail("ResourceNotFound", "group")
	}
	g := z.groups[*request.IPGroup.GroupID]
	key := *request.ZoneID + "/" + strconv.FormatInt(*request.IPGroup.GroupID, 10)
	before := append([]Entry(nil), s.live(g)...)
	for _, value := range request.IPGroup.Content {
		if _, ok := canonical(value); !ok {
			return nil, false, fail("InvalidParameter.Security", "content")
		}
	}
	next := append([]Entry(nil), before...)
	index := func(value string) int {
		for i := range next {
			if next[i].Value == value {
				return i
			}
		}
		return -1
	}
	switch *request.Mode {
	case "append":
		if *request.IPGroup.Name != g.name {
			return nil, false, fail("InvalidParameter.Security", "name")
		}
		for _, value := range request.IPGroup.Content {
			if index(value) < 0 {
				next = append(next, Entry{Value: value})
			}
		}
		for _, info := range request.IPGroup.IPExpireInfo {
			at, err := time.Parse(time.RFC3339, info.ExpireTime)
			if err != nil || !at.After(s.now()) {
				return nil, false, fail("InvalidParameter.Security", "expire time")
			}
			for _, value := range info.IPList {
				i := index(value)
				if i < 0 {
					return nil, false, fail("InvalidParameter.Security", "expire target")
				}
				next[i].Expire = at
			}
		}
	case "remove":
		for _, value := range request.IPGroup.Content {
			if i := index(value); i >= 0 {
				next = append(next[:i], next[i+1:]...)
			}
		}
		for _, info := range request.IPGroup.IPExpireInfo {
			for _, value := range info.IPList {
				if i := index(value); i >= 0 {
					next[i].Expire = time.Time{}
				}
			}
		}
	case "update":
		g.name = *request.IPGroup.Name
		next = next[:0]
		for _, value := range request.IPGroup.Content {
			next = append(next, Entry{Value: value})
		}
	default:
		return nil, false, fail("InvalidParameterValue", "Mode")
	}
	if s.quota > 0 && len(next) > s.quota && len(next) > len(before) {
		return nil, false, fail("LimitExceeded", "quota")
	}
	g.entries = next
	s.writes++
	if s.staleReads > 0 {
		s.stale[key] = before
	}
	if s.dropWrite {
		s.dropWrite = false
		return nil, true, nil
	}
	return map[string]any{}, false, nil
}

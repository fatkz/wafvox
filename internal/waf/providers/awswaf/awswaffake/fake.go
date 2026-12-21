package awswaffake

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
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
	Region       = "eu-central-1"
	AccountID    = "123456789012"
	AccessKeyID  = "AKIA" + "LOCALFAKE0000001"
	SecretKey    = "local/fake+secret/key00000000000000000001"
	SessionToken = "local-fake-session-" + "token-0001"
	IPSetName    = "wafvox-block"
	IPSetID      = "0a1b2c3d-1111-4aaa-8bbb-000000000001"
	WebACLName   = "shop-acl"
	WebACLID     = "0a1b2c3d-2222-4aaa-8bbb-000000000002"
	RuleName     = "wafvox-search-block"
	Host         = "shop.example.com"
	Method       = "GET"
	Path         = "/search"
	Target       = "AWSWAF_20190729."
	ContentType  = "application/x-amz-json-1.1"
)

type Call struct {
	Operation string
	Path      string
	Header    http.Header
	Body      string
}

type Option func(*Server)

func WithPrefix(prefix string) Option {
	return func(s *Server) {
		s.prefix = strings.TrimRight(prefix, "/")
	}
}

func WithRegion(region string) Option {
	return func(s *Server) {
		s.region = region
	}
}

func WithScope(scope string) Option {
	return func(s *Server) {
		s.scope = scope
	}
}

func WithFamily(version string) Option {
	return func(s *Server) {
		s.family = version
	}
}

func WithSessionToken() Option {
	return func(s *Server) {
		s.session = true
	}
}

type failure struct {
	status int
	kind   string
	retry  string
}

type Server struct {
	mu          sync.Mutex
	now         func() time.Time
	prefix      string
	region      string
	scope       string
	family      string
	session     bool
	revoked     bool
	denied      map[string]bool
	addresses   []string
	description string
	lock        string
	serial      int
	quota       int
	rules       []map[string]any
	fail        *failure
	drop        bool
	truncate    int
	lag         int
	stale       int
	snapshot    []string
	race        bool
	raceAddress string
	updates     int
	calls       []Call
	sets        []Listed
	acls        []Listed
}

func New(now func() time.Time, options ...Option) *Server {
	s := &Server{
		now:         now,
		region:      Region,
		scope:       "REGIONAL",
		family:      "IPV4",
		denied:      map[string]bool{},
		addresses:   []string{},
		description: "set managed by wafvox",
		quota:       10000,
	}
	for _, option := range options {
		option(s)
	}
	s.lock = s.token()
	s.rules = []map[string]any{Managed(), ScopedRule(RuleName, s.arn("ipset", IPSetName, IPSetID), Host, Method, Path)}
	return s
}

func Match(field, value string) map[string]any {
	target := map[string]any{}
	transform := "NONE"
	switch field {
	case "host":
		target["SingleHeader"] = map[string]any{"Name": "host"}
		transform = "LOWERCASE"
	case "method":
		target["Method"] = map[string]any{}
	case "path":
		target["UriPath"] = map[string]any{}
	default:
		panic("fake server: unknown field")
	}
	return map[string]any{"ByteMatchStatement": map[string]any{
		"SearchString":         base64.StdEncoding.EncodeToString([]byte(value)),
		"FieldToMatch":         target,
		"TextTransformations":  []any{map[string]any{"Priority": 0, "Type": transform}},
		"PositionalConstraint": "EXACTLY",
	}}
}

func Reference(arn string) map[string]any {
	return map[string]any{"IPSetReferenceStatement": map[string]any{"ARN": arn}}
}

func And(statements ...map[string]any) map[string]any {
	list := make([]any, 0, len(statements))
	for _, statement := range statements {
		list = append(list, statement)
	}
	return map[string]any{"AndStatement": map[string]any{"Statements": list}}
}

func NewRule(name string, priority int, action string, statement map[string]any) map[string]any {
	return map[string]any{
		"Name":      name,
		"Priority":  priority,
		"Statement": statement,
		"Action":    map[string]any{action: map[string]any{}},
		"VisibilityConfig": map[string]any{
			"SampledRequestsEnabled":   true,
			"CloudWatchMetricsEnabled": true,
			"MetricName":               name,
		},
	}
}

func ScopedRule(name, arn, host, method, path string) map[string]any {
	return NewRule(name, 10, "Block", And(Reference(arn), Match("host", host), Match("method", method), Match("path", path)))
}

func Managed() map[string]any {
	return map[string]any{
		"Name":           "AWS-AWSManagedRulesCommonRuleSet",
		"Priority":       0,
		"Statement":      map[string]any{"ManagedRuleGroupStatement": map[string]any{"VendorName": "AWS", "Name": "AWSManagedRulesCommonRuleSet"}},
		"OverrideAction": map[string]any{"None": map[string]any{}},
		"VisibilityConfig": map[string]any{
			"SampledRequestsEnabled":   true,
			"CloudWatchMetricsEnabled": true,
			"MetricName":               "common",
		},
	}
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

func (s *Server) ARN() string {
	return s.arn("ipset", IPSetName, IPSetID)
}

func (s *Server) WebACLARN() string {
	return s.arn("webacl", WebACLName, WebACLID)
}

func (s *Server) Seed(addresses ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addresses = append(s.addresses, addresses...)
	s.lock = s.token()
}

func (s *Server) SetDescription(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.description = text
}

func (s *Server) FailNext(status int, kind, retryAfter string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = &failure{status: status, kind: kind, retry: retryAfter}
}

func (s *Server) DropResponse() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop = true
}

func (s *Server) Truncate(nth int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.truncate = nth
}

func (s *Server) LockToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lock
}

func (s *Server) ConcurrentChange(address string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.race = true
	s.raceAddress = address
}

func (s *Server) DelayVisibility(reads int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lag = reads
}

func (s *Server) Revoke() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = true
}

func (s *Server) Deny(operation string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.denied[operation] = true
}

func (s *Server) SetQuota(addresses int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.quota = addresses
}

func (s *Server) SetScope(host, method, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules = []map[string]any{Managed(), ScopedRule(RuleName, s.arn("ipset", IPSetName, IPSetID), host, method, path)}
}

func (s *Server) SetRules(rules ...map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules = append([]map[string]any(nil), rules...)
}

func (s *Server) Addresses() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.addresses...)
}

func (s *Server) Description() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.description
}

func (s *Server) Updates() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.updates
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

func (s *Server) token() string {
	s.serial++
	return fmt.Sprintf("00000000-0000-4000-8000-%012x", s.serial)
}

func (s *Server) arn(kind, name, id string) string {
	area := "regional"
	if s.scope == "CLOUDFRONT" {
		area = "global"
	}
	return "arn:aws:wafv2:" + s.region + ":" + AccountID + ":" + area + "/" + kind + "/" + name + "/" + id
}

func (s *Server) fault(w http.ResponseWriter, status int, kind string) {
	raw, _ := json.Marshal(map[string]any{"__type": kind, "message": "the local test server rejected the request"})
	w.Header().Set("Content-Type", ContentType)
	w.Header().Set("X-Amzn-Errortype", kind)
	w.Header().Set("X-Amzn-Requestid", fmt.Sprintf("request-%06d", len(s.calls)))
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func (s *Server) reply(w http.ResponseWriter, result any) {
	raw, _ := json.Marshal(result)
	w.Header().Set("Content-Type", ContentType)
	w.Header().Set("X-Amzn-Requestid", fmt.Sprintf("request-%06d", len(s.calls)))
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

func strict(raw []byte, out any) bool {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil {
		return false
	}
	var extra any
	return decoder.Decode(&extra) == io.EOF
}

func mac(key []byte, text string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(text))
	return h.Sum(nil)
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func encode(text string) string {
	var out strings.Builder
	for i := range len(text) {
		c := text[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' {
			out.WriteByte(c)
			continue
		}
		fmt.Fprintf(&out, "%%%02X", c)
	}
	return out.String()
}

func (s *Server) verify(r *http.Request, body []byte) string {
	const algorithm = "AWS4-HMAC-SHA256"
	scheme, rest, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || scheme != algorithm {
		return "MissingAuthenticationTokenException"
	}
	fields := map[string]string{}
	for _, part := range strings.Split(rest, ",") {
		name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || fields[name] != "" {
			return "IncompleteSignatureException"
		}
		fields[name] = value
	}
	credential := strings.Split(fields["Credential"], "/")
	if len(fields) != 3 || len(credential) != 5 || fields["SignedHeaders"] == "" || len(fields["Signature"]) != 64 {
		return "IncompleteSignatureException"
	}
	stamp := r.Header.Get("X-Amz-Date")
	at, err := time.Parse("20060102T150405Z", stamp)
	if err != nil || credential[1] != stamp[:8] {
		return "InvalidSignatureException"
	}
	if drift := s.now().Sub(at); drift > 5*time.Minute || drift < -5*time.Minute {
		return "InvalidSignatureException"
	}
	if credential[2] != s.region || credential[3] != "wafv2" || credential[4] != "aws4_request" {
		return "InvalidSignatureException"
	}
	if s.revoked || credential[0] != AccessKeyID {
		return "UnrecognizedClientException"
	}
	sessionToken := r.Header.Get("X-Amz-Security-Token")
	if (s.session && sessionToken != SessionToken) || (!s.session && sessionToken != "") {
		return "UnrecognizedClientException"
	}
	signed := strings.Split(fields["SignedHeaders"], ";")
	if !sort.StringsAreSorted(signed) {
		return "InvalidSignatureException"
	}
	covered := map[string]bool{}
	var headers strings.Builder
	for _, name := range signed {
		if name != strings.ToLower(name) || covered[name] {
			return "InvalidSignatureException"
		}
		covered[name] = true
		value := strings.Join(r.Header.Values(name), ",")
		if name == "host" {
			value = r.Host
		}
		headers.WriteString(name + ":" + strings.Join(strings.Fields(value), " ") + "\n")
	}
	required := []string{"content-type", "host", "x-amz-date", "x-amz-target"}
	if sessionToken != "" {
		required = append(required, "x-amz-security-token")
	}
	for _, name := range required {
		if !covered[name] {
			return "InvalidSignatureException"
		}
	}
	path, query, _ := strings.Cut(r.RequestURI, "?")
	if query != "" {
		return "InvalidSignatureException"
	}
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		segments[i] = encode(segment)
	}
	canonical := strings.Join([]string{r.Method, strings.Join(segments, "/"), "", headers.String(), fields["SignedHeaders"], digest(body)}, "\n")
	scope := strings.Join(credential[1:], "/")
	text := strings.Join([]string{algorithm, stamp, scope, digest([]byte(canonical))}, "\n")
	key := mac(mac(mac(mac([]byte("AWS4"+SecretKey), credential[1]), credential[2]), credential[3]), credential[4])
	want := hex.EncodeToString(mac(key, text))
	if !hmac.Equal([]byte(want), []byte(fields["Signature"])) {
		return "InvalidSignatureException"
	}
	return ""
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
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
	target := r.Header.Get("X-Amz-Target")
	operation, known := strings.CutPrefix(target, Target)
	s.calls = append(s.calls, Call{Operation: operation, Path: path, Header: r.Header.Clone(), Body: string(body)})
	if f := s.fail; f != nil {
		s.fail = nil
		if f.retry != "" {
			w.Header().Set("Retry-After", f.retry)
		}
		s.fault(w, f.status, f.kind)
		return
	}
	if r.Method != http.MethodPost || (path != "/" && path != "") || !known {
		s.fault(w, http.StatusNotFound, "UnknownOperationException")
		return
	}
	if r.Header.Get("Content-Type") != ContentType {
		s.fault(w, http.StatusBadRequest, "SerializationException")
		return
	}
	if kind := s.verify(r, body); kind != "" {
		s.fault(w, http.StatusForbidden, kind)
		return
	}
	if s.denied[operation] {
		s.fault(w, http.StatusForbidden, "AccessDeniedException")
		return
	}
	switch operation {
	case "GetIPSet":
		s.getSet(w, body)
	case "UpdateIPSet":
		s.updateSet(w, body)
	case "GetWebACL":
		s.getACL(w, body)
	case "ListIPSets":
		s.listSets(w, body)
	case "ListWebACLs":
		s.listACLs(w, body)
	default:
		s.fault(w, http.StatusNotFound, "UnknownOperationException")
	}
}

func (s *Server) getSet(w http.ResponseWriter, body []byte) {
	var in struct {
		Name  *string `json:"Name"`
		Scope *string `json:"Scope"`
		ID    *string `json:"Id"`
	}
	if !strict(body, &in) || in.Name == nil || in.Scope == nil || in.ID == nil || *in.Scope != s.scope {
		s.fault(w, http.StatusBadRequest, "WAFInvalidParameterException")
		return
	}
	if *in.Name != IPSetName || *in.ID != IPSetID {
		s.fault(w, http.StatusBadRequest, "WAFNonexistentItemException")
		return
	}
	addresses := s.addresses
	if s.stale > 0 {
		s.stale--
		addresses = s.snapshot
	}
	set := map[string]any{
		"Name":             IPSetName,
		"Id":               IPSetID,
		"ARN":              s.arn("ipset", IPSetName, IPSetID),
		"IPAddressVersion": s.family,
		"Addresses":        append([]string{}, addresses...),
	}
	if s.description != "" {
		set["Description"] = s.description
	}
	out := map[string]any{"IPSet": set, "LockToken": s.lock}
	if s.race {
		s.race = false
		if s.raceAddress != "" {
			s.addresses = append(s.addresses, s.raceAddress)
		}
		s.lock = s.token()
	}
	s.reply(w, out)
}

func (s *Server) updateSet(w http.ResponseWriter, body []byte) {
	var in struct {
		Name        *string   `json:"Name"`
		Scope       *string   `json:"Scope"`
		ID          *string   `json:"Id"`
		Addresses   *[]string `json:"Addresses"`
		Description *string   `json:"Description"`
		LockToken   *string   `json:"LockToken"`
	}
	if !strict(body, &in) || in.Name == nil || in.Scope == nil || in.ID == nil || in.Addresses == nil || in.LockToken == nil || *in.Scope != s.scope {
		s.fault(w, http.StatusBadRequest, "WAFInvalidParameterException")
		return
	}
	if *in.Name != IPSetName || *in.ID != IPSetID {
		s.fault(w, http.StatusBadRequest, "WAFNonexistentItemException")
		return
	}
	if in.Description != nil && *in.Description == "" {
		s.fault(w, http.StatusBadRequest, "WAFInvalidParameterException")
		return
	}
	for _, address := range *in.Addresses {
		prefix, err := netip.ParsePrefix(address)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() || prefix.Addr().Is4() != (s.family == "IPV4") {
			s.fault(w, http.StatusBadRequest, "WAFInvalidParameterException")
			return
		}
	}
	if *in.LockToken != s.lock {
		s.fault(w, http.StatusBadRequest, "WAFOptimisticLockException")
		return
	}
	if len(*in.Addresses) > s.quota {
		s.fault(w, http.StatusBadRequest, "WAFLimitsExceededException")
		return
	}
	if s.lag > 0 {
		s.stale = s.lag
		s.snapshot = s.addresses
	}
	s.addresses = append([]string{}, *in.Addresses...)
	s.description = ""
	if in.Description != nil {
		s.description = *in.Description
	}
	s.lock = s.token()
	s.updates++
	if s.drop {
		s.drop = false
		panic(http.ErrAbortHandler)
	}
	s.reply(w, map[string]any{"NextLockToken": s.lock})
}

func (s *Server) getACL(w http.ResponseWriter, body []byte) {
	var in struct {
		Name  *string `json:"Name"`
		Scope *string `json:"Scope"`
		ID    *string `json:"Id"`
		ARN   *string `json:"ARN"`
	}
	if !strict(body, &in) {
		s.fault(w, http.StatusBadRequest, "WAFInvalidParameterException")
		return
	}
	arn := s.arn("webacl", WebACLName, WebACLID)
	switch {
	case in.ARN != nil && in.Name == nil && in.ID == nil:
		if *in.ARN != arn {
			s.fault(w, http.StatusBadRequest, "WAFNonexistentItemException")
			return
		}
	case in.ARN == nil && in.Name != nil && in.ID != nil && in.Scope != nil && *in.Scope == s.scope:
		if *in.Name != WebACLName || *in.ID != WebACLID {
			s.fault(w, http.StatusBadRequest, "WAFNonexistentItemException")
			return
		}
	default:
		s.fault(w, http.StatusBadRequest, "WAFInvalidParameterException")
		return
	}
	rules := make([]any, 0, len(s.rules))
	for _, rule := range s.rules {
		rules = append(rules, rule)
	}
	s.reply(w, map[string]any{
		"WebACL": map[string]any{
			"Name":                     WebACLName,
			"Id":                       WebACLID,
			"ARN":                      arn,
			"DefaultAction":            map[string]any{"Allow": map[string]any{}},
			"Description":              "store",
			"Rules":                    rules,
			"Capacity":                 742,
			"ManagedByFirewallManager": false,
			"LabelNamespace":           "awswaf:" + AccountID + ":webacl:" + WebACLName + ":",
			"VisibilityConfig": map[string]any{
				"SampledRequestsEnabled":   true,
				"CloudWatchMetricsEnabled": true,
				"MetricName":               WebACLName,
			},
		},
		"LockToken": "00000000-0000-4000-8000-ffffffffffff",
	})
}

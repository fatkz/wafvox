package azurefdfake

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	Tenant            = "8f0a3c52-6b1d-4e7f-9a2b-3c4d5e6f7a8b"
	Subscription      = "3d2c1b0a-9f8e-4d7c-8b6a-5f4e3d2c1b0a"
	ResourceGroup     = "rg-shop"
	PolicyName        = "shopwaf"
	RuleName          = "WafvoxBlock"
	ClientID          = "b7c1f0de-2a3b-4c5d-8e9f-0a1b2c3d4e5f"
	ClientSecret      = "example-client-secret~Zx.0123456789"
	IdentityRef       = "agent://secret/azure-demo"
	Host              = "shop.example.com"
	Method            = "GET"
	Path              = "/search"
	APIVersion        = "2026-04-01"
	CdnAPIVersion     = "2026-10-01"
	ClassicAPIVersion = "2019-05-01"
	Scope             = "https://management.azure.com/.default"
	Placeholder       = "192.0.2.1/32"
	Profile           = "shopfd"
	SecurityPolicy    = "shopsec"
	Domain            = "shop-domain"
	DefaultQuota      = 600
)

const seed = `{
  "location": "Global",
  "tags": {"env": "test", "owner": "shop-team"},
  "sku": {"name": "Premium_AzureFrontDoor"},
  "properties": {
    "policySettings": {
      "enabledState": "Enabled",
      "mode": "Prevention",
      "customBlockResponseStatusCode": 403,
      "requestBodyCheck": "Enabled",
      "javascriptChallengeExpirationInMinutes": 30,
      "logScrubbing": {"state": "Enabled", "scrubbingRules": [{"matchVariable": "RequestIPAddress", "selectorMatchOperator": "EqualsAny", "selector": null, "state": "Enabled"}]}
    },
    "customRules": {"rules": [
      {"name": "AllowOffice", "priority": 10, "enabledState": "Enabled", "ruleType": "MatchRule", "rateLimitDurationInMinutes": 1, "rateLimitThreshold": 0,
       "matchConditions": [{"matchVariable": "RemoteAddr", "selector": null, "operator": "IPMatch", "negateCondition": false, "matchValue": ["203.0.113.0/24"], "transforms": []}],
       "action": "Allow"},
      {"name": "WafvoxBlock", "priority": 100, "enabledState": "Enabled", "ruleType": "MatchRule", "rateLimitDurationInMinutes": 1, "rateLimitThreshold": 0,
       "matchConditions": [
         {"matchVariable": "SocketAddr", "selector": null, "operator": "IPMatch", "negateCondition": false, "matchValue": ["192.0.2.1/32"], "transforms": []},
         {"matchVariable": "RequestHeader", "selector": "Host", "operator": "Equal", "negateCondition": false, "matchValue": ["shop.example.com"], "transforms": ["Lowercase"]},
         {"matchVariable": "RequestMethod", "selector": null, "operator": "Equal", "negateCondition": false, "matchValue": ["GET"], "transforms": []},
         {"matchVariable": "RequestUri", "selector": null, "operator": "Equal", "negateCondition": false, "matchValue": ["/search"], "transforms": []}
       ],
       "action": "Block"},
      {"name": "ThrottleAll", "priority": 200, "enabledState": "Enabled", "ruleType": "RateLimitRule", "rateLimitDurationInMinutes": 1, "rateLimitThreshold": 1000,
       "matchConditions": [{"matchVariable": "RequestUri", "selector": null, "operator": "Contains", "negateCondition": false, "matchValue": ["/"], "transforms": []}],
       "action": "Block"}
    ]},
    "managedRules": {
      "managedRuleSets": [{"ruleSetType": "Microsoft_DefaultRuleSet", "ruleSetVersion": "2.2", "ruleSetAction": "Block", "exclusions": [], "ruleGroupOverrides": [{"ruleGroupName": "SQLI", "exclusions": [], "rules": [{"ruleId": "942110", "enabledState": "Disabled"}]}]}],
      "exceptionsList": {"exceptions": [{"matchVariable": "RequestHeaderNames", "selectorMatchOperator": "Equals", "selector": "User-Agent", "valueMatchOperator": "Contains", "matchValues": ["Mozilla"], "scopes": [{"ruleSetType": "Microsoft_DefaultRuleSet", "ruleSetVersion": "2.2"}]}]}
    }
  }
}`

type Request struct {
	Method string
	Path   string
	Query  string
	Header http.Header
	Body   string
}

type Association struct {
	Domains  []string
	Patterns []string
}

type Option func(*Server)

func WithPrefix(prefix string) Option {
	return func(s *Server) { s.prefix = strings.TrimRight(prefix, "/") }
}

type securityPolicy struct {
	id           string
	wafPolicy    string
	associations []Association
}

type Server struct {
	mu          sync.Mutex
	now         func() time.Time
	prefix      string
	policy      map[string]any
	previous    map[string]any
	version     int
	omitETag    bool
	settleAt    time.Time
	failing     bool
	failProvis  bool
	delay       time.Duration
	quota       int
	securityIDs []string
	frontendIDs []string
	routingIDs  []string
	security    map[string]*securityPolicy
	hosts       map[string]string
	tokens      map[string]time.Time
	lifetime    time.Duration
	revoked     bool
	denied      map[string]bool
	failStatus  int
	failAfter   string
	failSkip    int
	failWrite   int
	drop        bool
	beforeWrite func(policy map[string]any)
	writes      int
	tokenCalls  int
	requests    []Request
	lastIfMatch string
}

func New(now func() time.Time, options ...Option) *Server {
	s := &Server{
		now:      now,
		quota:    DefaultQuota,
		security: map[string]*securityPolicy{},
		hosts:    map[string]string{},
		tokens:   map[string]time.Time{},
		lifetime: 3599 * time.Second,
		denied:   map[string]bool{},
		version:  1,
	}
	decoder := json.NewDecoder(strings.NewReader(seed))
	decoder.UseNumber()
	if err := decoder.Decode(&s.policy); err != nil {
		panic(err)
	}
	for _, option := range options {
		option(s)
	}
	s.linkSecurity(SecurityPolicy, PolicyID(), Association{Domains: []string{s.domain("customdomains", Domain, Host)}, Patterns: []string{"/*"}})
	return s
}

func PolicyID() string {
	return "/subscriptions/" + Subscription + "/resourcegroups/" + ResourceGroup + "/providers/Microsoft.Network/frontdoorwebapplicationfirewallpolicies/" + PolicyName
}

func profileID() string {
	return "/subscriptions/" + Subscription + "/resourcegroups/" + ResourceGroup + "/providers/Microsoft.Cdn/profiles/" + Profile
}

func (s *Server) domain(kind, name, host string) string {
	id := profileID() + "/" + kind + "/" + name
	s.hosts[strings.ToLower(id)] = host
	return id
}

func (s *Server) linkSecurity(name, wafPolicy string, associations ...Association) {
	id := profileID() + "/securitypolicies/" + name
	if _, known := s.security[strings.ToLower(id)]; !known {
		s.securityIDs = append(s.securityIDs, id)
	}
	s.security[strings.ToLower(id)] = &securityPolicy{id: id, wafPolicy: wafPolicy, associations: associations}
}

func (s *Server) Settings() map[string]string {
	return map[string]string{
		"tenant":         Tenant,
		"subscription":   Subscription,
		"resource_group": ResourceGroup,
		"policy_name":    PolicyName,
		"rule_name":      RuleName,
		"identity_ref":   IdentityRef,
	}
}

func (s *Server) Identity() []byte {
	out, _ := json.Marshal(map[string]string{"client_id": ClientID, "client_secret": ClientSecret})
	return out
}

func (s *Server) LinkSecurityPolicy(name, host string, patterns ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.linkSecurity(name, PolicyID(), Association{Domains: []string{s.domain("customdomains", name+"-domain", host)}, Patterns: patterns})
}

func (s *Server) SetAssociations(name, wafPolicy string, associations ...Association) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.linkSecurity(name, wafPolicy, associations...)
}

func (s *Server) DomainID(kind, name, host string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.domain(kind, name, host)
}

func (s *Server) LinkFrontendEndpoint(name, host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := "/subscriptions/" + Subscription + "/resourcegroups/" + ResourceGroup + "/providers/Microsoft.Network/frontdoors/classicfd/frontendendpoints/" + name
	s.hosts[strings.ToLower(id)] = host
	s.frontendIDs = append(s.frontendIDs, id)
}

func (s *Server) LinkRoutingRule(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routingIDs = append(s.routingIDs, "/subscriptions/"+Subscription+"/resourcegroups/"+ResourceGroup+"/providers/Microsoft.Network/frontdoors/classicfd/routingrules/"+name)
}

func (s *Server) ClearLinks() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.securityIDs, s.frontendIDs, s.routingIDs = nil, nil, nil
}

func (s *Server) Edit(change func(policy map[string]any)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s.policy)
	s.version++
}

func (s *Server) Policy() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
	return clone(s.policy)
}

func Rule(policy map[string]any, name string) map[string]any {
	properties, _ := policy["properties"].(map[string]any)
	custom, _ := properties["customRules"].(map[string]any)
	rules, _ := custom["rules"].([]any)
	for _, entry := range rules {
		rule, _ := entry.(map[string]any)
		if rule["name"] == name {
			return rule
		}
	}
	return nil
}

func Condition(rule map[string]any, operator, variable string) map[string]any {
	conditions, _ := rule["matchConditions"].([]any)
	for _, entry := range conditions {
		condition, _ := entry.(map[string]any)
		if condition["operator"] == operator && (variable == "" || condition["matchVariable"] == variable) {
			return condition
		}
	}
	return nil
}

func (s *Server) Values() []string {
	policy := s.Policy()
	condition := Condition(Rule(policy, RuleName), "IPMatch", "")
	list, _ := condition["matchValue"].([]any)
	out := make([]string, 0, len(list))
	for _, value := range list {
		text, _ := value.(string)
		out = append(out, text)
	}
	return out
}

func (s *Server) Seed(values ...string) {
	s.Edit(func(policy map[string]any) {
		condition := Condition(Rule(policy, RuleName), "IPMatch", "")
		list, _ := condition["matchValue"].([]any)
		for _, value := range values {
			list = append(list, value)
		}
		condition["matchValue"] = list
	})
}

func (s *Server) ETag() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.etag()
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

func (s *Server) Tokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.tokens))
	for token := range s.tokens {
		out = append(out, token)
	}
	return out
}

func (s *Server) OmitETag() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.omitETag = true
}

func (s *Server) SetQuota(quota int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.quota = quota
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

func (s *Server) Provision(duration time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settleAt = s.now().Add(duration)
}

func (s *Server) FailNextProvisioning() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failProvis = true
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

func (s *Server) DropNextWrite() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop = true
}

func (s *Server) ModifyBeforeNextWrite(change func(policy map[string]any)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.beforeWrite = change
}

func (s *Server) Revoke() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = true
	s.tokens = map[string]time.Time{}
}

func (s *Server) Deny(action string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.denied[action] = true
}

func (s *Server) Restart() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = map[string]time.Time{}
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

func (s *Server) etag() string {
	return fmt.Sprintf("W/\"%08d-4a7c-4f6e-9b1d-policy\"", s.version)
}

func (s *Server) settle() {
	if s.settleAt.IsZero() || s.now().Before(s.settleAt) {
		return
	}
	s.settleAt = time.Time{}
	if s.failing {
		s.policy = s.previous
		s.previous = nil
		s.version++
	}
}

func (s *Server) state() string {
	switch {
	case !s.settleAt.IsZero():
		return "Updating"
	case s.failing:
		return "Failed"
	}
	return "Succeeded"
}

func clone(value map[string]any) map[string]any {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var out map[string]any
	if err := decoder.Decode(&out); err != nil {
		panic(err)
	}
	return out
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	s.mu.Lock()
	defer s.mu.Unlock()
	path, ok := strings.CutPrefix(r.URL.Path, s.prefix)
	if !ok || !strings.HasPrefix(path, "/") {
		fault(w, http.StatusNotFound, "NotFound")
		return
	}
	s.requests = append(s.requests, Request{Method: r.Method, Path: path, Query: r.URL.RawQuery, Header: r.Header.Clone(), Body: string(body)})
	s.settle()
	lower := strings.ToLower(path)
	if lower == "/"+Tenant+"/oauth2/v2.0/token" {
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
			fault(w, status, "ServerBusy")
			return
		}
	}
	token, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	expiry, known := s.tokens[token]
	if !bearer || s.revoked || !known || !s.now().Before(expiry) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		fault(w, http.StatusUnauthorized, "InvalidAuthenticationToken")
		return
	}
	query := r.URL.Query()
	if len(query) != 1 || len(query["api-version"]) != 1 {
		fault(w, http.StatusBadRequest, "MissingApiVersionParameter")
		return
	}
	version := query.Get("api-version")
	switch {
	case lower == strings.ToLower(PolicyID()):
		if version != APIVersion {
			fault(w, http.StatusBadRequest, "InvalidApiVersionParameter")
			return
		}
		switch r.Method {
		case http.MethodGet:
			s.read(w, r)
		case http.MethodPut:
			s.write(w, r, body)
		default:
			fault(w, http.StatusMethodNotAllowed, "MethodNotAllowed")
		}
	case r.Method == http.MethodGet && s.security[lower] != nil:
		if version != CdnAPIVersion {
			fault(w, http.StatusBadRequest, "InvalidApiVersionParameter")
			return
		}
		s.readSecurity(w, s.security[lower])
	case r.Method == http.MethodGet && s.hosts[lower] != "":
		wanted := CdnAPIVersion
		if strings.Contains(lower, "/providers/microsoft.network/frontdoors/") {
			wanted = ClassicAPIVersion
		}
		if version != wanted {
			fault(w, http.StatusBadRequest, "InvalidApiVersionParameter")
			return
		}
		if s.denied["links"] {
			fault(w, http.StatusForbidden, "AuthorizationFailed")
			return
		}
		send(w, http.StatusOK, map[string]any{"id": path, "name": lower[strings.LastIndex(lower, "/")+1:], "properties": map[string]any{"hostName": s.hosts[lower], "provisioningState": "Succeeded"}})
	default:
		fault(w, http.StatusNotFound, "ResourceNotFound")
	}
}

func (s *Server) token(w http.ResponseWriter, r *http.Request, body []byte) {
	s.tokenCalls++
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Authorization") != "" {
		grant(w, http.StatusBadRequest, "invalid_request")
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil || len(form) != 4 || form.Get("grant_type") != "client_credentials" || form.Get("scope") != Scope {
		grant(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if s.revoked || form.Get("client_id") != ClientID || form.Get("client_secret") != ClientSecret {
		grant(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	token := "eyJ0eXAiOiJKV1Qi." + hex.EncodeToString(raw) + ".sig"
	s.tokens[token] = s.now().Add(s.lifetime)
	seconds := int(s.lifetime / time.Second)
	send(w, http.StatusOK, map[string]any{"token_type": "Bearer", "expires_in": seconds, "ext_expires_in": seconds, "access_token": token})
}

func (s *Server) render() map[string]any {
	out := clone(s.policy)
	out["id"] = PolicyID()
	out["name"] = PolicyName
	out["type"] = "Microsoft.Network/frontdoorwebapplicationfirewallpolicies"
	if !s.omitETag {
		out["etag"] = s.etag()
	}
	properties, _ := out["properties"].(map[string]any)
	if properties == nil {
		properties = map[string]any{}
		out["properties"] = properties
	}
	properties["resourceState"] = "Enabled"
	properties["provisioningState"] = s.state()
	properties["frontendEndpointLinks"] = links(s.frontendIDs)
	properties["routingRuleLinks"] = links(s.routingIDs)
	properties["securityPolicyLinks"] = links(s.securityIDs)
	return out
}

func links(ids []string) []map[string]any {
	out := []map[string]any{}
	for _, id := range ids {
		out = append(out, map[string]any{"id": id})
	}
	return out
}

func (s *Server) read(w http.ResponseWriter, r *http.Request) {
	if s.denied["read"] {
		fault(w, http.StatusForbidden, "AuthorizationFailed")
		return
	}
	if !s.omitETag {
		w.Header().Set("ETag", s.etag())
	}
	send(w, http.StatusOK, s.render())
}

func (s *Server) write(w http.ResponseWriter, r *http.Request, body []byte) {
	if s.denied["write"] {
		fault(w, http.StatusForbidden, "AuthorizationFailed")
		return
	}
	if r.Header.Get("Content-Type") != "application/json" {
		fault(w, http.StatusUnsupportedMediaType, "UnsupportedMediaType")
		return
	}
	if s.failWrite != 0 {
		status := s.failWrite
		s.failWrite = 0
		fault(w, status, "BadRequest")
		return
	}
	if change := s.beforeWrite; change != nil {
		s.beforeWrite = nil
		change(s.policy)
		s.version++
	}
	condition := r.Header.Get("If-Match")
	s.lastIfMatch = condition
	if condition == "" {
		fault(w, http.StatusPreconditionRequired, "PreconditionRequired")
		return
	}
	if condition != s.etag() {
		fault(w, http.StatusPreconditionFailed, "PreconditionFailed")
		return
	}
	if !s.settleAt.IsZero() {
		fault(w, http.StatusConflict, "AnotherOperationInProgress")
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var incoming map[string]any
	if err := decoder.Decode(&incoming); err != nil || decoder.More() {
		fault(w, http.StatusBadRequest, "InvalidRequestContent")
		return
	}
	next, ok := s.accept(incoming)
	if !ok {
		fault(w, http.StatusBadRequest, "BadRequest")
		return
	}
	s.writes++
	s.previous = s.policy
	s.policy = next
	s.version++
	s.failing = s.failProvis
	s.failProvis = false
	status := http.StatusOK
	if s.delay > 0 || s.failing {
		s.settleAt = s.now().Add(s.delay)
		status = http.StatusAccepted
		w.Header().Set("Retry-After", "1")
	} else {
		s.previous = nil
	}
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
	if !s.omitETag {
		w.Header().Set("ETag", s.etag())
	}
	send(w, status, s.render())
}

func (s *Server) accept(incoming map[string]any) (map[string]any, bool) {
	location, _ := incoming["location"].(string)
	properties, _ := incoming["properties"].(map[string]any)
	if location == "" || properties == nil {
		return nil, false
	}
	next := map[string]any{"location": location, "properties": map[string]any{}}
	for _, name := range []string{"tags", "sku"} {
		if value, present := incoming[name]; present {
			next[name] = value
		}
	}
	kept, _ := next["properties"].(map[string]any)
	for _, name := range []string{"policySettings", "customRules", "managedRules"} {
		if value, present := properties[name]; present {
			kept[name] = value
		}
	}
	custom, _ := kept["customRules"].(map[string]any)
	rules, _ := custom["rules"].([]any)
	for _, entry := range rules {
		rule, _ := entry.(map[string]any)
		name, _ := rule["name"].(string)
		action, _ := rule["action"].(string)
		kind, _ := rule["ruleType"].(string)
		conditions, _ := rule["matchConditions"].([]any)
		if _, numeric := rule["priority"].(json.Number); !numeric || name == "" || action == "" || kind == "" || len(conditions) == 0 || len(conditions) > 10 {
			return nil, false
		}
		for _, item := range conditions {
			condition, _ := item.(map[string]any)
			variable, _ := condition["matchVariable"].(string)
			operator, _ := condition["operator"].(string)
			values, listed := condition["matchValue"].([]any)
			if variable == "" || operator == "" || !listed {
				return nil, false
			}
			if operator != "IPMatch" {
				continue
			}
			if len(values) == 0 || len(values) > s.quota {
				return nil, false
			}
			for _, value := range values {
				text, _ := value.(string)
				if !address(text) {
					return nil, false
				}
			}
		}
	}
	return clone(next), true
}

func address(text string) bool {
	if strings.Contains(text, "/") {
		_, err := netip.ParsePrefix(text)
		return err == nil
	}
	_, err := netip.ParseAddr(text)
	return err == nil
}

func (s *Server) readSecurity(w http.ResponseWriter, policy *securityPolicy) {
	if s.denied["links"] {
		fault(w, http.StatusForbidden, "AuthorizationFailed")
		return
	}
	associations := []map[string]any{}
	for _, association := range policy.associations {
		domains := []map[string]any{}
		for _, id := range association.Domains {
			domains = append(domains, map[string]any{"id": id, "isActive": true})
		}
		associations = append(associations, map[string]any{"domains": domains, "patternsToMatch": association.Patterns})
	}
	send(w, http.StatusOK, map[string]any{
		"id":   policy.id,
		"name": policy.id[strings.LastIndex(policy.id, "/")+1:],
		"type": "Microsoft.Cdn/profiles/securitypolicies",
		"properties": map[string]any{
			"deploymentStatus":  "Succeeded",
			"provisioningState": "Succeeded",
			"parameters": map[string]any{
				"type":         "WebApplicationFirewall",
				"wafPolicy":    map[string]any{"id": policy.wafPolicy},
				"associations": associations,
			},
		},
	})
}

func send(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func fault(w http.ResponseWriter, status int, code string) {
	send(w, status, map[string]any{"error": map[string]any{"code": code, "message": "The request failed."}})
}

func grant(w http.ResponseWriter, status int, code string) {
	send(w, status, map[string]any{"error": code, "error_description": "AADSTS7000215: Invalid client secret provided.", "error_codes": []int{7000215}})
}

func (s *Server) LastIfMatch() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastIfMatch
}

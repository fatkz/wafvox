package engine

import (
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"wafcore/internal/ids"
	"wafcore/internal/policy"
)

type segment struct {
	literal string
	name    string
}

type route struct {
	id       string
	mode     string
	names    map[string]int
	params   []string
	strict   bool
	checks   []check
	rules    []check
	body     *bodySpec
	reply    map[string]bool
	leaks    *leakSpec
	answer   policy.Response
	declared []declared
	segments []segment
	literals int
	headers  [][2]string
	path     string
	session  string
	stream   string
	limit    *rateRule
}

const (
	pathParamBase   = 1 << 16
	headerParamBase = 1 << 17
)

type Snapshot struct {
	version   string
	scope     policy.Scope
	origin    policy.Origin
	hosts     map[string]bool
	names     []string
	routes    map[string]*route
	byID      map[string]*route
	paths     map[string]bool
	templates map[string][]*route
	scanner   *scanner
	limits    rateBinding
	learning  bool
}

func Compile(bundle *policy.Bundle) (*Snapshot, error) {
	if err := bundle.Validate(); err != nil {
		return nil, err
	}
	env, err := newEnv()
	if err != nil {
		return nil, err
	}
	ruleEnv, err := newRuleEnv()
	if err != nil {
		return nil, err
	}
	s := &Snapshot{
		version:   bundle.Version,
		scope:     bundle.Scope(),
		origin:    bundle.Site.Origin,
		learning:  bundle.Site.Learning,
		hosts:     map[string]bool{},
		routes:    map[string]*route{},
		byID:      map[string]*route{},
		paths:     map[string]bool{},
		templates: map[string][]*route{},
	}
	for _, host := range bundle.Site.Hosts {
		s.hosts[host] = true
	}
	s.names = append([]string(nil), bundle.Site.Hosts...)
	for _, def := range bundle.Routes {
		r := &route{id: def.ID, mode: def.Mode, names: map[string]int{}, strict: def.AdditionalQuery == "reject", path: def.Path, session: def.Session}
		r.stream = def.Stream
		templated := strings.Contains(def.Path, "{")
		if templated {
			for _, part := range strings.Split(def.Path, "/")[1:] {
				if name, ok := policy.TemplateName(part); ok {
					r.segments = append(r.segments, segment{name: name})
					continue
				}
				r.segments = append(r.segments, segment{literal: part})
				r.literals++
			}
		}
		r.declared = declare(declare(nil, def.PathParams, "path"), def.Query, "query")
		if def.Body != nil {
			r.declared = declare(r.declared, def.Body.Fields, "body")
		}
		for index, param := range def.PathParams {
			param.Required, param.Multi = true, false
			checks, err := paramChecks(env, pathParamBase+index, param, "path", "path")
			if err != nil {
				return nil, fmt.Errorf("%s: %w", def.ID, err)
			}
			r.checks = append(r.checks, checks...)
		}
		for index, param := range def.Headers {
			canonical := http.CanonicalHeaderKey(param.Name)
			param.Name = strings.ToLower(param.Name)
			r.headers = append(r.headers, [2]string{canonical, param.Name})
			checks, err := paramChecks(env, headerParamBase+index, param, "header", "header")
			if err != nil {
				return nil, fmt.Errorf("%s: %w", def.ID, err)
			}
			r.checks = append(r.checks, checks...)
		}
		for index, param := range def.Query {
			r.names[param.Name] = index
			r.params = append(r.params, param.Name)
			checks, err := paramChecks(env, index, param, "query", "query")
			if err != nil {
				return nil, fmt.Errorf("%s: %w", def.ID, err)
			}
			r.checks = append(r.checks, checks...)
		}
		if def.Body != nil {
			r.body = newBodySpec(def.Body)
			for index, field := range def.Body.Fields {
				var checks []check
				var err error
				if def.Body.Kind == "json" {
					checks, err = jsonChecks(env, index, field)
				} else {
					checks, err = paramChecks(env, index, field, "form", "body")
				}
				if err != nil {
					return nil, fmt.Errorf("%s: %w", def.ID, err)
				}
				r.body.checks = append(r.body.checks, checks...)
			}
		}
		for _, rule := range def.Rules {
			item, err := ruleCheck(ruleEnv, rule)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", def.ID, err)
			}
			r.rules = append(r.rules, item)
		}
		if def.Response != nil {
			r.reply, r.answer = responseSet(def.Response.Fields), *def.Response
			r.leaks = newLeakSpec(*def.Response)
		}
		s.byID[def.ID] = r
		if r.limit = newRateRule(s.scope, def); r.limit != nil {
			s.limits.routes++
		}
		if !templated {
			s.routes[def.Method+" "+def.Path] = r
			s.paths[def.Path] = true
			continue
		}
		for _, other := range s.templates[def.Method] {
			if sameShape(other.segments, r.segments) {
				return nil, fmt.Errorf("%s and %s match the same paths", other.id, def.ID)
			}
		}
		s.templates[def.Method] = append(s.templates[def.Method], r)
	}
	for _, list := range s.templates {
		sort.SliceStable(list, func(i, j int) bool { return list[i].literals > list[j].literals })
	}
	s.scanner, err = newScanner(bundle.Security, bundle.Routes, time.Now())
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Snapshot) Close() {
	if s.scanner != nil {
		s.scanner.close()
	}
}

func (s *Snapshot) Version() string {
	return s.version
}

func (s *Snapshot) Scope() policy.Scope {
	return s.scope
}

func (s *Snapshot) Origin() policy.Origin {
	return s.origin
}

func (s *Snapshot) RouteIDs() []string {
	out := make([]string, 0, len(s.routes))
	for _, r := range s.routes {
		out = append(out, r.id)
	}
	return out
}

func (s *Snapshot) Serves(hostport string) bool {
	host := hostport
	if strings.IndexByte(hostport, ':') >= 0 {
		name, _, err := net.SplitHostPort(hostport)
		if err != nil {
			return false
		}
		host = name
	}
	if host == "" {
		return false
	}
	if s.hosts[host] {
		return true
	}
	return s.hosts[strings.ToLower(host)]
}

func (s *Snapshot) inspect(req *Request) Decision {
	d := Decision{
		DecisionID:    ids.New("dec_"),
		RequestID:     req.ID,
		RouteID:       RouteUnmatched,
		PolicyVersion: s.version,
		Mode:          ModeEnforce,
		ModelState:    "disabled",
	}
	path, ok := cleanPath(req.RawPath)
	if !ok {
		return conclude(d, &finding{origin: OriginValidation, severity: SeverityLow, reason: "PATH_MALFORMED", rule: "request-syntax-v1", field: "path", status: 400})
	}
	r, captured := s.match(req.Method, path)
	if r == nil {
		reason := "ROUTE_UNKNOWN"
		if s.known(path) {
			reason = "METHOD_NOT_ALLOWED"
		}
		unknown := &finding{origin: OriginPolicy, severity: SeverityLow, reason: reason, rule: "site-routes-v1", status: 403}
		if s.learning {
			return s.learn(d, req, unknown)
		}
		return conclude(d, unknown)
	}
	d.RouteID = r.id
	d.Mode = r.mode
	pairs, ok := parseQuery(req.RawQuery)
	if !ok {
		return conclude(d, structural("QUERY_MALFORMED", "request-syntax-v1", "query", 400))
	}
	vars := &activation{}
	if captured != nil {
		vars.path = queryValue(captured)
	}
	if len(r.headers) > 0 {
		values := make(map[string]any, len(r.headers))
		for _, name := range r.headers {
			found := req.Header[name[0]]
			if found == nil {
				found = []string{}
			}
			values[name[1]] = stringList(found)
		}
		vars.header = queryValue(values)
	}
	validation := r.evaluate(pairs, vars)
	if validation != nil && validation.origin == OriginSecurity {
		return conclude(d, validation)
	}
	var bodyPairs []Pair
	var upload *Upload
	scanned := req
	if r.body == nil {
		if req.HasBody {
			return conclude(d, structural("BODY_UNEXPECTED", "request-content-v1", "body", 400))
		}
	} else {
		found, blocking, parsed, files := r.body.evaluate(req, vars)
		if blocking {
			return conclude(d, found)
		}
		if validation == nil {
			validation, upload = found, files
		}
		bodyPairs = parsed
		if r.body.kind == policy.BodyMultipart {
			scanned = textRequest(req, parsed)
		}
	}
	if found := run(r.rules, vars); found != nil {
		if found.origin == OriginSecurity {
			return conclude(d, found)
		}
		if validation == nil {
			validation = found
		}
	}
	if found, hit := s.scanner.scan(scanned, pairs, bodyPairs); hit {
		return conclude(d, &found)
	}
	d = conclude(d, validation)
	if validation == nil {
		d.Upload = upload
	}
	return d
}

type RouteInfo struct {
	ID      string
	Path    string
	Mode    string
	Session string
	Body    BodyPlan
}

func (s *Snapshot) Locate(method, rawPath string) (RouteInfo, bool) {
	path, ok := cleanPath(rawPath)
	if !ok {
		return RouteInfo{}, false
	}
	r, _ := s.match(method, path)
	if r == nil {
		return RouteInfo{}, false
	}
	info := RouteInfo{ID: r.id, Path: r.path, Mode: r.mode, Session: r.session}
	if r.body != nil {
		info.Body = BodyPlan{Read: true, Limit: r.body.limit}
	}
	return info, true
}

func (s *Snapshot) Restricted(requestID, routeID, ruleID string) Decision {
	return Decision{
		DecisionID: ids.New("dec_"), RequestID: requestID, RouteID: routeID, PolicyVersion: s.version, Mode: ModeEnforce,
		Action: ActionBlock, WouldAction: ActionBlock, Origin: OriginRestriction, Severity: SeverityHigh,
		ReasonCode: ReasonRestricted, RuleID: ruleID, ClientStatus: 403, ModelState: "disabled",
	}
}

func (s *Snapshot) Plan(method, rawPath string) BodyPlan {
	path, ok := cleanPath(rawPath)
	if !ok {
		return BodyPlan{}
	}
	r, _ := s.match(method, path)
	if r == nil || r.body == nil {
		return BodyPlan{}
	}
	return BodyPlan{Read: true, Limit: r.body.limit}
}

func sameShape(a, b []segment) bool {
	if len(a) != len(b) {
		return false
	}
	for index := range a {
		if (a[index].name == "") != (b[index].name == "") || a[index].literal != b[index].literal {
			return false
		}
	}
	return true
}

func fits(segments []segment, path string) bool {
	rest := path[1:]
	for index, part := range segments {
		value := rest
		if cut := strings.IndexByte(rest, '/'); cut >= 0 {
			if index == len(segments)-1 {
				return false
			}
			value, rest = rest[:cut], rest[cut+1:]
		} else if index != len(segments)-1 {
			return false
		}
		if value == "" || part.name == "" && value != part.literal {
			return false
		}
	}
	return true
}

func (s *Snapshot) match(method, path string) (*route, map[string]any) {
	if r := s.routes[method+" "+path]; r != nil {
		return r, nil
	}
	for _, r := range s.templates[method] {
		if !fits(r.segments, path) {
			continue
		}
		captured := make(map[string]any, len(r.segments)-r.literals)
		rest := path[1:]
		for _, part := range r.segments {
			value := rest
			if cut := strings.IndexByte(rest, '/'); cut >= 0 {
				value, rest = rest[:cut], rest[cut+1:]
			}
			if part.name != "" {
				captured[part.name] = stringList([]string{value})
			}
		}
		return r, captured
	}
	return nil, nil
}

func (s *Snapshot) known(path string) bool {
	if s.paths[path] {
		return true
	}
	for _, list := range s.templates {
		for _, r := range list {
			if fits(r.segments, path) {
				return true
			}
		}
	}
	return false
}

func (r *route) evaluate(pairs []Pair, vars *activation) *finding {
	var first *finding
	values := make([][]string, len(r.params))
	for _, pair := range pairs {
		index, known := r.names[pair.Name]
		if !known {
			if r.strict && first == nil {
				first = structural("QUERY_UNEXPECTED", "query-names-v1", fieldName("query", pair.Name), 400)
			}
			continue
		}
		values[index] = append(values[index], pair.Value)
	}
	lists := make(map[string]any, len(r.params))
	for index, name := range r.params {
		if values[index] == nil {
			values[index] = []string{}
		}
		lists[name] = stringList(values[index])
	}
	vars.query = queryValue(lists)
	found := run(r.checks, vars)
	if found != nil && found.origin == OriginSecurity {
		return found
	}
	if first != nil {
		return first
	}
	return found
}

func conclude(d Decision, f *finding) Decision {
	if f == nil {
		d.Action, d.WouldAction = ActionAllow, ActionAllow
		d.Origin, d.Severity, d.ReasonCode = OriginPolicy, SeverityNone, ReasonOK
		return d
	}
	d.WouldAction = ActionBlock
	d.Origin, d.Severity, d.ReasonCode = f.origin, f.severity, f.reason
	d.RuleID, d.Field, d.Family = f.rule, f.field, f.family
	if d.Mode == ModeObserve {
		d.Action = ActionAllow
		return d
	}
	d.Action = ActionBlock
	d.ClientStatus = f.status
	return d
}

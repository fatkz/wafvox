package fastly

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"wafcore/internal/waf"
)

const (
	Provider = "fastly_edge_acl"

	apiRoot       = "https://api.fastly.com"
	pageSize      = 100
	maxPages      = 500
	entryLimit    = 1000
	pendingPrefix = "entry:"
	scopeWrite    = "global"
)

var (
	idShape      = regexp.MustCompile(`^[A-Za-z0-9]{10,64}$`)
	entryShape   = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
	aclNameShape = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	tokenShape   = regexp.MustCompile(`^[\x21-\x7e]{1,512}$`)
)

func init() {
	waf.Register(Provider, New)
}

type settings struct {
	service   string
	acl       string
	condition string
	tokenRef  string
}

type connector struct {
	cfg  waf.Config
	deps waf.Deps
	set  settings
	root string
}

type session struct {
	c   *connector
	ctx context.Context
	key string
}

type loose struct {
	set   bool
	value int
}

func (l *loose) UnmarshalJSON(data []byte) error {
	text := strings.Trim(string(data), `"`)
	if text == "null" || text == "" {
		*l = loose{}
		return nil
	}
	value, err := strconv.Atoi(text)
	if err != nil {
		return err
	}
	*l = loose{set: true, value: value}
	return nil
}

type entry struct {
	ID        string `json:"id"`
	ACLID     string `json:"acl_id"`
	ServiceID string `json:"service_id"`
	IP        string `json:"ip"`
	Subnet    loose  `json:"subnet"`
	Negated   loose  `json:"negated"`
	Comment   string `json:"comment"`
}

type entryRequest struct {
	IP      string `json:"ip"`
	Subnet  int    `json:"subnet"`
	Negated int    `json:"negated"`
	Comment string `json:"comment"`
}

type record struct {
	id      string
	prefix  netip.Prefix
	single  bool
	negated bool
	comment string
}

type survey struct {
	ours     []record
	foreign  bool
	wider    bool
	excepted bool
}

func printable(text string, limit int) bool {
	if text == "" || len(text) > limit {
		return false
	}
	for _, r := range text {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func New(cfg waf.Config, deps waf.Deps) (waf.Connector, error) {
	if cfg.Provider != Provider {
		return nil, errors.New("the connection does not belong to this provider")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if deps.HTTP == nil || deps.Secrets == nil || deps.Now == nil {
		return nil, errors.New("the connector requires a network client, vault and clock")
	}
	if !printable(deps.Owner, 100) || strings.TrimSpace(deps.Owner) != deps.Owner {
		return nil, errors.New("an agent ID is required for the owner marker")
	}
	keys := []string{"service_id", "acl_id", "condition_id", "token_ref"}
	if len(cfg.Settings) != len(keys) {
		return nil, errors.New("Fastly settings must be exactly service_id, acl_id, condition_id and token_ref")
	}
	for _, key := range keys {
		if cfg.Settings[key] == "" {
			return nil, errors.New("missing Fastly setting: " + key)
		}
	}
	set := settings{service: cfg.Settings["service_id"], acl: cfg.Settings["acl_id"], condition: cfg.Settings["condition_id"], tokenRef: cfg.Settings["token_ref"]}
	if !idShape.MatchString(set.service) || !idShape.MatchString(set.acl) {
		return nil, errors.New("service_id and acl_id can only be Fastly IDs made of letters and digits")
	}
	if !printable(set.condition, 255) {
		return nil, errors.New("condition_id must be the name of the condition")
	}
	if !waf.SecretRef(set.tokenRef) {
		return nil, errors.New("token_ref can only be an agent vault reference")
	}
	c := &connector{cfg: cfg, deps: deps, set: set, root: apiRoot}
	if deps.Endpoint != "" {
		root, err := url.Parse(deps.Endpoint)
		if err != nil || root.Scheme != "http" && root.Scheme != "https" || root.Host == "" || root.RawQuery != "" || root.Fragment != "" || root.User != nil {
			return nil, errors.New("local endpoint address is invalid")
		}
		c.root = strings.TrimRight(deps.Endpoint, "/")
	}
	return c, nil
}

func (c *connector) Provider() string { return Provider }

func (c *connector) Account() string { return Provider + ":" + c.set.service }

func (c *connector) Capabilities() waf.Capabilities {
	return waf.Capabilities{
		ReadMembership: true,
		Block:          true,
		Remove:         true,
		LocalExpiry:    true,
		RouteScope:     true,
		IPv4:           true,
		IPv6:           true,
		Limits: []waf.Limit{
			{Code: "ENFORCEMENT_NOT_OBSERVED", Detail: "List membership alone is not evidence of denial; the connector provides membership evidence at most, and the denial comes from the condition and response object in the active version."},
			{Code: "ACL_ENTRY_LIMIT", Detail: "An access list holds at most 1000 entries by default."},
			{Code: "WRITE_RATE_LIMIT", Detail: "Write calls are limited to 1000 per hour per user."},
			{Code: "VCL_SERVICE_ONLY", Detail: "Only lists bound through a condition and response object on VCL (CDN) services can be verified; custom VCL and Compute services cannot be proven."},
			{Code: "PROVIDER_EXPIRY_NOT_SUPPORTED", Detail: "Entries do not expire on their own at the provider; the agent deletes them when the duration expires."},
		},
		Permissions: []string{scopeWrite},
	}
}

func (c *connector) aclPath() string {
	return "/service/" + c.set.service + "/acl/" + c.set.acl
}

func (c *connector) marker(actionID string) string {
	return c.deps.Owner + " " + actionID
}

func (c *connector) marked(comment string) bool {
	return strings.HasPrefix(comment, c.deps.Owner+" ")
}

func (c *connector) accept(member waf.Member) error {
	if member.Validate() != nil {
		return waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if member.Scope != c.cfg.Scope {
		return waf.Fail(waf.Rejected, "SCOPE_MISMATCH")
	}
	if member.RemoteRef != "" && !entryShape.MatchString(member.RemoteRef) {
		return waf.Fail(waf.Rejected, "REMOTE_REF_INVALID")
	}
	return nil
}

func (c *connector) open(ctx context.Context) (*session, error) {
	raw, err := c.deps.Secrets.Resolve(ctx, c.set.tokenRef)
	if err != nil {
		return nil, waf.Fail(waf.Auth, "SECRET_UNAVAILABLE")
	}
	key := string(bytes.TrimSpace(raw))
	if !tokenShape.MatchString(key) {
		return nil, waf.Fail(waf.Auth, "SECRET_INVALID")
	}
	return &session{c: c, ctx: ctx, key: key}, nil
}

func (s *session) call(method, path string, body []byte) (reply, error) {
	headers := map[string]string{"Fastly-Key": s.key, "Accept": "application/json"}
	if body != nil {
		headers["Content-Type"] = "application/json"
	}
	return s.c.exchange(s.ctx, method, s.c.root+path, headers, body)
}

func (s *session) read(path string, into any) error {
	response, err := s.call(http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if response.status != http.StatusOK {
		return s.c.failure(response)
	}
	return decode(response.body, into, waf.Temporary)
}

func listQuery(page int) string {
	return url.Values{"direction": {"ascend"}, "page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(pageSize)}, "sort": {"created"}}.Encode()
}

func (c *connector) normalize(raw entry) (record, error) {
	unexpected := waf.Fail(waf.Temporary, "RESPONSE_UNEXPECTED")
	if !entryShape.MatchString(raw.ID) || raw.ACLID != "" && raw.ACLID != c.set.acl || raw.ServiceID != "" && raw.ServiceID != c.set.service {
		return record{}, unexpected
	}
	address, err := netip.ParseAddr(raw.IP)
	if err != nil || address.Zone() != "" {
		return record{}, unexpected
	}
	address = address.Unmap()
	bits := address.BitLen()
	if raw.Subnet.set {
		bits = raw.Subnet.value
	}
	if bits < 0 || bits > address.BitLen() || raw.Negated.set && raw.Negated.value != 0 && raw.Negated.value != 1 {
		return record{}, unexpected
	}
	return record{id: raw.ID, prefix: netip.PrefixFrom(address, bits).Masked(), single: bits == address.BitLen(), negated: raw.Negated.value == 1, comment: raw.Comment}, nil
}

func (s *session) list() ([]record, error) {
	var out []record
	known := map[string]bool{}
	for page := 1; page <= maxPages; page++ {
		var batch []entry
		if err := s.read(s.c.aclPath()+"/entries?"+listQuery(page), &batch); err != nil {
			return nil, err
		}
		if len(batch) > pageSize {
			return nil, waf.Fail(waf.Temporary, "RESPONSE_UNEXPECTED")
		}
		for _, raw := range batch {
			item, err := s.c.normalize(raw)
			if err != nil {
				return nil, err
			}
			if !known[item.id] {
				known[item.id] = true
				out = append(out, item)
			}
		}
		if len(batch) < pageSize {
			return out, nil
		}
	}
	return nil, waf.Fail(waf.Rejected, "MEMBERSHIP_TOO_LARGE")
}

func (c *connector) look(records []record, ip netip.Addr) survey {
	ip = ip.Unmap()
	var seen survey
	best := -1
	for _, item := range records {
		if !item.prefix.Contains(ip) {
			continue
		}
		if item.single && !item.negated && c.marked(item.comment) {
			seen.ours = append(seen.ours, item)
		}
		best = max(best, item.prefix.Bits())
	}
	for _, item := range records {
		if !item.prefix.Contains(ip) || item.prefix.Bits() != best {
			continue
		}
		switch {
		case item.negated:
			seen.excepted = true
		case !item.single:
			seen.wider = true
		case !c.marked(item.comment):
			seen.foreign = true
		}
	}
	return seen
}

func (c *connector) pick(ours []record, member waf.Member) record {
	for _, item := range ours {
		if item.id == member.RemoteRef {
			return item
		}
	}
	for _, item := range ours {
		if item.comment == c.marker(member.ActionID) {
			return item
		}
	}
	return ours[0]
}

func (c *connector) request(member waf.Member) entryRequest {
	ip := member.IP.Unmap()
	return entryRequest{IP: ip.String(), Subnet: ip.BitLen(), Negated: 0, Comment: c.marker(member.ActionID)}
}

func encode(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	return bytes.TrimRight(buffer.Bytes(), "\n"), nil
}

func (c *connector) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.accept(member); err != nil {
		return waf.Status{}, err
	}
	s, err := c.open(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	records, err := s.list()
	if err != nil {
		return waf.Status{}, err
	}
	seen := c.look(records, member.IP)
	switch {
	case len(seen.ours) != 0:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: c.pick(seen.ours, member).id, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	case seen.excepted:
		return waf.Status{}, waf.Fail(waf.Rejected, "CUSTOMER_EXCEPTION")
	case seen.foreign || seen.wider:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	}
	wanted := c.request(member)
	body, err := encode(wanted)
	if err != nil {
		return waf.Status{}, err
	}
	response, err := s.call(http.MethodPost, c.aclPath()+"/entry", body)
	if err != nil {
		return waf.Status{}, err
	}
	switch {
	case response.status == http.StatusOK || response.status == http.StatusCreated:
	case response.status == http.StatusBadRequest && len(records) >= entryLimit:
		return waf.Status{}, waf.Fail(waf.Rejected, "QUOTA_EXCEEDED")
	default:
		return waf.Status{}, c.failure(response)
	}
	var created entry
	if err := decode(response.body, &created, waf.Unknown); err != nil {
		return waf.Status{}, err
	}
	made, err := c.normalize(created)
	if err != nil || !made.single || made.prefix.Addr() != member.IP.Unmap() {
		return waf.Status{}, waf.Fail(waf.Unknown, "RESPONSE_UNEXPECTED")
	}
	pending := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: made.id, Evidence: waf.EvidenceAccepted, Operation: pendingPrefix + made.id}
	var stored entry
	if err := s.read(c.aclPath()+"/entry/"+made.id, &stored); err != nil {
		return pending, nil
	}
	kept, err := c.normalize(stored)
	if err != nil || kept.id != made.id || kept.prefix != made.prefix || kept.negated || !c.marked(kept.comment) {
		return pending, nil
	}
	return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: made.id, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
}

func (c *connector) Status(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.accept(member); err != nil {
		return waf.Status{}, err
	}
	s, err := c.open(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	records, err := s.list()
	if err != nil {
		return waf.Status{}, err
	}
	seen := c.look(records, member.IP)
	awaited, waiting := strings.CutPrefix(member.Pending, pendingPrefix)
	switch {
	case len(seen.ours) != 0:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: c.pick(seen.ours, member).id, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	case waiting && entryShape.MatchString(awaited) && (member.RemoteRef == "" || member.RemoteRef == awaited):
		return waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: awaited, Evidence: waf.EvidenceAccepted, Operation: member.Pending}, nil
	case seen.excepted:
	case seen.foreign || seen.wider:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	}
	return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
}

func (c *connector) Remove(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.accept(member); err != nil {
		return waf.Status{}, err
	}
	s, err := c.open(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	records, err := s.list()
	if err != nil {
		return waf.Status{}, err
	}
	ip := member.IP.Unmap()
	seen := c.look(records, ip)
	targets := seen.ours
	foreign := waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}
	for _, item := range records {
		if member.RemoteRef == "" || item.id != member.RemoteRef {
			continue
		}
		if !item.single || item.negated || item.prefix.Addr() != ip || !c.marked(item.comment) {
			return foreign, nil
		}
		targets = []record{item}
	}
	switch {
	case len(targets) == 0 && seen.foreign && !seen.excepted:
		return foreign, nil
	case len(targets) == 0:
		return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceRemoval, CheckedAt: c.deps.Now()}, nil
	case !member.Claimed:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: c.pick(targets, member).id, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	}
	for _, item := range targets {
		response, err := s.call(http.MethodDelete, c.aclPath()+"/entry/"+item.id, nil)
		if err != nil {
			return waf.Status{}, err
		}
		if response.status != http.StatusOK && response.status != http.StatusNoContent && response.status != http.StatusNotFound {
			return waf.Status{}, c.failure(response)
		}
	}
	pending := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: targets[0].id, Evidence: waf.EvidenceAccepted, Operation: pendingPrefix + targets[0].id}
	records, err = s.list()
	if err != nil {
		return pending, nil
	}
	gone := map[string]bool{}
	for _, item := range targets {
		gone[item.id] = true
	}
	for _, item := range records {
		if gone[item.id] {
			return pending, nil
		}
	}
	return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceRemoval, CheckedAt: c.deps.Now()}, nil
}

func (c *connector) Members(ctx context.Context) ([]waf.Remote, error) {
	s, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	records, err := s.list()
	if err != nil {
		return nil, err
	}
	out := []waf.Remote{}
	for _, item := range records {
		if item.single && !item.negated && c.marked(item.comment) {
			out = append(out, waf.Remote{IP: item.prefix.Addr(), RemoteRef: item.id, Owner: waf.OwnerOurs})
		}
	}
	return out, nil
}

func (c *connector) Preview(kind string, member waf.Member) ([]waf.Step, error) {
	if err := c.accept(member); err != nil {
		return nil, err
	}
	reader := waf.Mask(map[string]string{"Fastly-Key": "-", "Accept": "application/json"})
	writer := waf.Mask(map[string]string{"Fastly-Key": "-", "Accept": "application/json", "Content-Type": "application/json"})
	list := waf.Step{Operation: kind, Method: http.MethodGet, URL: c.root + c.aclPath() + "/entries?" + listQuery(1), Headers: reader, Note: "After every full page the next page is read as well."}
	ref := member.RemoteRef
	if ref == "" {
		ref = "{acl_entry_id}"
	}
	switch kind {
	case waf.OpAdd:
		create := waf.Step{Operation: kind, Method: http.MethodPost, URL: c.root + c.aclPath() + "/entry", Headers: writer, Body: c.request(member), Note: "Sent only if the address is not in the list."}
		check := waf.Step{Operation: kind, Method: http.MethodGet, URL: c.root + c.aclPath() + "/entry/{acl_entry_id}", Headers: reader, Note: "Read again using the ID of the created entry."}
		return []waf.Step{list, create, check}, nil
	case waf.OpStatus:
		return []waf.Step{list}, nil
	case waf.OpRemove:
		drop := waf.Step{Operation: kind, Method: http.MethodDelete, URL: c.root + c.aclPath() + "/entry/" + ref, Headers: reader, Note: "Sent only for an entry that carries the owner marker and has been claimed."}
		return []waf.Step{list, drop, list}, nil
	}
	return nil, waf.Fail(waf.Rejected, "OPERATION_UNKNOWN")
}

func unreachable(err error) bool {
	switch waf.CodeOf(err) {
	case "CONNECT_FAILED", "TRANSPORT_FAILED", "RESPONSE_LOST":
		return true
	}
	return false
}

func (c *connector) Test(ctx context.Context, scope waf.Scope) (waf.Report, error) {
	report := waf.Report{Granted: []string{}, Missing: []string{}, ScopeIssues: []waf.Limit{}, Capabilities: c.Capabilities(), CheckedAt: c.deps.Now()}
	if scope.Validate() != nil {
		return report, waf.Fail(waf.Rejected, "SCOPE_INVALID")
	}
	issues := &findings{}
	finish := func(err error) (waf.Report, error) {
		report.ScopeIssues = append(report.ScopeIssues, issues.list...)
		report.ScopeOK = err == nil && report.Reachable && report.Authorized && len(report.ScopeIssues) == 0
		return report, err
	}
	s, err := c.open(ctx)
	if err != nil {
		return finish(nil)
	}
	var token struct {
		Scope    string   `json:"scope"`
		Services []string `json:"services"`
	}
	err = s.read("/tokens/self", &token)
	switch code := waf.CodeOf(err); {
	case err == nil:
		report.Reachable, report.Authorized = true, true
	case unreachable(err):
		return finish(nil)
	case code == "AUTH_REJECTED":
		report.Reachable = true
		return finish(nil)
	case code == "PERMISSION_DENIED" || code == "RESOURCE_NOT_FOUND":
		report.Reachable, report.Authorized = true, true
	default:
		report.Reachable = true
		return finish(err)
	}
	if slices.Contains(strings.Fields(token.Scope), scopeWrite) {
		report.Granted = append(report.Granted, scopeWrite)
	} else {
		report.Missing = append(report.Missing, scopeWrite)
	}
	if len(token.Services) != 0 && !slices.Contains(token.Services, c.set.service) {
		report.Missing = append(report.Missing, "service:"+c.set.service)
	}
	var service struct {
		Versions []struct {
			Number int  `json:"number"`
			Active bool `json:"active"`
		} `json:"versions"`
	}
	err = s.read("/service/"+c.set.service, &service)
	switch code := waf.CodeOf(err); {
	case err == nil:
	case code == "PERMISSION_DENIED" || code == "AUTH_REJECTED":
		issues.add("SERVICE_NOT_VERIFIED", "The service could not be read; the scope cannot be proven.")
		return finish(nil)
	case code == "RESOURCE_NOT_FOUND":
		issues.add("SERVICE_NOT_FOUND", "The configured service was not found.")
		return finish(nil)
	default:
		return finish(err)
	}
	active := 0
	for _, version := range service.Versions {
		if version.Active && version.Number > 0 {
			active = version.Number
		}
	}
	if active == 0 {
		issues.add("NO_ACTIVE_VERSION", "The service has no active version; no condition is being applied.")
		return finish(nil)
	}
	if err := c.checkVersion(s, "/service/"+c.set.service+"/version/"+strconv.Itoa(active), scope, issues); err != nil {
		return finish(err)
	}
	records, err := s.list()
	if err != nil {
		return finish(err)
	}
	report.Quota = &waf.Quota{Used: len(records), Limit: entryLimit}
	return finish(nil)
}

func (c *connector) checkVersion(s *session, base string, scope waf.Scope, issues *findings) error {
	var lists []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := s.read(base+"/acl", &lists); err != nil {
		return err
	}
	name := ""
	for _, list := range lists {
		if list.ID == c.set.acl {
			name = list.Name
		}
	}
	switch {
	case name == "":
		issues.add("ACL_NOT_IN_ACTIVE_VERSION", "The access list is not defined in the service's active version.")
	case !aclNameShape.MatchString(name):
		issues.add("ACL_NAME_NOT_PROVABLE", "The access list name contains a space; its name in VCL cannot be proven.")
		name = ""
	}
	var conditions []struct {
		Name      string `json:"name"`
		Statement string `json:"statement"`
		Type      string `json:"type"`
	}
	if err := s.read(base+"/condition", &conditions); err != nil {
		return err
	}
	found := false
	for _, condition := range conditions {
		if condition.Name != c.set.condition {
			if mentions(condition.Statement, name) {
				issues.add("LIST_SHARED", "The access list is also used by another condition.")
			}
			continue
		}
		found = true
		if !strings.EqualFold(condition.Type, "REQUEST") {
			issues.add("CONDITION_TYPE_UNSUPPORTED", "The condition is not of request type.")
		}
		inspect(condition.Statement, name, scope, issues)
	}
	if !found {
		issues.add("CONDITION_NOT_FOUND", "The configured condition is not in the active version.")
	}
	var responses []struct {
		Status           loose  `json:"status"`
		RequestCondition string `json:"request_condition"`
		CacheCondition   string `json:"cache_condition"`
	}
	if err := s.read(base+"/response_object", &responses); err != nil {
		return err
	}
	denies := false
	for _, response := range responses {
		denies = denies || response.RequestCondition == c.set.condition && response.CacheCondition == "" && response.Status.value >= 400 && response.Status.value <= 499
	}
	if !denies {
		issues.add("CONDITION_NOT_ENFORCED", "There is no response object with a 4xx status code bound to the condition; the condition does not deny the request.")
	}
	var snippets []struct {
		Content string `json:"content"`
	}
	if err := s.read(base+"/snippet", &snippets); err != nil {
		return err
	}
	for _, snippet := range snippets {
		if mentions(snippet.Content, name) {
			issues.add("LIST_SHARED", "The access list is also used in a VCL snippet.")
		}
	}
	var files []struct {
		Main    bool   `json:"main"`
		Content string `json:"content"`
	}
	if err := s.read(base+"/vcl", &files); err != nil {
		return err
	}
	for _, file := range files {
		if file.Main {
			issues.add("CUSTOM_VCL_PRESENT", "The service has a custom main VCL; it cannot be proven that the condition runs.")
		}
		if mentions(file.Content, name) {
			issues.add("LIST_SHARED", "The access list is also used inside custom VCL.")
		}
	}
	return nil
}

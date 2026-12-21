package gcarmor

import (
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
	"time"

	"wafcore/internal/waf"
)

const (
	Provider = "google_cloud_armor"

	networkSecurityRoot = "https://networksecurity.googleapis.com"
	computeRoot         = "https://compute.googleapis.com"
	defaultPriority     = 2147483647
	pollAttempts        = 5
	pollGap             = 250 * time.Millisecond
	referencePages      = 50
	policyFields        = "name,type,rules(priority,action,preview,match(expr(expression)))"

	permissionGet    = "networksecurity.addressGroups.get"
	permissionUpdate = "networksecurity.addressGroups.update"
	permissionOps    = "networksecurity.operations.get"
	permissionPolicy = "compute.securityPolicies.get"
	permissionTier   = "compute.projects.get"
)

var (
	projectShape   = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	groupShape     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,62}$`)
	policyShape    = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`)
	priorityShape  = regexp.MustCompile(`^(0|[1-9][0-9]{0,9})$`)
	operationShape = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
)

func init() {
	waf.Register(Provider, New)
}

type settings struct {
	project     string
	location    string
	group       string
	policy      string
	priority    int64
	identityRef string
}

type connector struct {
	cfg      waf.Config
	deps     waf.Deps
	set      settings
	network  string
	compute  string
	tokenURL string
	auth     tokenCache
	pause    func(ctx context.Context, wait time.Duration) error
}

type addressGroup struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Items    []string `json:"items"`
	Capacity int      `json:"capacity"`
	Purpose  []string `json:"purpose"`
}

type operation struct {
	Name  string `json:"name"`
	Done  bool   `json:"done"`
	Error *struct {
		Code int `json:"code"`
	} `json:"error"`
}

type itemsRequest struct {
	Items     []string `json:"items"`
	RequestID string   `json:"requestId"`
}

type sighting struct {
	exact string
	wider bool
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
	keys := []string{"project", "location", "group_name", "policy", "priority", "identity_ref"}
	if len(cfg.Settings) != len(keys) {
		return nil, errors.New("Cloud Armor settings must be exactly project, location, group_name, policy, priority and identity_ref")
	}
	for _, key := range keys {
		if cfg.Settings[key] == "" {
			return nil, errors.New("missing Cloud Armor setting: " + key)
		}
	}
	set := settings{project: cfg.Settings["project"], location: cfg.Settings["location"], group: cfg.Settings["group_name"], policy: cfg.Settings["policy"], identityRef: cfg.Settings["identity_ref"]}
	if !projectShape.MatchString(set.project) {
		return nil, errors.New("project can only be a project ID; organization scope is not supported")
	}
	if set.location != "global" {
		return nil, errors.New("location can only be global; address groups are used only in global backend policies")
	}
	if !groupShape.MatchString(set.group) || !policyShape.MatchString(set.policy) {
		return nil, errors.New("group_name or policy format is invalid")
	}
	if !priorityShape.MatchString(cfg.Settings["priority"]) {
		return nil, errors.New("priority must be an integer between 0 and 2147483646")
	}
	priority, err := strconv.ParseInt(cfg.Settings["priority"], 10, 64)
	if err != nil || priority >= defaultPriority {
		return nil, errors.New("priority must be an integer between 0 and 2147483646")
	}
	set.priority = priority
	if !waf.SecretRef(set.identityRef) {
		return nil, errors.New("identity_ref can only be an agent vault reference")
	}
	c := &connector{cfg: cfg, deps: deps, set: set, network: networkSecurityRoot, compute: computeRoot, tokenURL: tokenEndpoint, pause: wait}
	if deps.Endpoint != "" {
		root, err := url.Parse(deps.Endpoint)
		if err != nil || root.Scheme != "http" && root.Scheme != "https" || root.Host == "" || root.RawQuery != "" || root.Fragment != "" || root.User != nil {
			return nil, errors.New("local endpoint address is invalid")
		}
		base := strings.TrimRight(deps.Endpoint, "/")
		c.network, c.compute, c.tokenURL = base, base, base+"/token"
	}
	return c, nil
}

func (c *connector) Provider() string { return Provider }

func (c *connector) Account() string { return Provider + ":" + c.set.project }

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
			{Code: "CLOUD_ARMOR_ENTERPRISE_REQUIRED", Detail: "Address groups can be created and modified only in projects enrolled in Cloud Armor Enterprise."},
			{Code: "GLOBAL_BACKEND_POLICY_ONLY", Detail: "Address groups can be used only in global backend security policies; edge and regional policies are not supported."},
			{Code: "PROJECT_SCOPE_ONLY", Detail: "Only project-scoped address groups are supported; organization-scoped groups and hierarchical policies are out of scope."},
			{Code: "SINGLE_ADDRESS_FAMILY", Detail: "An address group holds only IPv4 or only IPv6; the other family needs a separate group and connection."},
			{Code: "NO_ENTRY_METADATA", Detail: "There is no per-item description field; ownership is proven only by the local record and member listing is not supported."},
			{Code: "PROVIDER_EXPIRY_NOT_SUPPORTED", Detail: "Items do not expire on their own at the provider; the agent deletes them when the duration expires."},
			{Code: "GROUP_SIZE_BOUNDED", Detail: "If the group response exceeds the 1 MiB limit the operation is rejected; a dedicated group should be kept below roughly 40,000 items."},
			{Code: "POLICY_ATTACHMENT_NOT_VERIFIED", Detail: "Whether the policy is attached to the backend service serving this hostname is not inspected."},
		},
		Permissions: []string{permissionGet, permissionUpdate, permissionOps, permissionPolicy, permissionTier},
	}
}

func (c *connector) groupName() string {
	return "projects/" + c.set.project + "/locations/" + c.set.location + "/addressGroups/" + c.set.group
}

func (c *connector) groupURL() string { return c.network + "/v1/" + c.groupName() }

func (c *connector) operationPrefix() string {
	return "projects/" + c.set.project + "/locations/" + c.set.location + "/operations/"
}

func (c *connector) policyPath() string {
	return "/projects/" + c.set.project + "/global/securityPolicies/" + c.set.policy
}

func (c *connector) accept(member waf.Member) error {
	if member.Validate() != nil {
		return waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if member.Scope != c.cfg.Scope {
		return waf.Fail(waf.Rejected, "SCOPE_MISMATCH")
	}
	return nil
}

func (c *connector) ours(member waf.Member, ref string) bool {
	return member.Claimed && (member.RemoteRef == "" || member.RemoteRef == ref)
}

func (c *connector) readGroup(ctx context.Context) (addressGroup, error) {
	response, err := c.authorized(ctx, http.MethodGet, c.groupURL(), nil)
	if err != nil {
		return addressGroup{}, err
	}
	if response.status != http.StatusOK {
		return addressGroup{}, c.failure(response)
	}
	var group addressGroup
	if err := decode(response.body, &group, waf.Temporary); err != nil {
		return addressGroup{}, err
	}
	if group.Name == "" {
		return addressGroup{}, waf.Fail(waf.Temporary, "RESPONSE_MALFORMED")
	}
	return group, nil
}

func parseItem(text string) (netip.Prefix, bool) {
	if strings.Contains(text, "/") {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return netip.Prefix{}, false
		}
		return prefix.Masked(), true
	}
	address, err := netip.ParseAddr(text)
	if err != nil || address.Zone() != "" {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(address, address.BitLen()), true
}

func locate(items []string, ip netip.Addr) (sighting, error) {
	ip = ip.Unmap()
	single := netip.PrefixFrom(ip, ip.BitLen())
	var seen sighting
	for _, item := range items {
		prefix, ok := parseItem(item)
		if !ok {
			return sighting{}, waf.Fail(waf.Rejected, "MEMBERSHIP_UNREADABLE")
		}
		switch {
		case prefix == single:
			if seen.exact == "" {
				seen.exact = item
			}
		case prefix.Contains(ip):
			seen.wider = true
		}
	}
	return seen, nil
}

func family(kind string, ip netip.Addr) bool {
	return strings.EqualFold(kind, "IPV4") == ip.Unmap().Is4() && (strings.EqualFold(kind, "IPV4") || strings.EqualFold(kind, "IPV6"))
}

func (c *connector) mutate(ctx context.Context, verb, item string, member waf.Member) (operation, error) {
	body, err := json.Marshal(itemsRequest{Items: []string{item}, RequestID: requestID(c.groupName(), verb, member.OperationID, c.deps.Now())})
	if err != nil {
		return operation{}, waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	response, err := c.authorized(ctx, http.MethodPost, c.groupURL()+":"+verb, body)
	if err != nil {
		return operation{}, err
	}
	if response.status != http.StatusOK {
		return operation{}, c.failure(response)
	}
	var op operation
	if err := decode(response.body, &op, waf.Unknown); err != nil {
		return operation{}, err
	}
	if !c.known(op.Name) {
		return operation{}, waf.Fail(waf.Unknown, "RESPONSE_MALFORMED")
	}
	return op, nil
}

func (c *connector) known(name string) bool {
	id, ok := strings.CutPrefix(name, c.operationPrefix())
	return ok && operationShape.MatchString(id)
}

func (c *connector) readOperation(ctx context.Context, name string) (operation, error) {
	response, err := c.authorized(ctx, http.MethodGet, c.network+"/v1/"+name, nil)
	if err != nil {
		return operation{}, err
	}
	if response.status != http.StatusOK {
		return operation{}, c.failure(response)
	}
	var op operation
	if err := decode(response.body, &op, waf.Temporary); err != nil {
		return operation{}, err
	}
	return op, nil
}

func operationFailure(code int) error {
	switch code {
	case 8:
		return waf.Fail(waf.Rejected, "QUOTA_EXCEEDED")
	case 7, 16:
		return waf.Fail(waf.Auth, "OPERATION_DENIED")
	case 10:
		return waf.Fail(waf.Conflict, "OPERATION_ABORTED")
	case 4, 13, 14:
		return waf.Fail(waf.Temporary, "OPERATION_UNAVAILABLE")
	}
	return waf.Fail(waf.Rejected, "OPERATION_FAILED")
}

func (c *connector) settle(ctx context.Context, op operation) (bool, error) {
	for attempt := range pollAttempts {
		if op.Done {
			if op.Error != nil {
				return false, operationFailure(op.Error.Code)
			}
			return true, nil
		}
		if attempt > 0 && c.pause(ctx, pollGap<<(attempt-1)) != nil {
			return false, nil
		}
		polled, err := c.readOperation(ctx, op.Name)
		if err != nil {
			return false, nil
		}
		polled.Name = op.Name
		op = polled
	}
	if op.Done && op.Error != nil {
		return false, operationFailure(op.Error.Code)
	}
	return op.Done, nil
}

func (c *connector) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.accept(member); err != nil {
		return waf.Status{}, err
	}
	group, err := c.readGroup(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	if !family(group.Type, member.IP) {
		return waf.Status{}, waf.Fail(waf.Unsupported, "ADDRESS_FAMILY_MISMATCH")
	}
	seen, err := locate(group.Items, member.IP)
	if err != nil {
		return waf.Status{}, err
	}
	ref := waf.Prefix(member.IP)
	if seen.exact != "" && c.ours(member, ref) {
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: ref, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	}
	if seen.exact != "" || seen.wider {
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	}
	if len(group.Items) >= group.Capacity {
		return waf.Status{}, waf.Fail(waf.Rejected, "QUOTA_EXCEEDED")
	}
	op, err := c.mutate(ctx, "addItems", ref, member)
	if err != nil {
		return waf.Status{}, err
	}
	pending := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: ref, Evidence: waf.EvidenceAccepted, Operation: op.Name}
	done, err := c.settle(ctx, op)
	if err != nil {
		return waf.Status{}, err
	}
	if !done {
		return pending, nil
	}
	group, err = c.readGroup(ctx)
	if err != nil {
		return pending, nil
	}
	if seen, err = locate(group.Items, member.IP); err != nil || seen.exact == "" {
		return pending, nil
	}
	return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: ref, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
}

func (c *connector) Status(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.accept(member); err != nil {
		return waf.Status{}, err
	}
	ref := waf.Prefix(member.IP)
	owner := waf.OwnerUnknown
	if c.ours(member, ref) {
		owner = waf.OwnerOurs
	}
	if c.known(member.Pending) {
		op, err := c.readOperation(ctx, member.Pending)
		switch {
		case err != nil && waf.CodeOf(err) != "RESOURCE_NOT_FOUND":
			return waf.Status{}, err
		case err == nil && !op.Done:
			return waf.Status{Presence: waf.Pending, Owner: owner, RemoteRef: ref, Evidence: waf.EvidenceAccepted, Operation: member.Pending}, nil
		case err == nil && op.Error != nil:
			return waf.Status{}, operationFailure(op.Error.Code)
		}
	}
	group, err := c.readGroup(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	seen, err := locate(group.Items, member.IP)
	if err != nil {
		return waf.Status{}, err
	}
	switch {
	case seen.exact != "":
		return waf.Status{Presence: waf.Present, Owner: owner, RemoteRef: ref, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	case seen.wider:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	}
	return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
}

func (c *connector) Remove(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.accept(member); err != nil {
		return waf.Status{}, err
	}
	group, err := c.readGroup(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	seen, err := locate(group.Items, member.IP)
	if err != nil {
		return waf.Status{}, err
	}
	ref := waf.Prefix(member.IP)
	if seen.exact == "" {
		return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceRemoval, CheckedAt: c.deps.Now()}, nil
	}
	if !c.ours(member, ref) {
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	}
	op, err := c.mutate(ctx, "removeItems", seen.exact, member)
	if err != nil {
		return waf.Status{}, err
	}
	pending := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: ref, Evidence: waf.EvidenceAccepted, Operation: op.Name}
	done, err := c.settle(ctx, op)
	if err != nil {
		return waf.Status{}, err
	}
	if !done {
		return pending, nil
	}
	group, err = c.readGroup(ctx)
	if err != nil {
		return pending, nil
	}
	if seen, err = locate(group.Items, member.IP); err != nil || seen.exact != "" {
		return pending, nil
	}
	return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceRemoval, CheckedAt: c.deps.Now()}, nil
}

func (c *connector) Members(context.Context) ([]waf.Remote, error) {
	return nil, waf.Fail(waf.Unsupported, "MEMBER_LISTING_NOT_SUPPORTED")
}

func (c *connector) Preview(kind string, member waf.Member) ([]waf.Step, error) {
	if err := c.accept(member); err != nil {
		return nil, err
	}
	bearer := waf.Mask(map[string]string{"Authorization": "Bearer -", "Accept": "application/json"})
	writer := waf.Mask(map[string]string{"Authorization": "Bearer -", "Accept": "application/json", "Content-Type": "application/json"})
	ref := waf.Prefix(member.IP)
	token := waf.Step{Operation: kind, Method: http.MethodPost, URL: c.tokenURL, Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, Body: map[string]string{"grant_type": tokenGrant, "assertion": "[REDACTED]"}, Note: "Sent only if no valid access token is cached."}
	read := waf.Step{Operation: kind, Method: http.MethodGet, URL: c.groupURL(), Headers: bearer}
	poll := waf.Step{Operation: kind, Method: http.MethodGet, URL: c.network + "/v1/" + c.operationPrefix() + "{operation}", Headers: bearer, Note: "Polled a limited number of times until the operation is done."}
	switch kind {
	case waf.OpAdd:
		write := waf.Step{Operation: kind, Method: http.MethodPost, URL: c.groupURL() + ":addItems", Headers: writer, Body: itemsRequest{Items: []string{ref}, RequestID: requestID(c.groupName(), "addItems", member.OperationID, c.deps.Now())}, Note: "Sent only if the address is not in the group."}
		return []waf.Step{token, read, write, poll, read}, nil
	case waf.OpStatus:
		return []waf.Step{token, read}, nil
	case waf.OpRemove:
		write := waf.Step{Operation: kind, Method: http.MethodPost, URL: c.groupURL() + ":removeItems", Headers: writer, Body: itemsRequest{Items: []string{ref}, RequestID: requestID(c.groupName(), "removeItems", member.OperationID, c.deps.Now())}, Note: "Sent only if the claimed single entry is still in the group; the item is written in the form in which it is stored in the group."}
		return []waf.Step{token, read, write, poll, read}, nil
	}
	return nil, waf.Fail(waf.Rejected, "OPERATION_UNKNOWN")
}

func unreachable(err error) bool {
	switch waf.CodeOf(err) {
	case "CONNECT_FAILED", "TRANSPORT_FAILED", "TOKEN_UNAVAILABLE", "RESPONSE_LOST":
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
	denied := func(err error) bool { return waf.CodeOf(err) == "PERMISSION_DENIED" }
	group, err := c.readGroup(ctx)
	switch {
	case err == nil:
		report.Reachable, report.Authorized = true, true
		report.Granted = append(report.Granted, permissionGet)
	case unreachable(err):
		return finish(nil)
	case waf.CodeOf(err) == "SECRET_UNAVAILABLE" || waf.CodeOf(err) == "IDENTITY_INVALID":
		return finish(nil)
	case waf.CodeOf(err) == "IDENTITY_REJECTED" || waf.CodeOf(err) == "AUTH_REJECTED":
		report.Reachable = true
		return finish(nil)
	case denied(err):
		report.Reachable, report.Authorized = true, true
		report.Missing = append(report.Missing, permissionGet)
		issues.add("GROUP_NOT_VERIFIED", "The address group could not be read; the scope cannot be proven.")
		return finish(nil)
	case waf.CodeOf(err) == "RESOURCE_NOT_FOUND":
		report.Reachable, report.Authorized = true, true
		issues.add("GROUP_NOT_FOUND", "The configured address group was not found.")
		return finish(nil)
	default:
		report.Reachable = true
		return finish(err)
	}
	report.Quota = &waf.Quota{Used: len(group.Items), Limit: group.Capacity}
	report.Capabilities.IPv4 = strings.EqualFold(group.Type, "IPV4")
	report.Capabilities.IPv6 = strings.EqualFold(group.Type, "IPV6")
	if group.Name != c.groupName() {
		issues.add("GROUP_SCOPE_MIXED", "The returned address group is not the configured project-scoped group.")
	}
	if !slices.Contains(group.Purpose, "CLOUD_ARMOR") {
		issues.add("GROUP_PURPOSE_UNSUPPORTED", "The address group's purpose does not include CLOUD_ARMOR.")
	}
	if !report.Capabilities.IPv4 && !report.Capabilities.IPv6 {
		issues.add("GROUP_TYPE_UNKNOWN", "The address group's type could not be read as IPv4 or IPv6.")
	}
	if group.Capacity <= 0 {
		issues.add("GROUP_CAPACITY_UNKNOWN", "The address group's capacity could not be read.")
	}
	if err := c.checkWrite(ctx, &report); err != nil {
		return finish(err)
	}
	if err := c.checkPolicy(ctx, scope, &report, issues); err != nil {
		return finish(err)
	}
	if err := c.checkReferences(ctx, issues); err != nil {
		return finish(err)
	}
	if err := c.checkTier(ctx, &report, issues); err != nil {
		return finish(err)
	}
	return finish(nil)
}

func (c *connector) checkWrite(ctx context.Context, report *waf.Report) error {
	body, _ := json.Marshal(map[string][]string{"permissions": {permissionGet, permissionUpdate}})
	response, err := c.authorized(ctx, http.MethodPost, c.groupURL()+":testIamPermissions", body)
	if err != nil {
		return err
	}
	var granted struct {
		Permissions []string `json:"permissions"`
	}
	switch {
	case response.status == http.StatusForbidden:
	case response.status != http.StatusOK:
		return c.failure(response)
	default:
		if err := decode(response.body, &granted, waf.Temporary); err != nil {
			return err
		}
	}
	if slices.Contains(granted.Permissions, permissionUpdate) {
		report.Granted = append(report.Granted, permissionUpdate)
	} else {
		report.Missing = append(report.Missing, permissionUpdate)
	}
	return nil
}

func (c *connector) checkPolicy(ctx context.Context, scope waf.Scope, report *waf.Report, issues *findings) error {
	target := c.compute + "/compute/v1" + c.policyPath() + "?fields=" + url.QueryEscape(policyFields)
	response, err := c.authorized(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	switch response.status {
	case http.StatusOK:
	case http.StatusForbidden:
		report.Missing = append(report.Missing, permissionPolicy)
		issues.add("RULE_NOT_VERIFIED", "The security policy could not be read; the rule binding cannot be proven.")
		return nil
	case http.StatusNotFound:
		report.Granted = append(report.Granted, permissionPolicy)
		issues.add("POLICY_NOT_FOUND", "The configured security policy was not found.")
		return nil
	default:
		return c.failure(response)
	}
	report.Granted = append(report.Granted, permissionPolicy)
	var policy struct {
		Type  string `json:"type"`
		Rules []struct {
			Priority *int64 `json:"priority"`
			Action   string `json:"action"`
			Preview  bool   `json:"preview"`
			Match    struct {
				Expr struct {
					Expression string `json:"expression"`
				} `json:"expr"`
			} `json:"match"`
		} `json:"rules"`
	}
	if err := decode(response.body, &policy, waf.Temporary); err != nil {
		return err
	}
	if policy.Type != "" && policy.Type != "CLOUD_ARMOR" {
		issues.add("POLICY_TYPE_UNSUPPORTED", "The policy is not of the global backend (CLOUD_ARMOR) type; address groups cannot be used here.")
	}
	found := false
	for _, rule := range policy.Rules {
		if rule.Priority == nil {
			return waf.Fail(waf.Temporary, "RESPONSE_MALFORMED")
		}
		expression := rule.Match.Expr.Expression
		if *rule.Priority != c.set.priority {
			if mentions(expression, c.set.group) {
				issues.add("LIST_SHARED", "The address group is also used by another rule in the same policy.")
			}
			continue
		}
		found = true
		if !strings.HasPrefix(rule.Action, "deny(") {
			issues.add("RULE_NOT_DENY", "The rule's action is not deny.")
		}
		if rule.Preview {
			issues.add("RULE_PREVIEW_ONLY", "The rule is in preview mode; the action is not enforced.")
		}
		if expression == "" {
			issues.add("RULE_EXPRESSION_MISSING", "The rule does not use a custom expression; it is not bound to the address group and the scope.")
			continue
		}
		inspect(expression, c.set.group, scope, issues)
	}
	if !found {
		issues.add("RULE_NOT_FOUND", "The policy has no rule at the configured priority.")
	}
	return nil
}

func (c *connector) checkReferences(ctx context.Context, issues *findings) error {
	token := ""
	for range referencePages {
		target := c.groupURL() + ":listReferences"
		if token != "" {
			target += "?pageToken=" + url.QueryEscape(token)
		}
		response, err := c.authorized(ctx, http.MethodGet, target, nil)
		if err != nil {
			return err
		}
		if response.status == http.StatusForbidden {
			issues.add("REFERENCES_NOT_VERIFIED", "The resources using the address group could not be read; sharing cannot be proven.")
			return nil
		}
		if response.status != http.StatusOK {
			return c.failure(response)
		}
		var page struct {
			References []struct {
				FirewallPolicy string `json:"firewallPolicy"`
				SecurityPolicy string `json:"securityPolicy"`
				RulePriority   *int64 `json:"rulePriority"`
			} `json:"addressGroupReferences"`
			Next string `json:"nextPageToken"`
		}
		if err := decode(response.body, &page, waf.Temporary); err != nil {
			return err
		}
		for _, reference := range page.References {
			own := reference.FirewallPolicy == "" && (reference.SecurityPolicy == strings.TrimPrefix(c.policyPath(), "/") || strings.HasSuffix(reference.SecurityPolicy, c.policyPath()))
			if !own || reference.RulePriority != nil && *reference.RulePriority != c.set.priority {
				issues.add("LIST_SHARED", "The address group is also used by another policy or rule.")
			}
		}
		if page.Next == "" {
			return nil
		}
		token = page.Next
	}
	return waf.Fail(waf.Rejected, "REFERENCES_TOO_MANY")
}

func (c *connector) checkTier(ctx context.Context, report *waf.Report, issues *findings) error {
	response, err := c.authorized(ctx, http.MethodGet, c.compute+"/compute/v1/projects/"+c.set.project+"?fields=cloudArmorTier", nil)
	if err != nil {
		return err
	}
	switch response.status {
	case http.StatusOK:
	case http.StatusForbidden:
		report.Missing = append(report.Missing, permissionTier)
		issues.add("ENTERPRISE_NOT_VERIFIED", "The project's Cloud Armor tier could not be read; Enterprise enrollment cannot be proven.")
		return nil
	default:
		return c.failure(response)
	}
	report.Granted = append(report.Granted, permissionTier)
	var project struct {
		Tier string `json:"cloudArmorTier"`
	}
	if err := decode(response.body, &project, waf.Temporary); err != nil {
		return err
	}
	if project.Tier == "" {
		project.Tier = "CA_STANDARD"
	}
	report.Plan = project.Tier
	if !strings.HasPrefix(project.Tier, "CA_ENTERPRISE") {
		issues.add("ENTERPRISE_REQUIRED", "The project is not enrolled in Cloud Armor Enterprise; address groups cannot be modified.")
	}
	return nil
}

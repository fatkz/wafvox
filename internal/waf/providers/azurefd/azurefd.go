package azurefd

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"wafcore/internal/waf"
)

const (
	Provider = "azure_front_door"

	managementRoot    = "https://management.azure.com"
	loginRoot         = "https://login.microsoftonline.com"
	apiVersion        = "2026-04-01"
	cdnAPIVersion     = "2026-10-01"
	classicAPIVersion = "2019-05-01"
	valueLimit        = 600
	pollAttempts      = 4
	pollGap           = 500 * time.Millisecond
	linkBudget        = 32
	pendingMark       = "provisioning"

	permissionRead     = "Microsoft.Network/frontDoorWebApplicationFirewallPolicies/read"
	permissionWrite    = "Microsoft.Network/frontDoorWebApplicationFirewallPolicies/write"
	permissionSecurity = "Microsoft.Cdn/profiles/securityPolicies/read"
	permissionDomains  = "Microsoft.Cdn/profiles/customDomains/read"
	permissionEndpoint = "Microsoft.Cdn/profiles/afdEndpoints/read"
	permissionClassic  = "Microsoft.Network/frontDoors/frontendEndpoints/read"
)

var (
	guidShape     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	groupShape    = regexp.MustCompile(`^[A-Za-z0-9._()-]{0,89}[A-Za-z0-9_()-]$`)
	nameShape     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,127}$`)
	resourceHead  = `(?i)^/subscriptions/[0-9a-f-]{36}/resourcegroups/[a-z0-9._()-]{1,90}/providers/`
	securityShape = regexp.MustCompile(resourceHead + `microsoft\.cdn/profiles/[a-z0-9-]{1,260}/securitypolicies/[a-z0-9-]{1,260}$`)
	domainShape   = regexp.MustCompile(resourceHead + `microsoft\.cdn/profiles/[a-z0-9-]{1,260}/(customdomains|afdendpoints)/[a-z0-9-]{1,260}$`)
	classicShape  = regexp.MustCompile(resourceHead + `microsoft\.network/frontdoors/[a-z0-9-]{1,90}/frontendendpoints/[a-z0-9-]{1,255}$`)
)

func init() {
	waf.Register(Provider, New)
}

type settings struct {
	tenant        string
	subscription  string
	resourceGroup string
	policy        string
	rule          string
	identityRef   string
}

type connector struct {
	cfg      waf.Config
	deps     waf.Deps
	set      settings
	root     string
	tokenURL string
	auth     tokenCache
	pause    func(ctx context.Context, wait time.Duration) error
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
	keys := []string{"tenant", "subscription", "resource_group", "policy_name", "rule_name", "identity_ref"}
	if len(cfg.Settings) != len(keys) {
		return nil, errors.New("Front Door settings must be exactly tenant, subscription, resource_group, policy_name, rule_name and identity_ref")
	}
	for _, key := range keys {
		if cfg.Settings[key] == "" {
			return nil, errors.New("missing Front Door setting: " + key)
		}
	}
	set := settings{tenant: strings.ToLower(cfg.Settings["tenant"]), subscription: strings.ToLower(cfg.Settings["subscription"]), resourceGroup: cfg.Settings["resource_group"], policy: cfg.Settings["policy_name"], rule: cfg.Settings["rule_name"], identityRef: cfg.Settings["identity_ref"]}
	if !guidShape.MatchString(set.tenant) || !guidShape.MatchString(set.subscription) {
		return nil, errors.New("tenant and subscription must be in GUID format")
	}
	if !groupShape.MatchString(set.resourceGroup) {
		return nil, errors.New("resource_group format is invalid")
	}
	if !nameShape.MatchString(set.policy) || !nameShape.MatchString(set.rule) {
		return nil, errors.New("policy_name and rule_name must start with a letter and contain only letters and digits")
	}
	if !waf.SecretRef(set.identityRef) {
		return nil, errors.New("identity_ref can only be an agent vault reference")
	}
	c := &connector{cfg: cfg, deps: deps, set: set, root: managementRoot, tokenURL: loginRoot + "/" + set.tenant + "/oauth2/v2.0/token", pause: wait}
	if deps.Endpoint != "" {
		root, err := url.Parse(deps.Endpoint)
		if err != nil || root.Scheme != "http" && root.Scheme != "https" || root.Host == "" || root.RawQuery != "" || root.Fragment != "" || root.User != nil {
			return nil, errors.New("local endpoint address is invalid")
		}
		c.root = strings.TrimRight(deps.Endpoint, "/")
		c.tokenURL = c.root + "/" + set.tenant + "/oauth2/v2.0/token"
	}
	return c, nil
}

func (c *connector) Provider() string { return Provider }

func (c *connector) Account() string {
	return Provider + ":" + c.set.subscription + ":" + c.set.policy
}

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
			{Code: "WHOLE_POLICY_WRITE", Detail: "To add a value the whole policy is written back with If-Match; concurrent writes to the same policy come back as conflicts."},
			{Code: "NO_ENTRY_METADATA", Detail: "There is no per-value description field; ownership is proven only by the local record and member listing is not supported."},
			{Code: "IP_RANGE_LIMIT", Detail: "A match condition holds at most 600 address ranges."},
			{Code: "PLACEHOLDER_VALUE_REQUIRED", Detail: "The IPMatch list must contain a permanent placeholder value owned by the customer; the provider may reject deleting the last value."},
			{Code: "PROPAGATION_DELAY", Detail: "Policy changes propagate to edge locations within minutes; membership evidence does not show propagation."},
			{Code: "PROVIDER_EXPIRY_NOT_SUPPORTED", Detail: "Values do not expire on their own at the provider; the agent deletes them when the duration expires."},
			{Code: "WRITE_PERMISSION_NOT_VERIFIED", Detail: "Write permission cannot be proven by a read-only probe; it is tested on the first write."},
		},
		Permissions: []string{permissionRead, permissionWrite, permissionSecurity, permissionDomains, permissionEndpoint, permissionClassic},
	}
}

func (c *connector) policyID() string {
	return "/subscriptions/" + c.set.subscription + "/resourceGroups/" + c.set.resourceGroup + "/providers/Microsoft.Network/FrontDoorWebApplicationFirewallPolicies/" + c.set.policy
}

func (c *connector) policyURL() string {
	return c.root + c.policyID() + "?api-version=" + apiVersion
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

func (c *connector) readPolicy(ctx context.Context) (document, error) {
	response, err := c.authorized(ctx, http.MethodGet, c.policyURL(), nil, nil)
	if err != nil {
		return document{}, err
	}
	if response.status != http.StatusOK {
		return document{}, c.failure(response)
	}
	raw, ok := parseDocument(response.body)
	if !ok {
		return document{}, waf.Fail(waf.Temporary, "RESPONSE_MALFORMED")
	}
	doc := document{raw: raw, etag: text(raw["etag"])}
	if doc.etag == "" {
		doc.etag = response.header.Get("ETag")
	}
	if doc.properties() == nil {
		return document{}, waf.Fail(waf.Temporary, "RESPONSE_MALFORMED")
	}
	return doc, nil
}

func (c *connector) write(ctx context.Context, doc document) (string, error) {
	body, err := writable(doc.raw)
	if err != nil {
		return "", err
	}
	response, err := c.authorized(ctx, http.MethodPut, c.policyURL(), map[string]string{"Content-Type": "application/json", "If-Match": doc.etag}, body)
	if err != nil {
		return "", err
	}
	switch response.status {
	case http.StatusOK, http.StatusCreated, http.StatusAccepted:
	default:
		return "", c.failure(response)
	}
	raw, ok := parseDocument(response.body)
	if !ok {
		return "Accepted", nil
	}
	state := document{raw: raw}.state()
	if state == "" && response.status == http.StatusAccepted {
		state = "Accepted"
	}
	return state, nil
}

func (c *connector) conclude(ctx context.Context, member waf.Member, state string, adding bool) (waf.Status, error) {
	ref := waf.Prefix(member.IP)
	pending := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: ref, Evidence: waf.EvidenceAccepted, Operation: pendingMark}
	for attempt := range pollAttempts + 1 {
		if busy(state) {
			if attempt == pollAttempts || c.pause(ctx, pollGap<<attempt) != nil {
				return pending, nil
			}
		}
		doc, err := c.readPolicy(ctx)
		if err != nil {
			return pending, nil
		}
		state = doc.state()
		if busy(state) {
			continue
		}
		if state == "Failed" || state == "Canceled" {
			return waf.Status{}, waf.Fail(waf.Temporary, "PROVISIONING_FAILED")
		}
		seen, err := locate(doc.rule(c.set.rule), member.IP)
		if err != nil {
			return pending, nil
		}
		switch {
		case adding && seen.holder != nil:
			return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: ref, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
		case !adding && seen.holder == nil:
			return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceRemoval, CheckedAt: c.deps.Now()}, nil
		}
		return waf.Status{}, waf.Fail(waf.Conflict, "WRITE_NOT_VISIBLE")
	}
	return pending, nil
}

func (c *connector) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.accept(member); err != nil {
		return waf.Status{}, err
	}
	doc, err := c.readPolicy(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	bound := inspect(doc.rule(c.set.rule), c.cfg.Scope)
	if len(bound.hard.list) != 0 {
		return waf.Status{}, waf.Fail(waf.Rejected, "SCOPE_NOT_BOUND")
	}
	seen, err := locate(doc.rule(c.set.rule), member.IP)
	if err != nil {
		return waf.Status{}, err
	}
	ref := waf.Prefix(member.IP)
	inFlight := busy(doc.state())
	switch {
	case seen.holder != nil && c.ours(member, ref) && inFlight:
		return waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: ref, Evidence: waf.EvidenceAccepted, Operation: pendingMark}, nil
	case seen.holder != nil && c.ours(member, ref):
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: ref, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	case seen.holder != nil || seen.wider:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	case inFlight:
		return waf.Status{}, waf.Fail(waf.Conflict, "PROVISIONING_IN_PROGRESS")
	case doc.etag == "":
		return waf.Status{}, waf.Fail(waf.Unsupported, "CONCURRENCY_NOT_GUARANTEED")
	}
	list := items(bound.condition["matchValue"])
	if len(list) >= valueLimit {
		return waf.Status{}, waf.Fail(waf.Rejected, "QUOTA_EXCEEDED")
	}
	bound.condition["matchValue"] = append(slices.Clone(list), ref)
	state, err := c.write(ctx, doc)
	if err != nil {
		return waf.Status{}, err
	}
	return c.conclude(ctx, member, state, true)
}

func (c *connector) Status(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.accept(member); err != nil {
		return waf.Status{}, err
	}
	doc, err := c.readPolicy(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	seen, err := locate(doc.rule(c.set.rule), member.IP)
	if err != nil {
		return waf.Status{}, err
	}
	ref := waf.Prefix(member.IP)
	owner := waf.OwnerUnknown
	if c.ours(member, ref) {
		owner = waf.OwnerOurs
	}
	inFlight := busy(doc.state())
	switch {
	case seen.holder != nil && inFlight:
		return waf.Status{Presence: waf.Pending, Owner: owner, RemoteRef: ref, Evidence: waf.EvidenceAccepted, Operation: pendingMark}, nil
	case seen.holder != nil:
		return waf.Status{Presence: waf.Present, Owner: owner, RemoteRef: ref, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	case seen.wider:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	case inFlight:
		return waf.Status{Presence: waf.Pending, Owner: owner, Evidence: waf.EvidenceAccepted, Operation: pendingMark}, nil
	}
	return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
}

func (c *connector) Remove(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.accept(member); err != nil {
		return waf.Status{}, err
	}
	doc, err := c.readPolicy(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	seen, err := locate(doc.rule(c.set.rule), member.IP)
	if err != nil {
		return waf.Status{}, err
	}
	ref := waf.Prefix(member.IP)
	inFlight := busy(doc.state())
	switch {
	case seen.holder == nil && inFlight:
		return waf.Status{Presence: waf.Pending, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceAccepted, Operation: pendingMark}, nil
	case seen.holder == nil:
		return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceRemoval, CheckedAt: c.deps.Now()}, nil
	case !c.ours(member, ref):
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now()}, nil
	case seen.shared:
		return waf.Status{}, waf.Fail(waf.Rejected, "SCOPE_NOT_BOUND")
	case inFlight:
		return waf.Status{}, waf.Fail(waf.Conflict, "PROVISIONING_IN_PROGRESS")
	case doc.etag == "":
		return waf.Status{}, waf.Fail(waf.Unsupported, "CONCURRENCY_NOT_GUARANTEED")
	}
	list := items(seen.holder["matchValue"])
	seen.holder["matchValue"] = slices.Delete(slices.Clone(list), seen.index, seen.index+1)
	state, err := c.write(ctx, doc)
	if err != nil {
		return waf.Status{}, err
	}
	return c.conclude(ctx, member, state, false)
}

func (c *connector) Members(context.Context) ([]waf.Remote, error) {
	return nil, waf.Fail(waf.Unsupported, "MEMBER_LISTING_NOT_SUPPORTED")
}

func (c *connector) Preview(kind string, member waf.Member) ([]waf.Step, error) {
	if err := c.accept(member); err != nil {
		return nil, err
	}
	bearer := waf.Mask(map[string]string{"Authorization": "Bearer -", "Accept": "application/json"})
	writer := waf.Mask(map[string]string{"Authorization": "Bearer -", "Accept": "application/json", "Content-Type": "application/json", "If-Match": "{etag}"})
	token := waf.Step{Operation: kind, Method: http.MethodPost, URL: c.tokenURL, Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, Body: map[string]string{"grant_type": "client_credentials", "client_id": "[REDACTED]", "client_secret": "[REDACTED]", "scope": tokenScope}, Note: "Sent only if no valid access token is cached."}
	read := waf.Step{Operation: kind, Method: http.MethodGet, URL: c.policyURL(), Headers: bearer}
	edit := func(list []string, note string) waf.Step {
		change := map[string]any{"properties": map[string]any{"customRules": map[string]any{"rules": []any{map[string]any{"name": c.set.rule, "matchConditions": []any{map[string]any{"operator": "IPMatch", "matchValue": list}}}}}}}
		return waf.Step{Operation: kind, Method: http.MethodPut, URL: c.policyURL(), Headers: writer, Body: change, Note: note}
	}
	ref := waf.Prefix(member.IP)
	switch kind {
	case waf.OpAdd:
		return []waf.Step{token, read, edit([]string{"{existing values}", ref}, "The whole policy as read is written back; only "+ref+" is appended to this rule's IPMatch list. Sent only if the address is not in the list."), read}, nil
	case waf.OpStatus:
		return []waf.Step{token, read}, nil
	case waf.OpRemove:
		return []waf.Step{token, read, edit([]string{"{existing values}"}, "The entire policy as read is written back; only "+ref+" is removed from this rule's IPMatch list. Sent only if the claimed single value is still in the list."), read}, nil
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
	doc, err := c.readPolicy(ctx)
	switch code := waf.CodeOf(err); {
	case err == nil:
		report.Reachable, report.Authorized = true, true
		report.Granted = append(report.Granted, permissionRead)
	case unreachable(err) || code == "SECRET_UNAVAILABLE" || code == "IDENTITY_INVALID":
		return finish(nil)
	case code == "IDENTITY_REJECTED" || code == "AUTH_REJECTED":
		report.Reachable = true
		return finish(nil)
	case code == "PERMISSION_DENIED":
		report.Reachable, report.Authorized = true, true
		report.Missing = append(report.Missing, permissionRead)
		issues.add("POLICY_NOT_VERIFIED", "The WAF policy could not be read; the scope cannot be proven.")
		return finish(nil)
	case code == "RESOURCE_NOT_FOUND":
		report.Reachable, report.Authorized = true, true
		issues.add("POLICY_NOT_FOUND", "The configured WAF policy was not found.")
		return finish(nil)
	default:
		report.Reachable = true
		return finish(err)
	}
	report.Plan = text(object(doc.raw["sku"])["name"])
	if doc.etag == "" {
		report.Capabilities.Block, report.Capabilities.Remove = false, false
		report.Capabilities.Limits = append(report.Capabilities.Limits, waf.Limit{Code: "CONCURRENCY_NOT_GUARANTEED", Detail: "The service does not return an ETag; automation is disabled because conditional writes cannot be guaranteed."})
	}
	settings := object(doc.properties()["policySettings"])
	if state := text(settings["enabledState"]); state != "" && state != "Enabled" {
		issues.add("POLICY_DISABLED", "The WAF policy is disabled.")
	}
	if text(settings["mode"]) != "Prevention" {
		issues.add("POLICY_DETECTION_ONLY", "The WAF policy is not in prevention mode; matching requests are only logged.")
	}
	bound := inspect(doc.rule(c.set.rule), scope)
	for _, issue := range append(bound.hard.list, bound.soft.list...) {
		issues.add(issue.Code, issue.Detail)
	}
	if bound.condition != nil {
		report.Quota = &waf.Quota{Used: len(items(bound.condition["matchValue"])), Limit: valueLimit}
	}
	switch bound.variable {
	case "RemoteAddr":
		report.Capabilities.Limits = append(report.Capabilities.Limits, waf.Limit{Code: "MATCH_VARIABLE_REMOTE_ADDR", Detail: "The rule uses RemoteAddr: the client address is taken from the X-Forwarded-For header."})
	case "SocketAddr":
		report.Capabilities.Limits = append(report.Capabilities.Limits, waf.Limit{Code: "MATCH_VARIABLE_SOCKET_ADDR", Detail: "The rule uses SocketAddr: the source address seen by the WAF is matched; clients behind a proxy appear with the proxy address."})
	}
	if err := c.checkLinks(ctx, doc, scope, &report, issues); err != nil {
		return finish(err)
	}
	return finish(nil)
}

type linkWalk struct {
	c      *connector
	ctx    context.Context
	report *waf.Report
	issues *findings
	left   int
	hosts  map[string]string
	denied bool
}

func (w *linkWalk) grant(permission string) {
	if !slices.Contains(w.report.Granted, permission) {
		w.report.Granted = append(w.report.Granted, permission)
	}
}

func (w *linkWalk) fetch(id, version, permission string) (map[string]any, bool, error) {
	if w.left--; w.left < 0 {
		w.issues.add("LINKS_NOT_VERIFIED", "The number of resources attached to the policy exceeds the inspection limit.")
		return nil, false, nil
	}
	response, err := w.c.authorized(w.ctx, http.MethodGet, w.c.root+id+"?api-version="+version, nil, nil)
	if err != nil {
		return nil, false, err
	}
	switch response.status {
	case http.StatusOK:
	case http.StatusForbidden:
		w.denied = true
		if !slices.Contains(w.report.Missing, permission) {
			w.report.Missing = append(w.report.Missing, permission)
		}
		w.issues.add("LINKS_NOT_VERIFIED", "The Front Door resources attached to the policy could not be read; sharing cannot be proven.")
		return nil, false, nil
	case http.StatusNotFound:
		w.issues.add("LINK_NOT_VERIFIABLE", "A resource attached to the policy was not found or could not be parsed.")
		return nil, false, nil
	default:
		return nil, false, w.c.failure(response)
	}
	raw, ok := parseDocument(response.body)
	if !ok {
		return nil, false, waf.Fail(waf.Temporary, "RESPONSE_MALFORMED")
	}
	w.grant(permission)
	return raw, true, nil
}

func (w *linkWalk) host(id string, shape *regexp.Regexp, version, permission string) (string, error) {
	key := strings.ToLower(id)
	if known, ok := w.hosts[key]; ok {
		return known, nil
	}
	if !shape.MatchString(id) {
		w.issues.add("LINK_NOT_VERIFIABLE", "A resource ID attached to the policy is not recognized.")
		return "", nil
	}
	raw, ok, err := w.fetch(id, version, permission)
	if err != nil || !ok {
		return "", err
	}
	name := strings.ToLower(text(object(raw["properties"])["hostName"]))
	if name == "" {
		w.issues.add("LINK_NOT_VERIFIABLE", "The name of a domain attached to the policy could not be read.")
	}
	w.hosts[key] = name
	return name, nil
}

func (c *connector) checkLinks(ctx context.Context, doc document, scope waf.Scope, report *waf.Report, issues *findings) error {
	walk := &linkWalk{c: c, ctx: ctx, report: report, issues: issues, left: linkBudget, hosts: map[string]string{}}
	properties := doc.properties()
	shared := func() {
		issues.add("POLICY_SHARED", "The WAF policy is also attached to endpoints other than this hostname; the policy is shared.")
	}
	linked := false
	if len(items(properties["routingRuleLinks"])) != 0 {
		issues.add("LINK_NOT_VERIFIABLE", "The policy is attached to routing rules; these bindings cannot be verified.")
	}
	for _, entry := range items(properties["securityPolicyLinks"]) {
		id := text(object(entry)["id"])
		if !securityShape.MatchString(id) {
			issues.add("LINK_NOT_VERIFIABLE", "A security policy ID attached to the policy is not recognized.")
			continue
		}
		raw, ok, err := walk.fetch(id, cdnAPIVersion, permissionSecurity)
		if err != nil {
			return err
		}
		if walk.denied {
			return nil
		}
		if !ok {
			continue
		}
		parameters := object(object(raw["properties"])["parameters"])
		if text(parameters["type"]) != "WebApplicationFirewall" || !strings.EqualFold(text(object(parameters["wafPolicy"])["id"]), c.policyID()) {
			issues.add("LINK_NOT_VERIFIABLE", "The attached security policy does not point to this WAF policy.")
			continue
		}
		for _, item := range items(parameters["associations"]) {
			association := object(item)
			patterns, readable := values(map[string]any{"matchValue": association["patternsToMatch"]})
			here, elsewhere := false, false
			for _, domain := range items(association["domains"]) {
				permission := permissionDomains
				if strings.Contains(strings.ToLower(text(object(domain)["id"])), "/afdendpoints/") {
					permission = permissionEndpoint
				}
				name, err := walk.host(text(object(domain)["id"]), domainShape, cdnAPIVersion, permission)
				if err != nil {
					return err
				}
				if walk.denied {
					return nil
				}
				if name == scope.Host {
					here = true
				} else {
					elsewhere = true
				}
			}
			if elsewhere || !here {
				shared()
			}
			switch {
			case here && readable && covers(patterns, scope.Path):
				linked = true
			case here:
				issues.add("PATH_NOT_LINKED", "The security policy's path patterns do not cover this path.")
			}
		}
	}
	for _, entry := range items(properties["frontendEndpointLinks"]) {
		name, err := walk.host(text(object(entry)["id"]), classicShape, classicAPIVersion, permissionClassic)
		if err != nil {
			return err
		}
		if walk.denied {
			return nil
		}
		if name == scope.Host {
			linked = true
		} else {
			shared()
		}
	}
	if !linked {
		issues.add("HOST_NOT_LINKED", "The WAF policy is not attached to a Front Door endpoint serving this hostname.")
	}
	return nil
}

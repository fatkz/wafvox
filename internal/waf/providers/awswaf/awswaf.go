package awswaf

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"wafcore/internal/waf"
)

const (
	Provider = "aws_waf"

	service     = "wafv2"
	target      = "AWSWAF_20190729."
	contentType = "application/x-amz-json-1.1"
	callTimeout = 10 * time.Second
	bodyLimit   = 1 << 20
	setQuota    = 10000

	scopeRegional   = "REGIONAL"
	scopeCloudFront = "CLOUDFRONT"
	globalRegion    = "us-east-1"

	permissionGetSet = "wafv2:GetIPSet"
	permissionUpdate = "wafv2:UpdateIPSet"
	permissionGetACL = "wafv2:GetWebACL"
)

const uuidPattern = `[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}`

var (
	uuidShape   = regexp.MustCompile(`^` + uuidPattern + `$`)
	nameShape   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	regionShape = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,2}-[0-9]{1,2}$`)
	aclShort    = regexp.MustCompile(`^([A-Za-z0-9_-]{1,128})/(` + uuidPattern + `)$`)
	aclARN      = regexp.MustCompile(`^arn:(aws|aws-cn|aws-us-gov):wafv2:([a-z0-9-]+):[0-9]{12}:(regional|global)/webacl/([A-Za-z0-9_-]{1,128})/(` + uuidPattern + `)$`)
	settings    = []string{"scope", "region", "ip_set_name", "ip_set_id", "web_acl_id", "rule_id", "role_ref"}
)

type connector struct {
	scope    string
	region   string
	setName  string
	setID    string
	aclName  string
	aclID    string
	rule     string
	roleRef  string
	endpoint string
	bound    waf.Scope
	deps     waf.Deps
}

type setRef struct {
	Name  string `json:"Name"`
	Scope string `json:"Scope"`
	ID    string `json:"Id"`
}

type updateInput struct {
	Name        string   `json:"Name"`
	Scope       string   `json:"Scope"`
	ID          string   `json:"Id"`
	Addresses   []string `json:"Addresses"`
	Description string   `json:"Description,omitempty"`
	LockToken   string   `json:"LockToken"`
}

type ipSet struct {
	arn         string
	description string
	version     string
	lock        string
	raw         []string
	nets        []netip.Prefix
}

func init() {
	waf.Register(Provider, New)
}

func New(cfg waf.Config, deps waf.Deps) (waf.Connector, error) {
	if cfg.Provider != Provider {
		return nil, errors.New("provider ID must be aws_waf")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if deps.HTTP == nil || deps.Secrets == nil || deps.Now == nil {
		return nil, errors.New("the connector requires a network client, vault and clock")
	}
	for key := range cfg.Settings {
		if !slices.Contains(settings, key) {
			return nil, errors.New("unknown setting for aws_waf: " + key)
		}
	}
	for _, key := range settings {
		if _, ok := cfg.Settings[key]; !ok {
			return nil, errors.New("missing setting for aws_waf: " + key)
		}
	}
	c := &connector{
		scope:   cfg.Settings["scope"],
		region:  cfg.Settings["region"],
		setName: cfg.Settings["ip_set_name"],
		setID:   cfg.Settings["ip_set_id"],
		rule:    cfg.Settings["rule_id"],
		roleRef: cfg.Settings["role_ref"],
		bound:   cfg.Scope,
		deps:    deps,
	}
	switch {
	case c.scope != scopeRegional && c.scope != scopeCloudFront:
		return nil, errors.New("scope must be REGIONAL or CLOUDFRONT")
	case !regionShape.MatchString(c.region):
		return nil, errors.New("region must be in AWS region code format")
	case c.scope == scopeCloudFront && c.region != globalRegion:
		return nil, errors.New("CLOUDFRONT scope can only be used with the us-east-1 region")
	case !nameShape.MatchString(c.setName):
		return nil, errors.New("ip_set_name format is invalid")
	case !uuidShape.MatchString(c.setID):
		return nil, errors.New("ip_set_id format is invalid")
	case !nameShape.MatchString(c.rule):
		return nil, errors.New("rule_id must be the name of the rule inside the web ACL")
	case !waf.SecretRef(c.roleRef):
		return nil, errors.New("role_ref can only be an agent vault reference")
	}
	area := "regional"
	if c.scope == scopeCloudFront {
		area = "global"
	}
	acl := cfg.Settings["web_acl_id"]
	if short := aclShort.FindStringSubmatch(acl); short != nil {
		c.aclName, c.aclID = short[1], short[2]
	} else if full := aclARN.FindStringSubmatch(acl); full != nil {
		if full[2] != c.region || full[3] != area {
			return nil, errors.New("web_acl_id ARN does not match the region and scope settings")
		}
		c.aclName, c.aclID = full[4], full[5]
	} else {
		return nil, errors.New("web_acl_id must be <name>/<id> or a full web ACL ARN; a bare id is not enough because GetWebACL also requires the name")
	}
	endpoint, err := endpointOf(c.region, deps.Endpoint)
	if err != nil {
		return nil, err
	}
	c.endpoint = endpoint
	return c, nil
}

func (c *connector) Provider() string {
	return Provider
}

func (c *connector) Account() string {
	return Provider + ":" + c.region + ":" + c.scope + ":" + c.setID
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
			{Code: "MEMBER_LISTING_NOT_SUPPORTED", Detail: "An IP set has no per-address metadata; the addresses that belong to us cannot be listed from the provider."},
			{Code: "OWNERSHIP_BY_CLAIM_ONLY", Detail: "Ownership is proven only by the claim in the job record and the canonical CIDR; an address that already existed counts as the customer's."},
			{Code: "SINGLE_ADDRESS_FAMILY", Detail: "An IP set holds a single address family; the other family needs a separate set and a separate connection."},
			{Code: "FULL_SET_REPLACE", Detail: "Every write replaces the whole set using the LockToken; if the lock is stale the operation must be rerun from the start."},
			{Code: "PROVIDER_EXPIRY_NOT_SUPPORTED", Detail: "Addresses have no provider-side expiry; the entry is removed by the connector when the local duration expires."},
			{Code: "PROPAGATION_DELAY", Detail: "Propagation of a change to all edges can take from a few seconds to minutes; a membership read does not prove enforcement."},
			{Code: "IP_SET_REFERENCES_NOT_ENUMERABLE", Detail: "Whether other web ACLs and rule groups reference this set cannot be seen with the minimum permission set."},
			{Code: "WRITE_PERMISSION_NOT_VERIFIABLE", Detail: "The wafv2:UpdateIPSet permission cannot be proven by a read-only probe; the first add operation proves it."},
		},
		Permissions: []string{permissionGetSet, permissionUpdate, permissionGetACL},
	}
}

func single(member waf.Member) (netip.Addr, error) {
	ip := member.IP.Unmap()
	if !ip.IsValid() || ip.Zone() != "" {
		return netip.Addr{}, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	return ip, nil
}

func owned(member waf.Member, cidr string) bool {
	if !member.Claimed {
		return false
	}
	if member.RemoteRef == "" {
		return true
	}
	ref, err := netip.ParsePrefix(member.RemoteRef)
	return err == nil && ref.Masked().String() == cidr
}

func (c *connector) readSet(ctx context.Context) (ipSet, error) {
	var out struct {
		IPSet *struct {
			Name        string   `json:"Name"`
			ID          string   `json:"Id"`
			ARN         string   `json:"ARN"`
			Description string   `json:"Description"`
			Version     string   `json:"IPAddressVersion"`
			Addresses   []string `json:"Addresses"`
		} `json:"IPSet"`
		LockToken string `json:"LockToken"`
	}
	if err := c.call(ctx, "GetIPSet", setRef{Name: c.setName, Scope: c.scope, ID: c.setID}, &out, false); err != nil {
		return ipSet{}, err
	}
	invalid := waf.Fail(waf.Temporary, "RESPONSE_INVALID")
	if out.IPSet == nil || out.IPSet.ID != c.setID || out.IPSet.Name != c.setName || out.IPSet.ARN == "" || out.LockToken == "" {
		return ipSet{}, invalid
	}
	if out.IPSet.Version != "IPV4" && out.IPSet.Version != "IPV6" {
		return ipSet{}, invalid
	}
	set := ipSet{arn: out.IPSet.ARN, description: out.IPSet.Description, version: out.IPSet.Version, lock: out.LockToken, raw: out.IPSet.Addresses}
	for _, text := range set.raw {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return ipSet{}, invalid
		}
		set.nets = append(set.nets, netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked())
	}
	return set, nil
}

func (s ipSet) accepts(ip netip.Addr) bool {
	return (s.version == "IPV4") == ip.Is4()
}

func (s ipSet) find(ip netip.Addr) ([]int, bool) {
	var exact []int
	cover := false
	for i, prefix := range s.nets {
		switch {
		case prefix.Bits() == ip.BitLen() && prefix.Addr() == ip:
			exact = append(exact, i)
		case prefix.Contains(ip):
			cover = true
		}
	}
	return exact, cover
}

func (c *connector) writeSet(ctx context.Context, set ipSet, addresses []string) (string, error) {
	var out struct {
		Next string `json:"NextLockToken"`
	}
	in := updateInput{Name: c.setName, Scope: c.scope, ID: c.setID, Addresses: addresses, Description: set.description, LockToken: set.lock}
	if err := c.call(ctx, "UpdateIPSet", in, &out, true); err != nil {
		return "", err
	}
	if out.Next == "" {
		return "UpdateIPSet", nil
	}
	return out.Next, nil
}

func (c *connector) checked(presence waf.Presence, who waf.Owner, ref, evidence string) waf.Status {
	return waf.Status{Presence: presence, Owner: who, RemoteRef: ref, Evidence: evidence, CheckedAt: c.deps.Now()}
}

func accepted(cidr, change string) waf.Status {
	return waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: cidr, Evidence: waf.EvidenceAccepted, Operation: change}
}

func (c *connector) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	if member.Validate() != nil {
		return waf.Status{}, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if member.Scope != c.bound {
		return waf.Status{}, waf.Fail(waf.Rejected, "SCOPE_MISMATCH")
	}
	ip := member.IP.Unmap()
	cidr := waf.Prefix(ip)
	set, err := c.readSet(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	if !set.accepts(ip) {
		return waf.Status{}, waf.Fail(waf.Unsupported, "ADDRESS_FAMILY_NOT_SUPPORTED")
	}
	exact, cover := set.find(ip)
	switch {
	case len(exact) > 0 && owned(member, cidr):
		return c.checked(waf.Present, waf.OwnerOurs, cidr, waf.EvidenceMembership), nil
	case len(exact) > 0 || cover:
		return c.checked(waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership), nil
	}
	addresses := append(append(make([]string, 0, len(set.raw)+1), set.raw...), cidr)
	change, err := c.writeSet(ctx, set, addresses)
	if err != nil {
		return waf.Status{}, err
	}
	if after, err := c.readSet(ctx); err == nil {
		if exact, _ := after.find(ip); len(exact) > 0 {
			return c.checked(waf.Present, waf.OwnerOurs, cidr, waf.EvidenceMembership), nil
		}
	}
	return accepted(cidr, change), nil
}

func (c *connector) Status(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, err := single(member)
	if err != nil {
		return waf.Status{}, err
	}
	cidr := waf.Prefix(ip)
	set, err := c.readSet(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	if !set.accepts(ip) {
		return waf.Status{}, waf.Fail(waf.Unsupported, "ADDRESS_FAMILY_NOT_SUPPORTED")
	}
	exact, cover := set.find(ip)
	switch {
	case len(exact) > 0 && owned(member, cidr):
		return c.checked(waf.Present, waf.OwnerOurs, cidr, waf.EvidenceMembership), nil
	case len(exact) > 0:
		return c.checked(waf.Present, waf.OwnerUnknown, "", waf.EvidenceMembership), nil
	case cover:
		return c.checked(waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership), nil
	}
	return c.checked(waf.Absent, waf.OwnerUnknown, "", waf.EvidenceMembership), nil
}

func (c *connector) Remove(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, err := single(member)
	if err != nil {
		return waf.Status{}, err
	}
	cidr := waf.Prefix(ip)
	set, err := c.readSet(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	if !set.accepts(ip) {
		return waf.Status{}, waf.Fail(waf.Unsupported, "ADDRESS_FAMILY_NOT_SUPPORTED")
	}
	exact, _ := set.find(ip)
	switch {
	case len(exact) == 0:
		return c.checked(waf.Absent, waf.OwnerUnknown, "", waf.EvidenceRemoval), nil
	case !owned(member, cidr):
		return c.checked(waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership), nil
	}
	addresses := make([]string, 0, len(set.raw))
	for i, text := range set.raw {
		if !slices.Contains(exact, i) {
			addresses = append(addresses, text)
		}
	}
	change, err := c.writeSet(ctx, set, addresses)
	if err != nil {
		return waf.Status{}, err
	}
	if after, err := c.readSet(ctx); err == nil {
		if exact, _ := after.find(ip); len(exact) == 0 {
			return c.checked(waf.Absent, waf.OwnerUnknown, "", waf.EvidenceRemoval), nil
		}
	}
	return accepted(cidr, change), nil
}

func (c *connector) Members(context.Context) ([]waf.Remote, error) {
	return nil, waf.Fail(waf.Unsupported, "MEMBER_LISTING_NOT_SUPPORTED")
}

func (c *connector) Preview(operation string, member waf.Member) ([]waf.Step, error) {
	ip, err := single(member)
	if err != nil {
		return nil, err
	}
	cidr := waf.Prefix(ip)
	step := func(name string, body any, note string) waf.Step {
		headers := map[string]string{
			"Content-Type":         contentType,
			"X-Amz-Target":         target + name,
			"X-Amz-Date":           "{timestamp}",
			"Authorization":        algorithm + " -",
			"X-Amz-Security-Token": "-",
		}
		return waf.Step{Operation: operation, Method: "POST", URL: c.endpoint, Headers: waf.Mask(headers), Body: body, Note: note}
	}
	ref := setRef{Name: c.setName, Scope: c.scope, ID: c.setID}
	read := step("GetIPSet", ref, "The whole set and the LockToken are read. X-Amz-Security-Token is sent only with temporary credentials.")
	verify := step("GetIPSet", ref, "Membership is read again after the write.")
	write := func(addresses []string, note string) waf.Step {
		return step("UpdateIPSet", updateInput{Name: c.setName, Scope: c.scope, ID: c.setID, Addresses: addresses, LockToken: "{lock_token}"}, note)
	}
	switch operation {
	case waf.OpAdd:
		return []waf.Step{read, write([]string{"{existing_addresses}", cidr}, "Sent only if the address is not in the set; existing addresses are kept in order, and the Description, if any, is written back unchanged."), verify}, nil
	case waf.OpStatus:
		return []waf.Step{read}, nil
	case waf.OpRemove:
		return []waf.Step{read, write([]string{"{existing_addresses_without:" + cidr + "}"}, "Only the claimed CIDR is removed; the other addresses are kept in order."), verify}, nil
	}
	return nil, waf.Fail(waf.Unsupported, "OPERATION_NOT_SUPPORTED")
}

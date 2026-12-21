package edgeone

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"wafcore/internal/waf"
)

const (
	Provider = "tencent_edgeone"

	root        = "https://teo.tencentcloudapi.com"
	apiVersion  = "2022-09-01"
	service     = "teo"
	contentType = "application/json; charset=utf-8"
	callTimeout = 10 * time.Second
	maxBody     = 1 << 20
	pageSize    = 2000
	maxPages    = 500
	refPageSize = 200

	actionDescribe   = "DescribeSecurityIPGroup"
	actionContent    = "DescribeSecurityIPGroupContent"
	actionModify     = "ModifySecurityIPGroup"
	actionReferences = "DescribeIPGroupReferences"
	actionPolicy     = "DescribeSecurityPolicy"
)

var (
	zoneShape  = regexp.MustCompile(`^zone-[a-z0-9]{6,40}$`)
	groupShape = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)
	ruleShape  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	idShape    = regexp.MustCompile(`^[A-Za-z0-9]{8,128}$`)
	keyShape   = regexp.MustCompile(`^[\x21-\x7e]{8,256}$`)
	plainTerm  = regexp.MustCompile(`^\$\{([a-z0-9_.]+)\}\s+in\s+\[\s*'([^']*)'\s*\]$`)
	groupTerm  = regexp.MustCompile(`^\$\{http\.request\.ip\}\s+in\s+\[?\s*\$\{security\.ip_group\['([0-9]+)'@'(zone-[a-z0-9]+)'\]\}\s*\]?$`)
	settingSet = []string{"zone_id", "ip_group_id", "rule_id", "credential_ref"}
)

type connector struct {
	scope waf.Scope
	deps  waf.Deps
	zone  string
	group int64
	rule  string
	ref   string
	root  string
}

type credential struct {
	SecretID  string `json:"secret_id"`
	SecretKey string `json:"secret_key"`
}

type snapshot struct {
	name    string
	entries []string
	expiry  map[string]time.Time
}

func init() {
	waf.Register(Provider, New)
}

func New(cfg waf.Config, deps waf.Deps) (waf.Connector, error) {
	if cfg.Provider != Provider {
		return nil, errors.New("provider ID must be tencent_edgeone")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if deps.HTTP == nil || deps.Secrets == nil || deps.Now == nil {
		return nil, errors.New("the connector requires a network client, vault and clock")
	}
	if len(cfg.Settings) != len(settingSet) {
		return nil, errors.New("EdgeOne settings must be exactly zone_id, ip_group_id, rule_id, credential_ref")
	}
	for _, key := range settingSet {
		if _, ok := cfg.Settings[key]; !ok {
			return nil, fmt.Errorf("missing EdgeOne setting: %s", key)
		}
	}
	c := &connector{scope: cfg.Scope, deps: deps, zone: cfg.Settings["zone_id"], rule: cfg.Settings["rule_id"], ref: cfg.Settings["credential_ref"], root: root}
	if !zoneShape.MatchString(c.zone) {
		return nil, errors.New("zone_id format is invalid")
	}
	if !groupShape.MatchString(cfg.Settings["ip_group_id"]) {
		return nil, errors.New("ip_group_id must be a positive integer")
	}
	c.group, _ = strconv.ParseInt(cfg.Settings["ip_group_id"], 10, 64)
	if !ruleShape.MatchString(c.rule) {
		return nil, errors.New("rule_id format is invalid")
	}
	if !waf.SecretRef(c.ref) {
		return nil, errors.New("credential_ref can only be an agent vault reference")
	}
	if deps.Endpoint != "" {
		parsed, err := url.Parse(deps.Endpoint)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.RawQuery != "" {
			return nil, errors.New("local endpoint is invalid")
		}
		c.root = strings.TrimRight(deps.Endpoint, "/")
	}
	return c, nil
}

func (c *connector) Provider() string {
	return Provider
}

func (c *connector) Account() string {
	return Provider + ":" + c.zone
}

func (c *connector) Capabilities() waf.Capabilities {
	return waf.Capabilities{
		ReadMembership: true,
		Block:          true,
		Remove:         true,
		LocalExpiry:    true,
		ProviderExpiry: true,
		RouteScope:     true,
		IPv4:           true,
		IPv6:           true,
		Limits: []waf.Limit{
			{Code: "MEMBER_LISTING_NOT_SUPPORTED", Detail: "IP group entries carry no note or owner field; the entries that belong to us cannot be listed from the provider."},
			{Code: "PLAN_STANDARD_OR_ENTERPRISE", Detail: "IP groups are available only on the Standard and Enterprise plans."},
			{Code: "EXPIRING_ENTRY_QUOTA", Detail: "The number of entries with an expiry time and the total number of entries depend on the plan quota; the quota cannot be read through the API."},
			{Code: "PRECISE_MATCH_RULE_REQUIRED", Detail: "The hostname, method and path limit is proven only by a custom rule of type PreciseMatchRule."},
		},
		Permissions: []string{"teo:" + actionDescribe, "teo:" + actionContent, "teo:" + actionModify, "teo:" + actionReferences, "teo:" + actionPolicy},
	}
}

func hmacSum(key []byte, message string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(message))
	return mac.Sum(nil)
}

func hexDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func authorization(cred credential, host string, body []byte, at time.Time) string {
	stamp := strconv.FormatInt(at.Unix(), 10)
	date := at.UTC().Format("2006-01-02")
	signed := "content-type;host"
	canonical := "POST\n/\n\ncontent-type:" + contentType + "\nhost:" + strings.ToLower(host) + "\n\n" + signed + "\n" + hexDigest(body)
	scope := date + "/" + service + "/tc3_request"
	toSign := "TC3-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hexDigest([]byte(canonical))
	key := hmacSum(hmacSum(hmacSum([]byte("TC3"+cred.SecretKey), date), service), "tc3_request")
	return "TC3-HMAC-SHA256 Credential=" + cred.SecretID + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + hex.EncodeToString(hmacSum(key, toSign))
}

func (c *connector) credential(ctx context.Context) (credential, error) {
	raw, err := c.deps.Secrets.Resolve(ctx, c.ref)
	if err != nil {
		return credential{}, waf.Fail(waf.Auth, "SECRET_UNAVAILABLE")
	}
	var cred credential
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cred); err != nil || !idShape.MatchString(cred.SecretID) || !keyShape.MatchString(cred.SecretKey) {
		return credential{}, waf.Fail(waf.Auth, "SECRET_INVALID")
	}
	return cred, nil
}

func transport(err error, write bool) error {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return waf.Fail(waf.Temporary, "CONNECT_FAILED")
	}
	if write {
		return waf.Fail(waf.Unknown, "RESPONSE_LOST")
	}
	return waf.Fail(waf.Temporary, "PROVIDER_UNREACHABLE")
}

func fromCode(code string) error {
	switch {
	case code == "AuthFailure.SignatureExpire":
		return waf.Fail(waf.Auth, "SIGNATURE_EXPIRED")
	case strings.HasPrefix(code, "AuthFailure"):
		return waf.Fail(waf.Auth, "AUTH_REJECTED")
	case strings.HasPrefix(code, "UnauthorizedOperation"), code == "IpNotInWhitelist", code == "IpInBlacklist":
		return waf.Fail(waf.Auth, "PERMISSION_DENIED")
	case strings.HasPrefix(code, "RequestLimitExceeded"):
		return waf.Slow(time.Second)
	case strings.HasPrefix(code, "LimitExceeded"), code == "ResourceInsufficient":
		return waf.Fail(waf.Rejected, "QUOTA_EXCEEDED")
	case strings.HasPrefix(code, "ResourceInUse"):
		return waf.Fail(waf.Conflict, "RESOURCE_BUSY")
	case strings.HasPrefix(code, "InternalError"), code == "ServiceUnavailable", code == "ResourceUnavailable":
		return waf.Fail(waf.Temporary, "PROVIDER_UNAVAILABLE")
	case strings.HasPrefix(code, "ResourceNotFound"):
		return waf.Fail(waf.Rejected, "RESOURCE_NOT_FOUND")
	}
	return waf.Fail(waf.Rejected, "REQUEST_REJECTED")
}

func (c *connector) call(ctx context.Context, action string, payload, out any, write bool) (string, error) {
	cred, err := c.credential(ctx)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.root+"/", bytes.NewReader(body))
	if err != nil {
		return "", waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	now := c.deps.Now()
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("X-TC-Action", action)
	request.Header.Set("X-TC-Version", apiVersion)
	request.Header.Set("X-TC-Timestamp", strconv.FormatInt(now.Unix(), 10))
	request.Header.Set("Authorization", authorization(cred, request.URL.Host, body, now))
	response, err := c.deps.HTTP.Do(request)
	if err != nil {
		return "", transport(err, write)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil {
		return "", transport(err, write)
	}
	if response.StatusCode != http.StatusOK {
		if failure := waf.FromHTTP(response.StatusCode, response.Header.Get("Retry-After"), now); failure != nil {
			return "", failure
		}
		return "", waf.Fail(waf.Temporary, "UNEXPECTED_STATUS")
	}
	if len(raw) > maxBody {
		return "", waf.Fail(waf.Temporary, "RESPONSE_TOO_LARGE")
	}
	var envelope struct {
		Response json.RawMessage `json:"Response"`
	}
	var head struct {
		Error *struct {
			Code string `json:"Code"`
		} `json:"Error"`
		RequestID string `json:"RequestId"`
	}
	if json.Unmarshal(raw, &envelope) != nil || len(envelope.Response) == 0 || json.Unmarshal(envelope.Response, &head) != nil {
		return "", waf.Fail(waf.Temporary, "RESPONSE_INVALID")
	}
	if head.Error != nil {
		return "", fromCode(head.Error.Code)
	}
	if out != nil && json.Unmarshal(envelope.Response, out) != nil {
		return "", waf.Fail(waf.Temporary, "RESPONSE_INVALID")
	}
	return head.RequestID, nil
}

func (c *connector) read(ctx context.Context) (snapshot, error) {
	var described struct {
		IPGroups []struct {
			GroupID      *int64   `json:"GroupId"`
			Name         *string  `json:"Name"`
			IPTotalCount *int     `json:"IPTotalCount"`
			Content      []string `json:"Content"`
			IPExpireInfo []struct {
				ExpireTime string   `json:"ExpireTime"`
				IPList     []string `json:"IPList"`
			} `json:"IPExpireInfo"`
		} `json:"IPGroups"`
	}
	if _, err := c.call(ctx, actionDescribe, map[string]any{"ZoneId": c.zone, "GroupIds": []int64{c.group}}, &described, false); err != nil {
		return snapshot{}, err
	}
	for _, group := range described.IPGroups {
		if group.GroupID == nil || *group.GroupID != c.group {
			continue
		}
		if group.Name == nil || *group.Name == "" || group.IPTotalCount == nil || *group.IPTotalCount < 0 {
			return snapshot{}, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
		}
		snap := snapshot{name: *group.Name, entries: group.Content, expiry: map[string]time.Time{}}
		for _, info := range group.IPExpireInfo {
			at, err := time.Parse(time.RFC3339, info.ExpireTime)
			if err != nil {
				continue
			}
			for _, value := range info.IPList {
				snap.expiry[value] = at
			}
		}
		if total := *group.IPTotalCount; total > len(group.Content) {
			entries, err := c.pages(ctx, total)
			if err != nil {
				return snapshot{}, err
			}
			snap.entries = entries
		}
		return snap, nil
	}
	return snapshot{}, waf.Fail(waf.Rejected, "IP_GROUP_NOT_FOUND")
}

func (c *connector) pages(ctx context.Context, total int) ([]string, error) {
	entries := make([]string, 0, total)
	for range maxPages {
		var page struct {
			IPTotalCount *int     `json:"IPTotalCount"`
			IPList       []string `json:"IPList"`
		}
		if _, err := c.call(ctx, actionContent, map[string]any{"ZoneId": c.zone, "GroupId": c.group, "Limit": pageSize, "Offset": len(entries)}, &page, false); err != nil {
			return nil, err
		}
		if page.IPTotalCount == nil {
			return nil, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
		}
		if *page.IPTotalCount != total {
			return nil, waf.Fail(waf.Conflict, "LIST_CHANGED_DURING_READ")
		}
		if len(page.IPList) == 0 {
			return nil, waf.Fail(waf.Temporary, "PARTIAL_READ")
		}
		entries = append(entries, page.IPList...)
		if len(entries) == total {
			return entries, nil
		}
		if len(entries) > total {
			return nil, waf.Fail(waf.Conflict, "LIST_CHANGED_DURING_READ")
		}
	}
	return nil, waf.Fail(waf.Temporary, "PARTIAL_READ")
}

func locate(entries []string, ip netip.Addr) (string, bool, bool) {
	ip = ip.Unmap()
	exact, found, wider := "", false, false
	for _, entry := range entries {
		var prefix netip.Prefix
		if addr, err := netip.ParseAddr(entry); err == nil {
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		} else if parsed, err := netip.ParsePrefix(entry); err == nil {
			prefix = netip.PrefixFrom(parsed.Addr().Unmap(), parsed.Bits()).Masked()
			if parsed.Addr().Is4In6() && parsed.Bits() >= 96 {
				prefix = netip.PrefixFrom(parsed.Addr().Unmap(), parsed.Bits()-96).Masked()
			}
		} else {
			continue
		}
		if !prefix.Contains(ip) {
			continue
		}
		if prefix.Bits() == ip.BitLen() {
			if !found {
				exact, found = entry, true
			}
		} else {
			wider = true
		}
	}
	return exact, found, wider
}

func (c *connector) check(member waf.Member) error {
	if member.Validate() != nil {
		return waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if member.Scope != c.scope {
		return waf.Fail(waf.Rejected, "SCOPE_MISMATCH")
	}
	return nil
}

func (c *connector) modifyBody(mode, name, value string, expire *time.Time) map[string]any {
	group := map[string]any{"GroupId": c.group, "Name": name, "Content": []string{value}}
	if expire != nil {
		group["IPExpireInfo"] = []map[string]any{{"ExpireTime": expire.Format(time.RFC3339), "IPList": []string{value}}}
	}
	return map[string]any{"ZoneId": c.zone, "Mode": mode, "IPGroup": group}
}

func (c *connector) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.check(member); err != nil {
		return waf.Status{}, err
	}
	now := c.deps.Now()
	expire := member.ExpiresAt.UTC().Truncate(time.Second)
	if !expire.After(now) {
		return waf.Status{}, waf.Fail(waf.Rejected, "MEMBER_EXPIRED")
	}
	snap, err := c.read(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	exact, found, wider := locate(snap.entries, member.IP)
	switch {
	case found && member.Claimed:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: exact, Evidence: waf.EvidenceMembership, CheckedAt: now, ProviderExpiry: snap.expiry[exact]}, nil
	case found || wider:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, RemoteRef: exact, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	}
	value := member.IP.Unmap().String()
	requestID, err := c.call(ctx, actionModify, c.modifyBody("append", snap.name, value, &expire), nil, true)
	if err != nil {
		return waf.Status{}, err
	}
	accepted := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: value, Evidence: waf.EvidenceAccepted, Operation: "append:" + requestID, ProviderExpiry: expire}
	after, err := c.read(ctx)
	if err != nil {
		return accepted, nil
	}
	if stored, visible, _ := locate(after.entries, member.IP); visible {
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: stored, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now(), ProviderExpiry: expire}, nil
	}
	return accepted, nil
}

func (c *connector) Status(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.check(member); err != nil {
		return waf.Status{}, err
	}
	snap, err := c.read(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	now := c.deps.Now()
	exact, found, wider := locate(snap.entries, member.IP)
	owner := waf.OwnerUnknown
	if member.Claimed {
		owner = waf.OwnerOurs
	}
	switch {
	case found && member.Claimed && strings.HasPrefix(member.Pending, "remove:"):
		return waf.Status{Presence: waf.Pending, Owner: owner, RemoteRef: exact, Evidence: waf.EvidenceAccepted, Operation: member.Pending}, nil
	case found:
		return waf.Status{Presence: waf.Present, Owner: owner, RemoteRef: exact, Evidence: waf.EvidenceMembership, CheckedAt: now, ProviderExpiry: snap.expiry[exact]}, nil
	case wider:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case strings.HasPrefix(member.Pending, "append:"):
		return waf.Status{Presence: waf.Pending, Owner: owner, Evidence: waf.EvidenceAccepted, Operation: member.Pending}, nil
	}
	return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
}

func (c *connector) Remove(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.check(member); err != nil {
		return waf.Status{}, err
	}
	snap, err := c.read(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	now := c.deps.Now()
	exact, found, wider := locate(snap.entries, member.IP)
	switch {
	case !found && wider:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case !found:
		return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceRemoval, CheckedAt: now}, nil
	case !member.Claimed:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, RemoteRef: exact, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	}
	requestID, err := c.call(ctx, actionModify, c.modifyBody("remove", snap.name, exact, nil), nil, true)
	if err != nil {
		return waf.Status{}, err
	}
	accepted := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: exact, Evidence: waf.EvidenceAccepted, Operation: "remove:" + requestID}
	after, err := c.read(ctx)
	if err != nil {
		return accepted, nil
	}
	if _, still, _ := locate(after.entries, member.IP); still {
		return accepted, nil
	}
	return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceRemoval, CheckedAt: c.deps.Now()}, nil
}

func (c *connector) Members(context.Context) ([]waf.Remote, error) {
	return nil, waf.Fail(waf.Unsupported, "MEMBER_LISTING_NOT_SUPPORTED")
}

func (c *connector) Preview(operation string, member waf.Member) ([]waf.Step, error) {
	if err := c.check(member); err != nil {
		return nil, err
	}
	step := func(action string, body any, note string) waf.Step {
		return waf.Step{Operation: operation, Method: http.MethodPost, URL: c.root + "/", Body: body, Note: note, Headers: waf.Mask(map[string]string{
			"Authorization":  "TC3-HMAC-SHA256 Credential={secret_id}/{date}/teo/tc3_request, SignedHeaders=content-type;host, Signature={signature}",
			"Content-Type":   contentType,
			"X-TC-Action":    action,
			"X-TC-Version":   apiVersion,
			"X-TC-Timestamp": "{unix_seconds}",
		})}
	}
	describe := map[string]any{"ZoneId": c.zone, "GroupIds": []int64{c.group}}
	value := member.IP.Unmap().String()
	name := "{group name as read}"
	switch operation {
	case waf.OpStatus:
		return []waf.Step{step(actionDescribe, describe, "The whole group is read; a group exceeding 2000 entries is paged with "+actionContent+".")}, nil
	case waf.OpAdd:
		expire := member.ExpiresAt.UTC().Truncate(time.Second)
		return []waf.Step{
			step(actionDescribe, describe, "Not written if the address or a range covering it already exists."),
			step(actionModify, c.modifyBody("append", name, value, &expire), "Only a single address is added; update mode is never used."),
			step(actionDescribe, describe, "Membership is verified by reading again."),
		}, nil
	case waf.OpRemove:
		return []waf.Step{
			step(actionDescribe, describe, "The entry is not deleted if it does not belong to us."),
			step(actionModify, c.modifyBody("remove", name, value, nil), "Only our own single entry is removed."),
			step(actionDescribe, describe, "Absence is verified by reading again."),
		}, nil
	}
	return nil, waf.Fail(waf.Rejected, "OPERATION_UNKNOWN")
}

type reference struct {
	EntityType    string `json:"EntityType"`
	EntityID      string `json:"EntityId"`
	SubEntityType string `json:"SubEntityType"`
	SubEntityID   string `json:"SubEntityId"`
}

func (c *connector) references(ctx context.Context) ([]reference, error) {
	all := []reference{}
	for range maxPages {
		var page struct {
			References []reference `json:"References"`
			TotalCount *int        `json:"TotalCount"`
		}
		if _, err := c.call(ctx, actionReferences, map[string]any{"ZoneId": c.zone, "GroupId": c.group, "Offset": len(all), "Limit": refPageSize}, &page, false); err != nil {
			return nil, err
		}
		if page.TotalCount == nil {
			return nil, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
		}
		all = append(all, page.References...)
		if len(all) >= *page.TotalCount {
			return all, nil
		}
		if len(page.References) == 0 {
			return nil, waf.Fail(waf.Temporary, "PARTIAL_READ")
		}
	}
	return nil, waf.Fail(waf.Temporary, "PARTIAL_READ")
}

func (c *connector) bound(condition string, scope waf.Scope, hostImplied bool) bool {
	if strings.ContainsAny(condition, "()") {
		return false
	}
	seen := map[string]string{}
	grouped := false
	for term := range strings.SplitSeq(condition, " and ") {
		term = strings.TrimSpace(term)
		if match := groupTerm.FindStringSubmatch(term); match != nil {
			if grouped || match[1] != strconv.FormatInt(c.group, 10) || match[2] != c.zone {
				return false
			}
			grouped = true
			continue
		}
		match := plainTerm.FindStringSubmatch(term)
		if match == nil {
			return false
		}
		if _, repeated := seen[match[1]]; repeated {
			return false
		}
		seen[match[1]] = match[2]
	}
	if host, present := seen["http.request.host"]; present {
		if host != scope.Host {
			return false
		}
	} else if !hostImplied {
		return false
	}
	delete(seen, "http.request.host")
	return grouped && len(seen) == 2 && seen["http.request.method"] == scope.Method && seen["http.request.uri.path"] == scope.Path
}

func (c *connector) Test(ctx context.Context, scope waf.Scope) (waf.Report, error) {
	if scope != c.scope {
		return waf.Report{}, waf.Fail(waf.Rejected, "SCOPE_MISMATCH")
	}
	report := waf.Report{Granted: []string{}, Missing: []string{}, ScopeIssues: []waf.Limit{}, Capabilities: c.Capabilities(), CheckedAt: c.deps.Now()}
	issue := func(code, detail string) {
		report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: code, Detail: detail})
	}
	settle := func(action string, err error) (bool, error) {
		permission := "teo:" + action
		switch {
		case err == nil:
			report.Reachable, report.Authorized = true, true
			report.Granted = append(report.Granted, permission)
			return true, nil
		case waf.CodeOf(err) == "CONNECT_FAILED" || waf.CodeOf(err) == "PROVIDER_UNREACHABLE":
			return false, nil
		case waf.KindOf(err) == waf.Auth && waf.CodeOf(err) == "PERMISSION_DENIED":
			report.Reachable, report.Authorized = true, true
			report.Missing = append(report.Missing, permission)
			issue("SCOPE_NOT_VERIFIABLE", "The rule binding could not be proven because of a missing permission.")
			return false, nil
		case waf.KindOf(err) == waf.Auth && strings.HasPrefix(waf.CodeOf(err), "SECRET_"):
			return false, err
		case waf.KindOf(err) == waf.Auth:
			report.Reachable = true
			return false, nil
		case waf.CodeOf(err) == "IP_GROUP_NOT_FOUND":
			report.Reachable, report.Authorized = true, true
			report.Granted = append(report.Granted, permission)
			issue("IP_GROUP_NOT_FOUND", "The configured IP group does not exist on this site.")
			return false, nil
		}
		return false, err
	}
	_, err := c.read(ctx)
	if ok, fatal := settle(actionDescribe, err); !ok {
		return report, fatal
	}
	references, err := c.references(ctx)
	if ok, fatal := settle(actionReferences, err); !ok {
		return report, fatal
	}
	var own *reference
	for i := range references {
		if references[i].SubEntityID == c.rule && own == nil && strings.HasPrefix(references[i].EntityType, "WebSec.") {
			own = &references[i]
			continue
		}
		issue("LIST_SHARED_WITH_OTHER_RULES", "The IP group is also used by another rule or by DDoS protection.")
	}
	if own == nil {
		issue("RULE_NOT_BOUND", "The configured rule does not use this IP group.")
		return report, nil
	}
	request := map[string]any{"ZoneId": c.zone, "Entity": "ZoneDefaultPolicy"}
	hostImplied := false
	switch {
	case own.EntityType == "WebSec.ZonePolicy" && own.EntityID == c.zone:
	case own.EntityType == "WebSec.HostPolicy" && own.EntityID == scope.Host:
		request = map[string]any{"ZoneId": c.zone, "Entity": "Host", "Host": scope.Host}
		hostImplied = true
	default:
		issue("RULE_ENTITY_NOT_IN_SCOPE", "The rule is in the policy of another hostname or template.")
		return report, nil
	}
	if own.SubEntityType != "WebSec.PreciseMatchRule" {
		issue("RULE_TYPE_NOT_ROUTE_SCOPED", "The rule is not of type PreciseMatchRule; the hostname, method and path limit cannot be proven.")
	}
	var policy struct {
		SecurityPolicy *struct {
			CustomRules *struct {
				Rules []struct {
					ID        string `json:"Id"`
					Condition string `json:"Condition"`
					Enabled   string `json:"Enabled"`
					RuleType  string `json:"RuleType"`
					Action    *struct {
						Name                 string `json:"Name"`
						DenyActionParameters *struct {
							BlockIP string `json:"BlockIp"`
						} `json:"DenyActionParameters"`
					} `json:"Action"`
				} `json:"Rules"`
			} `json:"CustomRules"`
		} `json:"SecurityPolicy"`
	}
	_, err = c.call(ctx, actionPolicy, request, &policy, false)
	if ok, fatal := settle(actionPolicy, err); !ok {
		return report, fatal
	}
	located := false
	if policy.SecurityPolicy != nil && policy.SecurityPolicy.CustomRules != nil {
		for _, rule := range policy.SecurityPolicy.CustomRules.Rules {
			if rule.ID != c.rule {
				continue
			}
			located = true
			if !strings.EqualFold(rule.Enabled, "on") {
				issue("RULE_DISABLED", "The rule is not enabled.")
			}
			if rule.Action == nil || rule.Action.Name != "Deny" {
				issue("RULE_ACTION_NOT_DENY", "The rule's action is not Deny.")
			} else if rule.Action.DenyActionParameters != nil && strings.EqualFold(rule.Action.DenyActionParameters.BlockIP, "on") {
				issue("RULE_BLOCKS_WHOLE_IP", "The rule blocks the matching address on all requests for a period; the path limit is exceeded.")
			}
			if rule.RuleType != "" && rule.RuleType != "PreciseMatchRule" {
				if own.SubEntityType == "WebSec.PreciseMatchRule" {
					issue("RULE_TYPE_NOT_ROUTE_SCOPED", "The rule is not of type PreciseMatchRule; the hostname, method and path limit cannot be proven.")
				}
			} else if !c.bound(rule.Condition, scope, hostImplied) {
				issue("RULE_SCOPE_MISMATCH", "The rule condition is not limited to exactly this IP group, hostname, method and path.")
			}
		}
	}
	if !located {
		issue("RULE_NOT_BOUND", "The rule was not found in the policy.")
	}
	report.ScopeOK = len(report.ScopeIssues) == 0 && len(report.Missing) == 0
	return report, nil
}

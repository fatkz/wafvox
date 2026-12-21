package crowdsec

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wafcore/internal/waf"
)

const (
	provider     = "crowdsec"
	defaultRoot  = "http://127.0.0.1:8080"
	callTimeout  = 10 * time.Second
	readLimit    = 1 << 20
	lookupLimit  = 100
	listingLimit = 500
	tokenMargin  = time.Minute
	acknowledged = "ip_wide_acknowledged"
	routeOnly    = "route_only"
	agent        = "wafvox-connector/1"
	hidden       = "[REDACTED]"
	loginPath    = "/v1/watchers/login"
	alertsPath   = "/v1/alerts"
	decisionPath = "/v1/decisions/"
)

var (
	ownerShape   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:/._-]{0,95}$`)
	actionShape  = regexp.MustCompile(`^[A-Za-z0-9_.:-]{12,80}$`)
	machineShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$`)
	idShape      = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)
	required     = []string{"lapi_ref", "bouncer_scope", "identity_ref"}
)

type reply struct {
	status int
	body   []byte
	retry  string
}

type entry struct {
	id        int64
	origin    string
	scenario  string
	prefix    netip.Prefix
	remaining time.Duration
}

type picture struct {
	mine    *entry
	foreign bool
	present bool
}

type connector struct {
	cfg      waf.Config
	deps     waf.Deps
	lapi     string
	identity string
	wide     bool
	base     string
	mu       sync.Mutex
	token    string
	expires  time.Time
}

func init() {
	waf.Register(provider, New)
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func parseRoot(raw string) (string, error) {
	if raw == "" {
		raw = defaultRoot
	}
	if strings.ContainsAny(raw, " \t\r\n\x00,") {
		return "", errors.New("LAPI address must be a single bare address")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.Opaque != "" {
		return "", errors.New("LAPI address is invalid")
	}
	if parsed.Scheme != "https" && (parsed.Scheme != "http" || !loopback(parsed.Hostname())) {
		return "", errors.New("LAPI address must be https; plain http is accepted only on a loopback address")
	}
	return parsed.Scheme + "://" + parsed.Host + strings.TrimRight(parsed.EscapedPath(), "/"), nil
}

func New(cfg waf.Config, deps waf.Deps) (waf.Connector, error) {
	if cfg.Provider != provider {
		return nil, errors.New("the connection does not belong to the CrowdSec provider")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if deps.HTTP == nil || deps.Secrets == nil || deps.Now == nil {
		return nil, errors.New("the connector requires a network client, vault and clock")
	}
	if !ownerShape.MatchString(deps.Owner) {
		return nil, errors.New("owner marker is invalid")
	}
	if len(cfg.Settings) != len(required) {
		return nil, errors.New("connection settings must be exactly lapi_ref, bouncer_scope and identity_ref")
	}
	for _, key := range required {
		if _, ok := cfg.Settings[key]; !ok {
			return nil, errors.New("missing connection setting: " + key)
		}
	}
	c := &connector{cfg: cfg, deps: deps, lapi: cfg.Settings["lapi_ref"], identity: cfg.Settings["identity_ref"]}
	if !waf.SecretRef(c.lapi) || !waf.SecretRef(c.identity) {
		return nil, errors.New("lapi_ref and identity_ref can only be agent vault references")
	}
	switch cfg.Settings["bouncer_scope"] {
	case acknowledged:
		c.wide = true
	case routeOnly:
	default:
		return nil, errors.New("bouncer_scope must be ip_wide_acknowledged or route_only")
	}
	base, err := parseRoot(deps.Endpoint)
	if err != nil {
		return nil, err
	}
	c.base = base
	return c, nil
}

func (c *connector) Provider() string { return provider }

func (c *connector) Account() string { return provider + ":" + c.lapi }

func (c *connector) Capabilities() waf.Capabilities {
	limits := []waf.Limit{
		{Code: "ROUTE_SCOPE_NOT_SUPPORTED", Detail: "CrowdSec decisions are enforced IP-wide; hostname, method and path conditions cannot be carried."},
		{Code: "ENFORCEMENT_NOT_VERIFIABLE", Detail: "Whether the enforcing bouncer has pulled the decision cannot be read with a machine identity; evidence stays at membership level."},
		{Code: "FOREIGN_DECISIONS_PARTLY_VISIBLE", Detail: "A machine identity sees only decisions whose alert source is this address or a range containing it; decisions from community lists are not visible."},
	}
	if c.wide {
		limits = append(limits, waf.Limit{Code: "IP_WIDE_ACKNOWLEDGED", Detail: "The operator acknowledged that the block is enforced IP-wide instead of per route."})
	} else {
		limits = append(limits, waf.Limit{Code: "AUTOMATIC_BLOCK_DISABLED", Detail: "No decision is sent because bouncer_scope is not ip_wide_acknowledged."})
	}
	return waf.Capabilities{
		ReadMembership: true, Block: c.wide, Remove: true, LocalExpiry: true, ProviderExpiry: true, IPv4: true, IPv6: true,
		Limits: limits, Permissions: []string{"watchers:login", "alerts:read", "alerts:write", "decisions:delete"},
	}
}

func first(current, next error) error {
	if current != nil {
		return current
	}
	return next
}

func transportFailure(err error, connected, mutating bool) error {
	var failure *waf.Error
	if errors.As(err, &failure) {
		return failure
	}
	var verification *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case strings.Contains(err.Error(), "remote error: tls:"), errors.As(err, &verification), errors.As(err, &authority), errors.As(err, &hostname), errors.As(err, &invalid):
		return waf.Fail(waf.Auth, "TLS_REJECTED")
	case !connected:
		return waf.Fail(waf.Temporary, "CONNECT_FAILED")
	case mutating:
		return waf.Fail(waf.Unknown, "RESPONSE_LOST")
	}
	return waf.Fail(waf.Temporary, "READ_INTERRUPTED")
}

func (c *connector) send(ctx context.Context, method, path string, query url.Values, body any, token string, mutating bool) (reply, error) {
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var payload io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return reply{}, waf.Fail(waf.Rejected, "REQUEST_INVALID")
		}
		payload = bytes.NewReader(raw)
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var connected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }})
	req, err := http.NewRequestWithContext(ctx, method, target, payload)
	if err != nil {
		return reply{}, waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", agent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := c.deps.HTTP.Do(req)
	if err != nil {
		return reply{}, transportFailure(err, connected.Load(), mutating)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, readLimit+1))
	if len(raw) > readLimit {
		return reply{}, waf.Fail(waf.Rejected, "RESPONSE_TOO_LARGE")
	}
	if err != nil && !mutating {
		return reply{}, waf.Fail(waf.Temporary, "READ_INTERRUPTED")
	}
	return reply{status: res.StatusCode, body: raw, retry: res.Header.Get("Retry-After")}, nil
}

func strict(raw []byte, into any, exact bool) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if exact {
		decoder.DisallowUnknownFields()
	}
	if decoder.Decode(into) != nil {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

func (c *connector) login(ctx context.Context) (string, error) {
	raw, err := c.deps.Secrets.Resolve(ctx, c.identity)
	if err != nil {
		var failure *waf.Error
		if errors.As(err, &failure) {
			return "", failure
		}
		return "", waf.Fail(waf.Auth, "IDENTITY_UNAVAILABLE")
	}
	var identity struct {
		MachineID string `json:"machine_id"`
		Password  string `json:"password"`
	}
	if !strict(raw, &identity, true) || !machineShape.MatchString(identity.MachineID) || identity.Password == "" || len(identity.Password) > 256 || strings.ContainsAny(identity.Password, "\r\n\x00") {
		return "", waf.Fail(waf.Auth, "IDENTITY_INVALID")
	}
	out, err := c.send(ctx, http.MethodPost, loginPath, nil, map[string]string{"machine_id": identity.MachineID, "password": identity.Password}, "", false)
	if err != nil {
		return "", err
	}
	if failure := waf.FromHTTP(out.status, out.retry, c.deps.Now()); failure != nil {
		return "", failure
	}
	var session struct {
		Expire string `json:"expire"`
		Token  string `json:"token"`
	}
	if out.status != http.StatusOK || !strict(out.body, &session, false) || session.Token == "" || strings.ContainsAny(session.Token, " \r\n\x00") {
		return "", waf.Fail(waf.Temporary, "MALFORMED_RESPONSE")
	}
	c.token, c.expires = session.Token, time.Time{}
	if expire, err := time.Parse(time.RFC3339, session.Expire); err == nil {
		c.expires = expire
	}
	return c.token, nil
}

func (c *connector) bearer(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.deps.Now().Add(tokenMargin).Before(c.expires) {
		return c.token, nil
	}
	c.token = ""
	return c.login(ctx)
}

func (c *connector) forget(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token == token {
		c.token, c.expires = "", time.Time{}
	}
}

func (c *connector) call(ctx context.Context, method, path string, query url.Values, body any, mutating bool) (reply, error) {
	var out reply
	for attempt := range 2 {
		token, err := c.bearer(ctx)
		if err != nil {
			return reply{}, err
		}
		if out, err = c.send(ctx, method, path, query, body, token, mutating); err != nil {
			return reply{}, err
		}
		if out.status != http.StatusUnauthorized || attempt == 1 {
			break
		}
		c.forget(token)
	}
	return out, nil
}

func (c *connector) refused(out reply, accepted ...int) error {
	for _, status := range accepted {
		if out.status == status {
			return nil
		}
	}
	if failure := waf.FromHTTP(out.status, out.retry, c.deps.Now()); failure != nil {
		return failure
	}
	return waf.Fail(waf.Temporary, "MALFORMED_RESPONSE")
}

func lookup(ip netip.Addr) url.Values {
	return url.Values{"ip": {ip.String()}}
}

func filter(query url.Values, limit int) url.Values {
	out := url.Values{"has_active_decision": {"true"}, "decision_type": {"ban"}, "limit": {strconv.Itoa(limit)}}
	for name, values := range query {
		out[name] = values
	}
	return out
}

func (c *connector) search(ctx context.Context, query url.Values, limit int) ([]entry, error) {
	out, err := c.call(ctx, http.MethodGet, alertsPath, filter(query, limit), nil, false)
	if err != nil {
		return nil, err
	}
	if err := c.refused(out, http.StatusOK); err != nil {
		return nil, err
	}
	var alerts []struct {
		Decisions []struct {
			ID        *int64  `json:"id"`
			Origin    *string `json:"origin"`
			Type      *string `json:"type"`
			Scope     *string `json:"scope"`
			Value     *string `json:"value"`
			Duration  *string `json:"duration"`
			Scenario  *string `json:"scenario"`
			Simulated bool    `json:"simulated"`
		} `json:"decisions"`
	}
	if !strict(out.body, &alerts, false) {
		return nil, waf.Fail(waf.Temporary, "MALFORMED_RESPONSE")
	}
	if len(alerts) >= limit {
		return nil, waf.Fail(waf.Rejected, "RESULT_TRUNCATED")
	}
	entries := []entry{}
	for _, alert := range alerts {
		for _, d := range alert.Decisions {
			if d.ID == nil || *d.ID < 1 || d.Origin == nil || d.Type == nil || d.Scope == nil || d.Value == nil || d.Duration == nil || d.Scenario == nil {
				return nil, waf.Fail(waf.Temporary, "MALFORMED_RESPONSE")
			}
			remaining, err := time.ParseDuration(*d.Duration)
			if err != nil {
				return nil, waf.Fail(waf.Temporary, "MALFORMED_RESPONSE")
			}
			if !strings.EqualFold(*d.Type, "ban") || d.Simulated || remaining <= 0 {
				continue
			}
			item := entry{id: *d.ID, origin: *d.Origin, scenario: *d.Scenario, remaining: remaining}
			switch strings.ToLower(*d.Scope) {
			case "ip":
				addr, err := netip.ParseAddr(*d.Value)
				if err != nil || addr.Zone() != "" {
					return nil, waf.Fail(waf.Temporary, "MALFORMED_RESPONSE")
				}
				addr = addr.Unmap()
				item.prefix = netip.PrefixFrom(addr, addr.BitLen())
			case "range":
				prefix, err := netip.ParsePrefix(*d.Value)
				if err != nil {
					return nil, waf.Fail(waf.Temporary, "MALFORMED_RESPONSE")
				}
				item.prefix = prefix.Masked()
			default:
				continue
			}
			entries = append(entries, item)
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].id < entries[j].id })
	return entries, nil
}

func (c *connector) marker(member waf.Member) string {
	return c.deps.Owner + " " + member.ActionID
}

func (c *connector) ours(item entry) bool {
	return item.origin == c.deps.Owner && strings.HasPrefix(item.scenario, c.deps.Owner+" ") && item.prefix.IsSingleIP()
}

func (c *connector) classify(entries []entry, ip netip.Addr, member waf.Member, byMarker bool) picture {
	var out picture
	for i := range entries {
		item := entries[i]
		if !item.prefix.Contains(ip) {
			continue
		}
		out.present = true
		if !c.ours(item) {
			out.foreign = true
			continue
		}
		named := member.ActionID != "" && item.scenario == c.marker(member)
		referred := member.RemoteRef != "" && strconv.FormatInt(item.id, 10) == member.RemoteRef
		if out.mine == nil && (referred || (named && (byMarker || member.RemoteRef == ""))) {
			out.mine = &entries[i]
		}
	}
	return out
}

func (c *connector) admit(member waf.Member, adding bool) (netip.Addr, int64, error) {
	ip := member.IP
	if !ip.IsValid() || ip.Zone() != "" {
		return netip.Addr{}, 0, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return netip.Addr{}, 0, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if !adding {
		return ip, 0, nil
	}
	if member.Validate() != nil || !actionShape.MatchString(member.ActionID) {
		return netip.Addr{}, 0, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if member.Scope != c.cfg.Scope {
		return netip.Addr{}, 0, waf.Fail(waf.Rejected, "SCOPE_MISMATCH")
	}
	if !c.wide {
		return netip.Addr{}, 0, waf.Fail(waf.Unsupported, "ROUTE_SCOPE_NOT_SUPPORTED")
	}
	seconds := int64(member.Remaining(c.deps.Now()) / time.Second)
	if seconds < 1 {
		return netip.Addr{}, 0, waf.Fail(waf.Rejected, "MEMBER_EXPIRED")
	}
	return ip, seconds, nil
}

func (c *connector) report(presence waf.Presence, owner waf.Owner, evidence string, mine *entry, limit time.Time) waf.Status {
	status := waf.Status{Presence: presence, Owner: owner, Evidence: evidence, CheckedAt: c.deps.Now()}
	if mine != nil {
		status.RemoteRef = strconv.FormatInt(mine.id, 10)
		status.ProviderExpiry = status.CheckedAt.Add(mine.remaining)
		if !limit.IsZero() && status.ProviderExpiry.After(limit) {
			status.ProviderExpiry = limit
		}
	}
	return status
}

func (c *connector) alert(ip netip.Addr, member waf.Member, seconds int64) []map[string]any {
	stamp := c.deps.Now().UTC().Format(time.RFC3339)
	return []map[string]any{{
		"scenario": c.marker(member), "scenario_hash": "", "scenario_version": "", "message": c.marker(member),
		"events_count": 1, "start_at": stamp, "stop_at": stamp, "capacity": 0, "leakspeed": "0", "simulated": false,
		"events": []any{}, "remediation": true,
		"source": map[string]any{"scope": "Ip", "value": ip.String(), "ip": ip.String()},
		"decisions": []map[string]any{{
			"origin": c.deps.Owner, "type": "ban", "scope": "Ip", "value": ip.String(),
			"duration": strconv.FormatInt(seconds, 10) + "s", "scenario": c.marker(member),
		}},
	}}
}

func (c *connector) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, seconds, err := c.admit(member, true)
	if err != nil {
		return waf.Status{}, err
	}
	entries, err := c.search(ctx, lookup(ip), lookupLimit)
	if err != nil {
		return waf.Status{}, err
	}
	seen := c.classify(entries, ip, member, true)
	switch {
	case seen.mine != nil:
		return c.report(waf.Present, waf.OwnerOurs, waf.EvidenceMembership, seen.mine, member.ExpiresAt), nil
	case seen.foreign:
		return c.report(waf.Present, waf.OwnerForeign, waf.EvidenceMembership, nil, time.Time{}), nil
	}
	out, problem := c.call(ctx, http.MethodPost, alertsPath, nil, c.alert(ip, member, seconds), true)
	if problem == nil {
		problem = c.refused(out, http.StatusCreated)
	}
	entries, err = c.search(ctx, lookup(ip), lookupLimit)
	if err != nil {
		return waf.Status{}, first(problem, err)
	}
	seen = c.classify(entries, ip, member, true)
	if seen.mine == nil {
		return waf.Status{}, first(problem, waf.Fail(waf.Rejected, "DECISION_NOT_CREATED"))
	}
	return c.report(waf.Present, waf.OwnerOurs, waf.EvidenceMembership, seen.mine, member.ExpiresAt), nil
}

func (c *connector) Status(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, _, err := c.admit(member, false)
	if err != nil {
		return waf.Status{}, err
	}
	entries, err := c.search(ctx, lookup(ip), lookupLimit)
	if err != nil {
		return waf.Status{}, err
	}
	seen := c.classify(entries, ip, member, false)
	switch {
	case seen.mine != nil:
		return c.report(waf.Present, waf.OwnerOurs, waf.EvidenceMembership, seen.mine, time.Time{}), nil
	case seen.foreign:
		return c.report(waf.Present, waf.OwnerForeign, waf.EvidenceMembership, nil, time.Time{}), nil
	}
	return c.report(waf.Absent, waf.OwnerUnknown, waf.EvidenceMembership, nil, time.Time{}), nil
}

func (c *connector) Remove(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, _, err := c.admit(member, false)
	if err != nil {
		return waf.Status{}, err
	}
	if member.RemoteRef == "" && !actionShape.MatchString(member.ActionID) {
		return waf.Status{}, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	entries, err := c.search(ctx, lookup(ip), lookupLimit)
	if err != nil {
		return waf.Status{}, err
	}
	seen := c.classify(entries, ip, member, false)
	switch {
	case !member.Claimed && seen.present, seen.mine == nil && seen.foreign:
		return c.report(waf.Present, waf.OwnerForeign, waf.EvidenceMembership, nil, time.Time{}), nil
	case !member.Claimed || seen.mine == nil:
		return c.report(waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval, nil, time.Time{}), nil
	}
	target := seen.mine.id
	out, problem := c.call(ctx, http.MethodDelete, decisionPath+strconv.FormatInt(target, 10), nil, nil, true)
	if problem == nil {
		problem = c.refused(out, http.StatusOK, http.StatusNotFound)
	}
	entries, err = c.search(ctx, lookup(ip), lookupLimit)
	if err != nil {
		return waf.Status{}, first(problem, err)
	}
	for _, item := range entries {
		if item.id == target {
			return waf.Status{}, first(problem, waf.Fail(waf.Temporary, "REMOVAL_NOT_VISIBLE"))
		}
	}
	return c.report(waf.Absent, waf.OwnerOurs, waf.EvidenceRemoval, nil, time.Time{}), nil
}

func (c *connector) Members(ctx context.Context) ([]waf.Remote, error) {
	entries, err := c.search(ctx, url.Values{"origin": {c.deps.Owner}}, listingLimit)
	if err != nil {
		return nil, err
	}
	out := []waf.Remote{}
	for _, item := range entries {
		if c.ours(item) {
			out = append(out, waf.Remote{IP: item.prefix.Addr(), RemoteRef: strconv.FormatInt(item.id, 10), Owner: waf.OwnerOurs})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].IP.Less(out[j].IP) })
	return out, nil
}

func (c *connector) Test(ctx context.Context, scope waf.Scope) (waf.Report, error) {
	report := waf.Report{Granted: []string{}, Missing: []string{}, Capabilities: c.Capabilities(), CheckedAt: c.deps.Now()}
	report.ScopeIssues = []waf.Limit{{Code: "ROUTE_SCOPE_NOT_SUPPORTED", Detail: "CrowdSec decisions are enforced IP-wide; hostname, method and path conditions cannot be proven or carried."}}
	if scope != c.cfg.Scope {
		report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: "SCOPE_MISMATCH", Detail: "The probed scope is not the same as this connection's scope."})
	}
	judge := func(err error) {
		code := waf.CodeOf(err)
		report.Reachable = code != "CONNECT_FAILED" && code != "READ_INTERRUPTED" && code != "TLS_REJECTED"
		detail := "The LAPI check could not be completed."
		if waf.KindOf(err) == waf.Auth {
			detail = "The machine identity was not accepted by LAPI."
		}
		report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: code, Detail: detail})
	}
	if _, err := c.bearer(ctx); err != nil {
		judge(err)
		return report, nil
	}
	report.Reachable, report.Authorized = true, true
	report.Granted = append(report.Granted, "watchers:login")
	out, err := c.call(ctx, http.MethodGet, alertsPath, filter(url.Values{"origin": {c.deps.Owner}}, 1), nil, false)
	if err == nil {
		err = c.refused(out, http.StatusOK)
	}
	if err != nil {
		if waf.KindOf(err) == waf.Auth {
			report.Authorized = false
			report.Missing = append(report.Missing, "alerts:read")
		}
		judge(err)
		return report, nil
	}
	report.Granted = append(report.Granted, "alerts:read")
	return report, nil
}

func (c *connector) Preview(operation string, member waf.Member) ([]waf.Step, error) {
	if operation != waf.OpAdd && operation != waf.OpStatus && operation != waf.OpRemove {
		return nil, waf.Fail(waf.Rejected, "OPERATION_UNKNOWN")
	}
	ip, seconds, err := c.admit(member, operation == waf.OpAdd)
	if err != nil {
		return nil, err
	}
	open := waf.Mask(map[string]string{"Accept": "application/json", "Content-Type": "application/json", "User-Agent": agent})
	read := waf.Mask(map[string]string{"Accept": "application/json", "User-Agent": agent, "Authorization": "Bearer token"})
	write := waf.Mask(map[string]string{"Accept": "application/json", "Content-Type": "application/json", "User-Agent": agent, "Authorization": "Bearer token"})
	search := c.base + alertsPath + "?" + filter(lookup(ip), lookupLimit).Encode()
	steps := []waf.Step{
		{Operation: operation, Method: http.MethodPost, URL: c.base + loginPath, Headers: open, Body: map[string]string{"machine_id": hidden, "password": hidden}, Note: "The token is kept in memory until it expires; this step is skipped while a valid token exists."},
		{Operation: operation, Method: http.MethodGet, URL: search, Headers: read, Note: "Active ban decisions covering the address are read."},
	}
	switch operation {
	case waf.OpAdd:
		steps = append(steps,
			waf.Step{Operation: operation, Method: http.MethodPost, URL: c.base + alertsPath, Headers: write, Body: c.alert(ip, member, seconds), Note: "Sent only if neither our own decision nor an active ban from another source exists; the duration is the remaining time, rounded down to the second."},
			waf.Step{Operation: operation, Method: http.MethodGet, URL: search, Headers: read, Note: "The decision is verified by reading it again by ID."})
	case waf.OpRemove:
		id := "{decision_id}"
		if idShape.MatchString(member.RemoteRef) {
			id = member.RemoteRef
		}
		steps = append(steps,
			waf.Step{Operation: operation, Method: http.MethodDelete, URL: c.base + decisionPath + id, Headers: read, Note: "Only a decision whose origin and scenario marker are ours is deleted, by its own ID; no deletion is made by IP or range."},
			waf.Step{Operation: operation, Method: http.MethodGet, URL: search, Headers: read, Note: "It is verified by reading again that the decision is no longer active."})
	}
	return steps, nil
}

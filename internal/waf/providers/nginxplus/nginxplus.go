package nginxplus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/egress"
)

const (
	provider    = "nginx_plus"
	callTimeout = 10 * time.Second
	readLimit   = 1 << 20
	maxReplicas = 16
	mismatch    = "REPLICA_MISMATCH"
)

var (
	clusterShape  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	versionShape  = regexp.MustCompile(`^[1-9][0-9]?$`)
	zoneShape     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	locationShape = regexp.MustCompile(`^[A-Za-z0-9/_.@~=-]{1,128}$`)
	ownerShape    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:/._-]{0,95}$`)
	actionShape   = regexp.MustCompile(`^[A-Za-z0-9_.:-]{12,80}$`)
	buildShape    = regexp.MustCompile(`^nginx-plus-r[0-9]{1,3}(-p[0-9]{1,2})?$`)
	known         = map[string]bool{"cluster_id": true, "api_version": true, "zone_name": true, "location_id": true, "agent_identity_ref": true, "scope_attested": false}
)

type reply struct {
	status int
	body   []byte
	retry  string
}

type view struct {
	mine    []string
	foreign bool
}

type state struct {
	read bool
	view view
	err  error
}

type connector struct {
	cfg      waf.Config
	deps     waf.Deps
	cluster  string
	version  string
	zone     string
	location string
	identity string
	attested bool
	replicas []string
	mu       sync.Mutex
	digest   [sha256.Size]byte
	secured  *http.Client
}

func init() {
	waf.Register(provider, New)
}

func attestation(scope waf.Scope) string {
	return scope.Method + " " + scope.Host + scope.Path
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func parseReplicas(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	if strings.ContainsAny(raw, " \t\r\n\x00") {
		return nil, errors.New("replica addresses cannot contain spaces or line breaks")
	}
	items := strings.Split(raw, ",")
	if len(items) > maxReplicas {
		return nil, errors.New("too many replicas")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, item := range items {
		parsed, err := url.Parse(item)
		if err != nil || parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.Opaque != "" {
			return nil, errors.New("replica address is invalid")
		}
		if parsed.Scheme != "https" && (parsed.Scheme != "http" || !loopback(parsed.Hostname())) {
			return nil, errors.New("replica address must be https; plain http is accepted only on a loopback address")
		}
		base := parsed.Scheme + "://" + parsed.Host + strings.TrimRight(parsed.EscapedPath(), "/")
		if seen[base] {
			return nil, errors.New("replica address is repeated")
		}
		seen[base] = true
		out = append(out, base)
	}
	return out, nil
}

func New(cfg waf.Config, deps waf.Deps) (waf.Connector, error) {
	if cfg.Provider != provider {
		return nil, errors.New("the connection does not belong to the NGINX Plus provider")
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
	for key := range cfg.Settings {
		if _, ok := known[key]; !ok {
			return nil, fmt.Errorf("unknown connection setting: %s", key)
		}
	}
	for key, required := range known {
		if _, ok := cfg.Settings[key]; required && !ok {
			return nil, fmt.Errorf("missing connection setting: %s", key)
		}
	}
	c := &connector{
		cfg: cfg, deps: deps, cluster: cfg.Settings["cluster_id"], version: cfg.Settings["api_version"],
		zone: cfg.Settings["zone_name"], location: cfg.Settings["location_id"], identity: cfg.Settings["agent_identity_ref"],
	}
	switch {
	case !clusterShape.MatchString(c.cluster):
		return nil, errors.New("cluster_id is invalid")
	case !versionShape.MatchString(c.version):
		return nil, errors.New("api_version must be an integer between 1 and 99")
	case !zoneShape.MatchString(c.zone):
		return nil, errors.New("zone_name is invalid")
	case !locationShape.MatchString(c.location):
		return nil, errors.New("location_id is invalid")
	case !waf.SecretRef(c.identity):
		return nil, errors.New("agent_identity_ref can only be an agent vault reference")
	}
	if value, ok := cfg.Settings["scope_attested"]; ok {
		if value != attestation(cfg.Scope) {
			return nil, errors.New("scope_attested must equal the connection scope: method, space, hostname and path")
		}
		c.attested = true
	}
	replicas, err := parseReplicas(deps.Endpoint)
	if err != nil {
		return nil, err
	}
	c.replicas = replicas
	return c, nil
}

func (c *connector) Provider() string { return provider }

func (c *connector) Account() string { return provider + ":" + c.cluster }

func (c *connector) Capabilities() waf.Capabilities {
	limits := []waf.Limit{
		{Code: "LICENCE_REQUIRED", Detail: "The API and keyval modules exist only in the NGINX Plus subscription; they do not work with open source nginx."},
		{Code: "ZONE_TYPE_NOT_VERIFIABLE", Detail: "The keyval_zone type cannot be read from the API; the zone must be type=ip or type=string, and type=prefix must not be used."},
		{Code: "PROVIDER_EXPIRY_NOT_USED", Detail: "Because the API does not reveal whether timeout is enabled on the zone, provider-side expiry is not used; the entry is deleted individually when the duration ends."},
	}
	if c.attested {
		limits = append(limits, waf.Limit{Code: "SCOPE_OPERATOR_ATTESTED", Detail: "That the blocking rule is bound to location " + c.location + " cannot be proven through the API; it relies on the operator's attestation."})
	} else {
		limits = append(limits, waf.Limit{Code: "SCOPE_NOT_VERIFIABLE", Detail: c.location + ": the map and if rule in this location cannot be read through the API; the scope cannot be proven."})
	}
	return waf.Capabilities{
		ReadMembership: true, Block: true, Remove: true, LocalExpiry: true, RouteScope: c.attested, IPv4: true, IPv6: true,
		Limits: limits, Permissions: []string{"api:read", "keyval:read", "keyval:write"},
	}
}

func first(current, next error) error {
	if current != nil {
		return current
	}
	return next
}

func (c *connector) derive(pair *tls.Certificate) (*http.Client, error) {
	base := c.deps.HTTP
	var transport *http.Transport
	switch current := base.Transport.(type) {
	case nil:
		standard, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return nil, waf.Fail(waf.Unsupported, "CLIENT_CERT_NOT_SUPPORTED")
		}
		transport = standard.Clone()
	case *http.Transport:
		transport = current.Clone()
	default:
		client, err := egress.WithClientCertificate(base, func(context.Context) (*tls.Certificate, error) { return pair, nil })
		if err != nil || client == nil {
			return nil, waf.Fail(waf.Unsupported, "CLIENT_CERT_NOT_SUPPORTED")
		}
		return client, nil
	}
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	transport.TLSClientConfig.Certificates = []tls.Certificate{*pair}
	redirect := base.CheckRedirect
	if redirect == nil {
		redirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return &http.Client{Transport: transport, CheckRedirect: redirect, Timeout: base.Timeout}, nil
}

func (c *connector) client(ctx context.Context, base string) (*http.Client, error) {
	if strings.HasPrefix(base, "http://") {
		return c.deps.HTTP, nil
	}
	raw, err := c.deps.Secrets.Resolve(ctx, c.identity)
	if err != nil {
		var failure *waf.Error
		if errors.As(err, &failure) {
			return nil, failure
		}
		return nil, waf.Fail(waf.Auth, "IDENTITY_UNAVAILABLE")
	}
	digest := sha256.Sum256(raw)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.secured != nil && digest == c.digest {
		return c.secured, nil
	}
	pair, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		return nil, waf.Fail(waf.Auth, "IDENTITY_INVALID")
	}
	client, err := c.derive(&pair)
	if err != nil {
		return nil, err
	}
	if c.secured != nil {
		c.secured.CloseIdleConnections()
	}
	c.secured, c.digest = client, digest
	return client, nil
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

func (c *connector) send(ctx context.Context, base, method, path string, body any) (reply, error) {
	if method != http.MethodGet && method != http.MethodPost && method != http.MethodPatch {
		return reply{}, waf.Fail(waf.Unsupported, "METHOD_NOT_ALLOWED")
	}
	client, err := c.client(ctx, base)
	if err != nil {
		return reply{}, err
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
	req, err := http.NewRequestWithContext(ctx, method, base+path, payload)
	if err != nil {
		return reply{}, waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := client.Do(req)
	if err != nil {
		return reply{}, transportFailure(err, connected.Load(), method != http.MethodGet)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, readLimit+1))
	if len(raw) > readLimit {
		return reply{}, waf.Fail(waf.Rejected, "RESPONSE_TOO_LARGE")
	}
	if err != nil && method == http.MethodGet {
		return reply{}, waf.Fail(waf.Temporary, "READ_INTERRUPTED")
	}
	return reply{status: res.StatusCode, body: raw, retry: res.Header.Get("Retry-After")}, nil
}

func (c *connector) fault(out reply, base string) *waf.Error {
	if out.status < 400 {
		return nil
	}
	var problem struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(out.body, &problem) != nil || problem.Error.Code == "" {
		switch {
		case out.status == http.StatusBadRequest && strings.HasPrefix(base, "https://"):
			return waf.Fail(waf.Auth, "CLIENT_CERT_REJECTED")
		case out.status == http.StatusNotFound:
			return waf.Fail(waf.Unsupported, "LICENCE_REQUIRED")
		}
		return waf.FromHTTP(out.status, out.retry, c.deps.Now())
	}
	switch problem.Error.Code {
	case "KeyvalNotFound":
		return waf.Fail(waf.Rejected, "ZONE_NOT_FOUND")
	case "UnknownVersion":
		return waf.Fail(waf.Rejected, "API_VERSION_NOT_SUPPORTED")
	case "MethodDisabled":
		return waf.Fail(waf.Rejected, "WRITE_DISABLED")
	case "KeyvalKeyExists", "EntryExists":
		return waf.Fail(waf.Conflict, "KEY_EXISTS")
	case "KeyvalKeyNotFound":
		return waf.Fail(waf.Rejected, "KEY_NOT_FOUND")
	}
	if out.status == http.StatusRequestEntityTooLarge {
		return waf.Fail(waf.Rejected, "REQUEST_TOO_LARGE")
	}
	return waf.FromHTTP(out.status, out.retry, c.deps.Now())
}

func (c *connector) root() string {
	return "/api/" + c.version
}

func (c *connector) zonePath() string {
	return c.root() + "/http/keyvals/" + url.PathEscape(c.zone)
}

func (c *connector) fetch(ctx context.Context, base, path string, into any) error {
	out, err := c.send(ctx, base, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if failure := c.fault(out, base); failure != nil {
		return failure
	}
	decoder := json.NewDecoder(bytes.NewReader(out.body))
	if out.status != http.StatusOK || decoder.Decode(into) != nil {
		return waf.Fail(waf.Temporary, "MALFORMED_RESPONSE")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return waf.Fail(waf.Temporary, "MALFORMED_RESPONSE")
	}
	return nil
}

func (c *connector) entries(ctx context.Context, base string) (map[string]string, error) {
	var zone map[string]string
	if err := c.fetch(ctx, base, c.zonePath(), &zone); err != nil {
		return nil, err
	}
	if zone == nil {
		return nil, waf.Fail(waf.Temporary, "MALFORMED_RESPONSE")
	}
	return zone, nil
}

func (c *connector) write(ctx context.Context, base, method, key string, value any, expected int) error {
	out, err := c.send(ctx, base, method, c.zonePath(), map[string]any{key: value})
	if err != nil {
		return err
	}
	if out.status == expected {
		return nil
	}
	if failure := c.fault(out, base); failure != nil {
		return failure
	}
	return waf.Fail(waf.Temporary, "MALFORMED_RESPONSE")
}

func parseKey(key string) (netip.Prefix, bool) {
	if addr, err := netip.ParseAddr(key); err == nil {
		if addr.Zone() != "" {
			return netip.Prefix{}, false
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	if prefix, err := netip.ParsePrefix(key); err == nil {
		return prefix.Masked(), true
	}
	return netip.Prefix{}, false
}

func (c *connector) ours(value string) bool {
	return strings.HasPrefix(value, c.deps.Owner+" ")
}

func (c *connector) look(zone map[string]string, ip netip.Addr) view {
	var out view
	for key, value := range zone {
		prefix, ok := parseKey(key)
		if !ok || !prefix.Contains(ip) {
			continue
		}
		if prefix.IsSingleIP() && c.ours(value) {
			out.mine = append(out.mine, key)
			continue
		}
		out.foreign = true
	}
	sort.Strings(out.mine)
	return out
}

func (c *connector) survey(ctx context.Context, ip netip.Addr) []state {
	states := make([]state, len(c.replicas))
	for i, base := range c.replicas {
		zone, err := c.entries(ctx, base)
		if err != nil {
			states[i].err = err
			continue
		}
		states[i].read, states[i].view = true, c.look(zone, ip)
	}
	return states
}

func tally(states []state) (mine, foreign, unread int, failure error) {
	for _, item := range states {
		failure = first(failure, item.err)
		switch {
		case !item.read:
			unread++
		case len(item.view.mine) > 0:
			mine++
		}
		if item.read && item.view.foreign {
			foreign++
		}
	}
	return mine, foreign, unread, failure
}

func (c *connector) admit(member waf.Member, adding bool) (netip.Addr, error) {
	ip := member.IP
	if !ip.IsValid() || ip.Zone() != "" {
		return netip.Addr{}, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return netip.Addr{}, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if !adding {
		return ip, nil
	}
	if member.Validate() != nil || !actionShape.MatchString(member.ActionID) {
		return netip.Addr{}, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if member.Scope != c.cfg.Scope {
		return netip.Addr{}, waf.Fail(waf.Rejected, "SCOPE_MISMATCH")
	}
	if !member.ExpiresAt.After(c.deps.Now()) {
		return netip.Addr{}, waf.Fail(waf.Rejected, "MEMBER_EXPIRED")
	}
	return ip, nil
}

func (c *connector) report(presence waf.Presence, owner waf.Owner, ip netip.Addr, evidence, operation string) waf.Status {
	status := waf.Status{Presence: presence, Owner: owner, Evidence: evidence, Operation: operation, CheckedAt: c.deps.Now()}
	if owner == waf.OwnerOurs && presence != waf.Absent {
		status.RemoteRef = waf.Prefix(ip)
	}
	return status
}

func (c *connector) synced(ctx context.Context) bool {
	for _, base := range c.replicas {
		var node struct {
			Zones map[string]json.RawMessage `json:"zones"`
		}
		if c.fetch(ctx, base, c.root()+"/stream/zone_sync/", &node) != nil {
			return false
		}
		if _, ok := node.Zones[c.zone]; !ok {
			return false
		}
	}
	return true
}

func (c *connector) settle(ctx context.Context, states []state, ip netip.Addr) (waf.Status, error) {
	mine, foreign, unread, failure := tally(states)
	if mine == 0 {
		switch {
		case foreign > 0:
			return c.report(waf.Present, waf.OwnerForeign, ip, waf.EvidenceMembership, ""), nil
		case unread > 0:
			return waf.Status{}, failure
		}
		return c.report(waf.Absent, waf.OwnerUnknown, ip, waf.EvidenceMembership, ""), nil
	}
	covered := 0
	for _, item := range states {
		if item.read && (len(item.view.mine) > 0 || item.view.foreign) {
			covered++
		}
	}
	if covered == len(states) || (unread == 0 && c.synced(ctx)) {
		return c.report(waf.Present, waf.OwnerOurs, ip, waf.EvidenceMembership, ""), nil
	}
	return c.report(waf.Pending, waf.OwnerOurs, ip, waf.EvidenceAccepted, mismatch), nil
}

func (c *connector) ready() error {
	if len(c.replicas) == 0 {
		return waf.Fail(waf.Rejected, "ENDPOINT_NOT_CONFIGURED")
	}
	return nil
}

func (c *connector) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, err := c.admit(member, true)
	if err != nil {
		return waf.Status{}, err
	}
	if err := c.ready(); err != nil {
		return waf.Status{}, err
	}
	states := c.survey(ctx, ip)
	_, foreign, unread, failure := tally(states)
	if foreign > 0 {
		return c.report(waf.Present, waf.OwnerForeign, ip, waf.EvidenceMembership, ""), nil
	}
	if unread == len(states) {
		return waf.Status{}, failure
	}
	key, value := ip.String(), c.deps.Owner+" "+member.ActionID
	for i, base := range c.replicas {
		if !states[i].read || len(states[i].view.mine) > 0 {
			continue
		}
		problem := c.write(ctx, base, http.MethodPost, key, value, http.StatusCreated)
		zone, err := c.entries(ctx, base)
		if err != nil {
			states[i] = state{err: first(problem, err)}
			continue
		}
		states[i].view = c.look(zone, ip)
		if len(states[i].view.mine) == 0 {
			states[i].err = first(problem, waf.Fail(waf.Temporary, "WRITE_NOT_VISIBLE"))
		}
	}
	mine, foreign, _, failure := tally(states)
	if foreign > 0 && mine == 0 {
		return c.report(waf.Present, waf.OwnerForeign, ip, waf.EvidenceMembership, ""), nil
	}
	if mine == 0 {
		return waf.Status{}, failure
	}
	return c.settle(ctx, states, ip)
}

func (c *connector) Status(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, err := c.admit(member, false)
	if err != nil {
		return waf.Status{}, err
	}
	if err := c.ready(); err != nil {
		return waf.Status{}, err
	}
	states := c.survey(ctx, ip)
	if _, _, unread, failure := tally(states); unread == len(states) {
		return waf.Status{}, failure
	}
	return c.settle(ctx, states, ip)
}

func (c *connector) Remove(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, err := c.admit(member, false)
	if err != nil {
		return waf.Status{}, err
	}
	if err := c.ready(); err != nil {
		return waf.Status{}, err
	}
	states := c.survey(ctx, ip)
	mine, foreign, unread, failure := tally(states)
	if unread == len(states) {
		return waf.Status{}, failure
	}
	if !member.Claimed || (member.RemoteRef != "" && member.RemoteRef != waf.Prefix(ip)) {
		switch {
		case mine > 0 || foreign > 0:
			return c.report(waf.Present, waf.OwnerForeign, ip, waf.EvidenceMembership, ""), nil
		case unread > 0:
			return waf.Status{}, failure
		}
		return c.report(waf.Absent, waf.OwnerUnknown, ip, waf.EvidenceRemoval, ""), nil
	}
	removed := 0
	var problem error
	for i, base := range c.replicas {
		if !states[i].read {
			problem = first(problem, states[i].err)
			continue
		}
		if len(states[i].view.mine) == 0 {
			continue
		}
		var failed error
		for _, key := range states[i].view.mine {
			if err := c.write(ctx, base, http.MethodPatch, key, nil, http.StatusNoContent); err != nil && waf.CodeOf(err) != "KEY_NOT_FOUND" {
				failed = first(failed, err)
			}
		}
		zone, err := c.entries(ctx, base)
		if err != nil {
			problem = first(problem, first(failed, err))
			continue
		}
		states[i].view = c.look(zone, ip)
		if len(states[i].view.mine) > 0 {
			problem = first(problem, first(failed, waf.Fail(waf.Temporary, "REMOVAL_NOT_VISIBLE")))
			continue
		}
		removed++
	}
	if problem != nil {
		return waf.Status{}, problem
	}
	_, foreign, _, _ = tally(states)
	switch {
	case removed > 0:
		return c.report(waf.Absent, waf.OwnerOurs, ip, waf.EvidenceRemoval, ""), nil
	case foreign > 0:
		return c.report(waf.Present, waf.OwnerForeign, ip, waf.EvidenceMembership, ""), nil
	}
	return c.report(waf.Absent, waf.OwnerUnknown, ip, waf.EvidenceRemoval, ""), nil
}

func (c *connector) Members(ctx context.Context) ([]waf.Remote, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	found := map[netip.Addr]bool{}
	for _, base := range c.replicas {
		zone, err := c.entries(ctx, base)
		if err != nil {
			return nil, err
		}
		for key, value := range zone {
			if prefix, ok := parseKey(key); ok && prefix.IsSingleIP() && c.ours(value) {
				found[prefix.Addr()] = true
			}
		}
	}
	out := make([]waf.Remote, 0, len(found))
	for ip := range found {
		out = append(out, waf.Remote{IP: ip, RemoteRef: waf.Prefix(ip), Owner: waf.OwnerOurs})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP.Less(out[j].IP) })
	return out, nil
}

func (c *connector) Test(ctx context.Context, scope waf.Scope) (waf.Report, error) {
	report := waf.Report{Granted: []string{}, Missing: []string{}, ScopeIssues: []waf.Limit{}, Capabilities: c.Capabilities(), CheckedAt: c.deps.Now()}
	noted := map[string]bool{}
	note := func(code, detail string) {
		if !noted[code] {
			noted[code] = true
			report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: code, Detail: detail})
		}
	}
	if len(c.replicas) == 0 {
		note("ENDPOINT_NOT_CONFIGURED", "Replica addresses are not defined in the worker's local configuration.")
		return report, nil
	}
	report.Reachable, report.Authorized = true, true
	api, keyval := true, true
	judge := func(err error) {
		switch code := waf.CodeOf(err); {
		case code == "CONNECT_FAILED" || code == "READ_INTERRUPTED":
			report.Reachable = false
			note("REPLICA_UNREACHABLE", "At least one replica could not be reached; the whole cluster could not be verified.")
		case waf.KindOf(err) == waf.Auth:
			report.Authorized = false
			note("IDENTITY_REJECTED", "The agent identity was not accepted on at least one replica.")
		case code == "LICENCE_REQUIRED":
			note("LICENCE_REQUIRED", "API not found: the replica is not NGINX Plus or the api location is not defined.")
		case code == "API_VERSION_NOT_SUPPORTED":
			note("API_VERSION_NOT_SUPPORTED", "The configured API version is not supported on at least one replica.")
		case code == "ZONE_NOT_FOUND":
			note("ZONE_NOT_FOUND", "The keyval zone is not defined on at least one replica.")
		default:
			note("REPLICA_CHECK_FAILED", "At least one replica check could not be completed.")
		}
	}
	for i, base := range c.replicas {
		var instance struct {
			Build string `json:"build"`
		}
		if err := c.fetch(ctx, base, c.root()+"/nginx", &instance); err != nil {
			api, keyval = false, false
			judge(err)
			continue
		}
		if !buildShape.MatchString(instance.Build) {
			note("LICENCE_REQUIRED", "The replica did not identify itself as an NGINX Plus build.")
		} else if i == 0 {
			report.Plan = instance.Build
		}
		if _, err := c.entries(ctx, base); err != nil {
			keyval = false
			judge(err)
		}
	}
	if noted["LICENCE_REQUIRED"] {
		report.Plan = ""
	}
	if api {
		report.Granted = append(report.Granted, "api:read")
	}
	if keyval {
		report.Granted = append(report.Granted, "keyval:read")
	}
	if !report.Authorized {
		report.Missing = append(report.Missing, "api:read", "keyval:read")
	}
	if scope != c.cfg.Scope {
		note("SCOPE_MISMATCH", "The probed scope is not the same as this connection's scope.")
	}
	if !c.attested {
		note("SCOPE_NOT_VERIFIABLE", c.location+": the map and if rule in this location cannot be read through the API; the scope cannot be proven.")
	}
	report.ScopeOK = len(report.ScopeIssues) == 0
	return report, nil
}

func (c *connector) Preview(operation string, member waf.Member) ([]waf.Step, error) {
	if operation != waf.OpAdd && operation != waf.OpStatus && operation != waf.OpRemove {
		return nil, waf.Fail(waf.Rejected, "OPERATION_UNKNOWN")
	}
	ip, err := c.admit(member, operation == waf.OpAdd)
	if err != nil {
		return nil, err
	}
	bases, tail := c.replicas, ""
	if len(bases) == 0 {
		bases, tail = []string{"https://" + c.cluster + ".invalid"}, " Replica addresses come from the worker's local configuration; the steps are repeated for every replica."
	}
	plain := waf.Mask(map[string]string{"Accept": "application/json"})
	typed := waf.Mask(map[string]string{"Accept": "application/json", "Content-Type": "application/json"})
	var steps []waf.Step
	for _, base := range bases {
		target := base + c.zonePath()
		steps = append(steps, waf.Step{Operation: operation, Method: http.MethodGet, URL: target, Headers: plain, Note: "The whole zone is read; the client certificate is presented at the TLS layer." + tail})
		switch operation {
		case waf.OpAdd:
			steps = append(steps,
				waf.Step{Operation: operation, Method: http.MethodPost, URL: target, Headers: typed, Body: map[string]any{ip.String(): c.deps.Owner + " " + member.ActionID}, Note: "Sent only if the address is not on this replica; if a customer entry exists nothing is written to any replica." + tail},
				waf.Step{Operation: operation, Method: http.MethodGet, URL: target, Headers: plain, Note: "Membership is read again after the write." + tail})
		case waf.OpRemove:
			steps = append(steps,
				waf.Step{Operation: operation, Method: http.MethodPatch, URL: target, Headers: typed, Body: map[string]any{ip.String(): nil}, Note: "Only the single key whose value carries our owner marker is set to null; the whole zone is never deleted." + tail},
				waf.Step{Operation: operation, Method: http.MethodGet, URL: target, Headers: plain, Note: "Absence is read again after the removal." + tail})
		}
	}
	return steps, nil
}

package fleet

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"

	"wafcore/internal/control/core"
	"wafcore/internal/enroll"
)

const (
	defaultLimit      = 50
	maxLimit          = 200
	connectedWindow   = 90 * time.Second
	codeLifetime      = 15 * time.Minute
	maxOpenCodes      = 10
	proofTimeout      = 10 * time.Second
	maxProofBody      = 4 << 10
	enrollWindow      = 15 * time.Minute
	enrollLimit       = 20
	verifyWindow      = 10 * time.Minute
	verifyLimit       = 30
	renewWindow       = time.Hour
	renewLimit        = 10
	challengeLabel    = "_waf-challenge."
	challengePath     = "/.well-known/waf-challenge.txt"
	uniqueViolation   = "23505"
	storeUnavailable  = "STORE_UNAVAILABLE"
	maxCodeInput      = 64
	maxVersionLength  = 60
	maxPolicyLength   = 100
	minReasonLength   = 5
	maxReasonLength   = 250
	maxLabelLength    = 80
	maxHostnameLength = 253
	maxOriginLength   = 2048
)

type Deps struct {
	Issuer    *enroll.Issuer
	Resolver  func(ctx context.Context, name string) ([]string, error)
	Fetch     func(ctx context.Context, url string) (int, []byte, error)
	DemoHosts []string
	Retention time.Duration
}

type api struct {
	app   *core.App
	deps  Deps
	demo  map[string]bool
	join  joinStore
	swept sync.Map
}

type problem struct {
	status int
	code   string
}

func (p *problem) Error() string {
	return p.code
}

func reject(status int, code string) error {
	return &problem{status: status, code: code}
}

func failed(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	var known *problem
	if errors.As(err, &known) {
		core.Fail(w, known.status, known.code)
		return true
	}
	core.Fail(w, http.StatusServiceUnavailable, storeUnavailable)
	return true
}

func duplicate(err error) (string, bool) {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == uniqueViolation {
		return pg.ConstraintName, true
	}
	return "", false
}

func Register(mux *http.ServeMux, agentMux *http.ServeMux, app *core.App, deps Deps) {
	a := &api{app: app, deps: deps, demo: map[string]bool{}, join: sqlJoin{app: app}}
	for _, host := range deps.DemoHosts {
		if name, ok := dnsName(host); ok {
			a.demo[name] = true
		}
	}
	if mux != nil {
		const base = "/api/v1/orgs/{org}"
		mux.HandleFunc("POST "+base+"/projects", app.OrgWide(core.ProjectWrite, a.createProject))
		mux.HandleFunc("GET "+base+"/projects", app.Org(core.ProjectRead, a.listProjects))
		mux.HandleFunc("POST "+base+"/projects/{project}/environments", app.OrgWide(core.ProjectWrite, a.createEnvironment))
		mux.HandleFunc("GET "+base+"/projects/{project}/environments", app.Org(core.ProjectRead, a.listEnvironments))
		mux.HandleFunc("POST "+base+"/environments/{environment}/sites", app.Org(core.ProjectWrite, a.createSite))
		mux.HandleFunc("GET "+base+"/environments/{environment}/sites", app.Org(core.ProjectRead, a.listSites))
		mux.HandleFunc("GET "+base+"/sites/{site}", app.Org(core.ProjectRead, a.getSite))
		mux.HandleFunc("POST "+base+"/sites/{site}/verify", app.Org(core.SiteVerify, a.verifySite))
		mux.HandleFunc("POST "+base+"/sites/{site}/enrollment-codes", app.OrgWide(core.AgentEnroll, a.createCode))
		mux.HandleFunc("POST "+base+"/sites/{site}/join-tokens", app.OrgWide(core.AgentEnroll, a.createJoinToken))
		mux.HandleFunc("GET "+base+"/sites/{site}/join-tokens", app.Org(core.AgentRead, a.listJoinTokens))
		mux.HandleFunc("POST "+base+"/sites/{site}/join-tokens/{token}/revoke", app.OrgWide(core.AgentRevoke, a.revokeJoinToken))
		mux.HandleFunc("GET "+base+"/agents", app.Org(core.AgentRead, a.listAgents))
		mux.HandleFunc("POST "+base+"/agents/{agent}/revoke", app.OrgWide(core.AgentRevoke, a.revokeAgent))
	}
	if agentMux != nil {
		agentMux.HandleFunc("POST /agent/v1/enroll", a.enrollAgent)
		agentMux.HandleFunc("POST /agent/v1/join", a.joinAgent)
		agentMux.HandleFunc("POST /agent/v1/renew", app.Agent(a.renewAgent))
		agentMux.HandleFunc("POST /agent/v1/heartbeat", app.Agent(a.heartbeat))
	}
}

type page struct {
	limit int
	after string
}

func paging(w http.ResponseWriter, r *http.Request) (page, bool) {
	query := r.URL.Query()
	out := page{limit: defaultLimit, after: query.Get("after")}
	if raw := query.Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 {
			core.Fail(w, http.StatusBadRequest, "LIMIT_INVALID")
			return out, false
		}
		out.limit = min(limit, maxLimit)
	}
	if out.after != "" && !core.UUID.MatchString(out.after) {
		core.Fail(w, http.StatusBadRequest, "CURSOR_INVALID")
		return out, false
	}
	return out, true
}

func pathID(w http.ResponseWriter, r *http.Request, name, code string) (string, bool) {
	id := r.PathValue(name)
	if !core.UUID.MatchString(id) {
		core.Fail(w, http.StatusNotFound, code)
		return "", false
	}
	return id, true
}

func stamp(at time.Time) string {
	return at.UTC().Format(time.RFC3339)
}

func stampOptional(at *time.Time) *string {
	if at == nil {
		return nil
	}
	text := stamp(*at)
	return &text
}

var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,38}$`)

func slug(value *string) (string, bool) {
	if value == nil || !slugPattern.MatchString(*value) {
		return "", false
	}
	return *value, true
}

func label(value *string) (string, bool) {
	if value == nil || !utf8.ValidString(*value) {
		return "", false
	}
	text := strings.TrimSpace(*value)
	if length := utf8.RuneCountInString(text); length < 1 || length > maxLabelLength {
		return "", false
	}
	for _, r := range text {
		if !unicode.IsPrint(r) {
			return "", false
		}
	}
	return text, true
}

func token(value string, limit int) bool {
	if len(value) > limit {
		return false
	}
	for i := range len(value) {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

func lowerASCII(value string) (string, bool) {
	out := []byte(value)
	for i, c := range out {
		if c >= 0x80 {
			return "", false
		}
		if c >= 'A' && c <= 'Z' {
			out[i] = c + 'a' - 'A'
		}
	}
	return string(out), true
}

func numericLabel(text string) bool {
	if rest, ok := strings.CutPrefix(text, "0x"); ok {
		for i := range len(rest) {
			if !strings.ContainsRune("0123456789abcdef", rune(rest[i])) {
				return false
			}
		}
		return true
	}
	for i := range len(text) {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

func dnsName(value string) (string, bool) {
	name, ok := lowerASCII(value)
	if !ok || len(name) == 0 || len(name) > maxHostnameLength {
		return "", false
	}
	labels := strings.Split(name, ".")
	for _, part := range labels {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return "", false
		}
		for i := range len(part) {
			c := part[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", false
			}
		}
	}
	if numericLabel(labels[len(labels)-1]) {
		return "", false
	}
	return name, true
}

var deniedOrigins = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"),
	netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("100.100.100.200"),
	netip.MustParseAddr("192.0.0.192"),
	netip.MustParseAddr("255.255.255.255"),
}

var embeddedRanges = []netip.Prefix{
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("::/96"),
}

var deniedNames = map[string]bool{"localhost": true, "metadata.google.internal": true}

func addressAllowed(addr netip.Addr) bool {
	if addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return false
	}
	for _, denied := range deniedOrigins {
		if addr == denied {
			return false
		}
	}
	if addr.Is6() {
		for _, prefix := range embeddedRanges {
			if prefix.Contains(addr) {
				raw := addr.As16()
				return addressAllowed(netip.AddrFrom4([4]byte(raw[12:])))
			}
		}
	}
	return true
}

func originURL(value *string) (string, bool) {
	if value == nil {
		return "", false
	}
	raw := *value
	if len(raw) < 8 || len(raw) > maxOriginLength || strings.ContainsAny(raw, "?#@\\ \t\r\n") {
		return "", false
	}
	target, err := url.Parse(raw)
	if err != nil || (target.Scheme != "https" && target.Scheme != "http") || target.Opaque != "" || target.User != nil || target.Path != "" || target.RawQuery != "" || target.Fragment != "" {
		return "", false
	}
	scheme := target.Scheme + "://"
	if target.Host == "" || strings.HasSuffix(target.Host, ":") {
		return "", false
	}
	port := target.Port()
	if port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || len(port) > 5 || number < 1 || number > 65535 || port[0] < '0' || port[0] > '9' {
			return "", false
		}
		port = ":" + strconv.Itoa(number)
	}
	host := target.Hostname()
	if addr, err := netip.ParseAddr(host); err == nil {
		if !addressAllowed(addr) || (target.Scheme == "http" && !addr.Unmap().IsPrivate()) {
			return "", false
		}
		if addr.Is6() {
			return scheme + "[" + addr.String() + "]" + port, true
		}
		return scheme + addr.String() + port, true
	}
	if strings.HasPrefix(target.Host, "[") {
		return "", false
	}
	name, ok := dnsName(host)
	if !ok || deniedNames[name] || strings.HasSuffix(name, ".localhost") {
		return "", false
	}
	return scheme + name + port, true
}

func clientBucket(prefix string, r *http.Request) string {
	addr := core.ClientIP(r)
	if !addr.IsValid() {
		return prefix + "unknown"
	}
	if addr.Is6() {
		if network, err := addr.Prefix(64); err == nil {
			return prefix + network.String()
		}
	}
	return prefix + addr.String()
}

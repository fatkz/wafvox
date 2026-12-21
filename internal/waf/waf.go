package waf

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	ModeDryRun = "dry_run"
	ModeLive   = "live"

	EvidenceNone        = "none"
	EvidenceAccepted    = "accepted"
	EvidenceFeed        = "feed_published"
	EvidenceMembership  = "membership_checked"
	EvidenceEnforcement = "enforcement_checked"
	EvidenceRemoval     = "removal_checked"

	OpAdd    = "add"
	OpStatus = "status"
	OpRemove = "remove"
)

type Presence string

const (
	Absent  Presence = "absent"
	Pending Presence = "pending"
	Present Presence = "present"
)

type Owner string

const (
	OwnerUnknown Owner = "unknown"
	OwnerOurs    Owner = "ours"
	OwnerForeign Owner = "foreign"
)

type Scope struct {
	Environment string `json:"environment"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	Path        string `json:"path"`
}

type Member struct {
	ActionID    string
	OperationID string
	IP          netip.Addr
	Scope       Scope
	ReasonCode  string
	RequestedAt time.Time
	ExpiresAt   time.Time
	RemoteRef   string
	Claimed     bool
	Pending     string
}

type Status struct {
	Presence       Presence
	Owner          Owner
	RemoteRef      string
	Evidence       string
	Operation      string
	CheckedAt      time.Time
	ProviderExpiry time.Time
}

type Capabilities struct {
	NotifyOnly     bool     `json:"notify_only"`
	PublishList    bool     `json:"publish_list"`
	ReadMembership bool     `json:"read_membership"`
	Block          bool     `json:"block"`
	Remove         bool     `json:"remove"`
	LocalExpiry    bool     `json:"local_expiry"`
	ProviderExpiry bool     `json:"provider_expiry"`
	RouteScope     bool     `json:"route_scope"`
	IPv4           bool     `json:"ipv4"`
	IPv6           bool     `json:"ipv6"`
	Limits         []Limit  `json:"limits"`
	Permissions    []string `json:"permissions"`
}

type Limit struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type Quota struct {
	Used  int `json:"used"`
	Limit int `json:"limit"`
}

type Report struct {
	Reachable    bool         `json:"reachable"`
	Authorized   bool         `json:"authorized"`
	Granted      []string     `json:"granted"`
	Missing      []string     `json:"missing"`
	Plan         string       `json:"plan,omitempty"`
	Quota        *Quota       `json:"quota,omitempty"`
	ScopeOK      bool         `json:"scope_ok"`
	ScopeIssues  []Limit      `json:"scope_issues"`
	Capabilities Capabilities `json:"capabilities"`
	CheckedAt    time.Time    `json:"checked_at"`
}

type Step struct {
	Operation string            `json:"operation"`
	Method    string            `json:"method"`
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      any               `json:"body,omitempty"`
	Note      string            `json:"note,omitempty"`
}

type Remote struct {
	IP        netip.Addr
	RemoteRef string
	Owner     Owner
}

type Connector interface {
	Provider() string
	Account() string
	Capabilities() Capabilities
	Test(ctx context.Context, scope Scope) (Report, error)
	Add(ctx context.Context, member Member) (Status, error)
	Status(ctx context.Context, member Member) (Status, error)
	Remove(ctx context.Context, member Member) (Status, error)
	Members(ctx context.Context) ([]Remote, error)
	Preview(operation string, member Member) ([]Step, error)
}

type Kind string

const (
	Temporary   Kind = "temporary"
	RateLimited Kind = "rate_limited"
	Conflict    Kind = "conflict"
	Auth        Kind = "auth"
	Rejected    Kind = "rejected"
	Unsupported Kind = "unsupported"
	Unknown     Kind = "unknown"
)

type Error struct {
	Kind       Kind
	Code       string
	RetryAfter time.Duration
}

func (e *Error) Error() string {
	return "provider operation failed: " + e.Code
}

var codeShape = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

func Fail(kind Kind, code string) *Error {
	if !codeShape.MatchString(code) {
		code = "PROVIDER_ERROR"
	}
	return &Error{Kind: kind, Code: code}
}

func Slow(retryAfter time.Duration) *Error {
	if retryAfter < 0 {
		retryAfter = 0
	}
	if retryAfter > time.Hour {
		retryAfter = time.Hour
	}
	return &Error{Kind: RateLimited, Code: "RATE_LIMITED", RetryAfter: retryAfter}
}

func KindOf(err error) Kind {
	var failure *Error
	if errors.As(err, &failure) {
		return failure.Kind
	}
	if err == nil {
		return ""
	}
	return Temporary
}

func CodeOf(err error) string {
	var failure *Error
	if errors.As(err, &failure) {
		return failure.Code
	}
	if err == nil {
		return ""
	}
	return "TRANSPORT_FAILED"
}

func FromHTTP(status int, retryAfter string, now time.Time) *Error {
	switch {
	case status == http.StatusTooManyRequests:
		return Slow(ParseRetryAfter(retryAfter, now))
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return Fail(Auth, "AUTH_REJECTED")
	case status == http.StatusConflict || status == http.StatusPreconditionFailed:
		return Fail(Conflict, "VERSION_CONFLICT")
	case status == http.StatusRequestTimeout || status >= 500:
		return Fail(Temporary, "PROVIDER_UNAVAILABLE")
	case status >= 400:
		return Fail(Rejected, "REQUEST_REJECTED")
	}
	return nil
}

func ParseRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	seconds := 0
	digits := true
	for _, r := range value {
		if r < '0' || r > '9' {
			digits = false
			break
		}
		if seconds = seconds*10 + int(r-'0'); seconds > 3600 {
			seconds = 3600
		}
	}
	if digits {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil && at.After(now) {
		return at.Sub(now)
	}
	return 0
}

type Secrets interface {
	Resolve(ctx context.Context, ref string) ([]byte, error)
}

type Config struct {
	ID       string            `json:"id"`
	Version  int               `json:"version"`
	Provider string            `json:"provider"`
	Name     string            `json:"name"`
	Mode     string            `json:"mode"`
	Scope    Scope             `json:"scope"`
	Settings map[string]string `json:"settings"`
	Template []byte            `json:"template,omitempty"`
}

type Feed struct {
	ID          string    `json:"id"`
	Version     int64     `json:"version"`
	Digest      string    `json:"digest"`
	Members     int       `json:"members"`
	PublishedAt time.Time `json:"published_at"`
}

type FeedEntry struct {
	IP     netip.Addr
	Marker string
	Since  int64
}

type FeedFetch struct {
	Device  string    `json:"device"`
	Version int64     `json:"version"`
	At      time.Time `json:"at"`
}

type Feeds interface {
	Put(ctx context.Context, feedID string, ip netip.Addr, marker string) (Feed, error)
	Drop(ctx context.Context, feedID string, ip netip.Addr) (Feed, error)
	Entries(ctx context.Context, feedID string) (Feed, []FeedEntry, error)
	Fetches(ctx context.Context, feedID string) ([]FeedFetch, error)
}

type Deps struct {
	HTTP     *http.Client
	Secrets  Secrets
	Now      func() time.Time
	Endpoint string
	Owner    string
	Feeds    Feeds
}

type Factory func(cfg Config, deps Deps) (Connector, error)

var (
	registryMu sync.RWMutex
	registry   = map[string]Factory{}

	identifier = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,63}$`)
	label      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)
	settingKey = regexp.MustCompile(`^[a-z][a-z0-9_]{1,40}$`)
	secretRef  = regexp.MustCompile(`^agent://secret/[a-z0-9_-]{1,64}$`)
	hostShape  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	pathShape  = regexp.MustCompile(`^/[A-Za-z0-9/_.{}~-]{0,255}$`)
)

func Register(provider string, factory Factory) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, exists := registry[provider]; exists {
		panic("provider registered twice: " + provider)
	}
	registry[provider] = factory
}

func Providers() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, 0, len(registry))
	for name := range registry {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func Open(cfg Config, deps Deps) (Connector, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if deps.HTTP == nil || deps.Secrets == nil || deps.Now == nil {
		return nil, errors.New("connector requires a network client, a vault and a clock")
	}
	registryMu.RLock()
	factory := registry[cfg.Provider]
	registryMu.RUnlock()
	if factory == nil {
		return nil, fmt.Errorf("provider is not available in this version: %s", cfg.Provider)
	}
	return factory(cfg, deps)
}

func SecretRef(value string) bool {
	return secretRef.MatchString(value)
}

func (s Scope) Validate() error {
	if !label.MatchString(s.Environment) {
		return errors.New("scope environment is invalid")
	}
	if len(s.Host) > 253 || !hostShape.MatchString(s.Host) {
		return errors.New("scope domain is invalid")
	}
	switch s.Method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
	default:
		return errors.New("scope method is invalid")
	}
	if !pathShape.MatchString(s.Path) {
		return errors.New("scope path is invalid")
	}
	return nil
}

func (c Config) Validate() error {
	if !identifier.MatchString(c.ID) || c.Version < 1 {
		return errors.New("connection id or version is invalid")
	}
	if c.Mode != ModeDryRun && c.Mode != ModeLive {
		return errors.New("connection mode must be dry_run or live")
	}
	if len(c.Name) == 0 || len(c.Name) > 120 || strings.ContainsAny(c.Name, "\r\n\x00") {
		return errors.New("connection name is invalid")
	}
	if err := c.Scope.Validate(); err != nil {
		return err
	}
	if len(c.Settings) > 32 {
		return errors.New("too many connection settings")
	}
	for key, value := range c.Settings {
		if !settingKey.MatchString(key) || len(value) == 0 || len(value) > 512 || strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("connection setting is invalid: %s", key)
		}
		if strings.HasSuffix(key, "_ref") && !SecretRef(value) {
			return fmt.Errorf("%s may only be an agent vault reference", key)
		}
	}
	return nil
}

func (m Member) Validate() error {
	if !m.IP.IsValid() || m.IP.Zone() != "" || m.IP.IsUnspecified() || m.IP.IsLoopback() || m.IP.IsLinkLocalUnicast() || m.IP.IsMulticast() {
		return errors.New("membership address must be a single routable address")
	}
	if len(m.ActionID) < 12 || len(m.ActionID) > 80 || len(m.OperationID) < 12 || len(m.OperationID) > 100 {
		return errors.New("membership id is invalid")
	}
	if err := m.Scope.Validate(); err != nil {
		return err
	}
	if m.ExpiresAt.IsZero() || !m.ExpiresAt.After(m.RequestedAt) {
		return errors.New("membership expiry time is invalid")
	}
	return nil
}

func (m Member) Remaining(now time.Time) time.Duration {
	return m.ExpiresAt.Sub(now)
}

func Prefix(ip netip.Addr) string {
	ip = ip.Unmap()
	return netip.PrefixFrom(ip, ip.BitLen()).String()
}

func Mask(headers map[string]string) map[string]string {
	out := make(map[string]string, len(headers))
	for name, value := range headers {
		switch strings.ToLower(name) {
		case "authorization", "proxy-authorization", "x-api-key", "fastly-key", "x-auth-token", "cookie", "x-amz-security-token", "x-signature", "signature":
			if scheme, _, ok := strings.Cut(value, " "); ok && len(scheme) < 20 {
				out[name] = scheme + " [REDACTED]"
			} else {
				out[name] = "[REDACTED]"
			}
		default:
			out[name] = value
		}
	}
	return out
}

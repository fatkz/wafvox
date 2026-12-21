package core

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"wafcore/internal/authn"
	"wafcore/internal/httpx"
	"wafcore/internal/ids"
)

const (
	CookieName  = "__Host-waf_admin"
	CSRFHeader  = "X-CSRF-Token"
	MaxJSONBody = 64 << 10
)

type Config struct {
	PublicURL    string
	LinkURL      string
	Origins      []string
	Product      string
	Demo         bool
	Signup       bool
	SessionIdle  time.Duration
	SessionTTL   time.Duration
	ReauthWindow time.Duration
	MFAKey       []byte
	AttemptScale int
}

type App struct {
	Pool    *pgxpool.Pool
	Config  Config
	Now     func() time.Time
	origin  string
	origins map[string]bool
}

type Actor struct {
	Kind         string
	UserID       string
	SessionID    string
	Email        string
	Name         string
	MFAEnabled   bool
	PendingMFA   bool
	ReauthAt     time.Time
	MFAAt        time.Time
	StaffRole    string
	OrgID        string
	Role         string
	KeyID        string
	Environment  string
	CustomRoleID string
	RoleName     string
	Permissions  map[string]bool
	IP           netip.Addr
	RequestID    string
}

type Handler func(w http.ResponseWriter, r *http.Request, actor *Actor)

var UUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func New(pool *pgxpool.Pool, cfg Config, now func() time.Time) (*App, error) {
	if pool == nil {
		return nil, errors.New("database pool is required")
	}
	target, err := url.Parse(cfg.PublicURL)
	if err != nil || target.Scheme != "https" || target.Host == "" {
		return nil, errors.New("public address must be https")
	}
	if cfg.LinkURL == "" {
		cfg.LinkURL = cfg.PublicURL
	}
	link, err := url.Parse(cfg.LinkURL)
	if err != nil || link.Scheme != "https" || link.Host == "" {
		return nil, errors.New("link address must be https")
	}
	cfg.LinkURL = strings.TrimRight(cfg.LinkURL, "/")
	if len(cfg.MFAKey) != 32 {
		return nil, errors.New("multi-factor sign-in key must be 32 bytes")
	}
	if cfg.SessionIdle <= 0 {
		cfg.SessionIdle = 30 * time.Minute
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 12 * time.Hour
	}
	if cfg.ReauthWindow <= 0 {
		cfg.ReauthWindow = 10 * time.Minute
	}
	if cfg.AttemptScale < 1 {
		cfg.AttemptScale = 1
	}
	if now == nil {
		now = time.Now
	}
	origins, err := parseOrigins(cfg.Origins)
	if err != nil {
		return nil, err
	}
	return &App{Pool: pool, Config: cfg, Now: now, origin: target.Scheme + "://" + target.Host, origins: origins}, nil
}

func (a *App) Tx(ctx context.Context, org, user string, fn func(tx pgx.Tx) error) error {
	tx, err := a.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err := tx.Exec(ctx, "SELECT set_config('waf.org_id', $1, true), set_config('waf.user_id', $2, true)", org, user); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (a *App) System(ctx context.Context, fn func(tx pgx.Tx) error) error {
	return a.Tx(ctx, "", "", fn)
}

func (a *App) AsUser(ctx context.Context, user string, fn func(tx pgx.Tx) error) error {
	return a.Tx(ctx, "", user, fn)
}

func (a *App) AsOrg(ctx context.Context, actor *Actor, fn func(tx pgx.Tx) error) error {
	return a.Tx(ctx, actor.OrgID, actor.UserID, fn)
}

func (a *App) Attempt(ctx context.Context, bucket string, window time.Duration, limit int) (bool, error) {
	allowed := false
	err := a.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.attempt($1, $2, $3::interval, $4)", a.Now(), bucket, window.String(), limit*a.Config.AttemptScale).Scan(&allowed)
	})
	return allowed, err
}

func (a *App) Mail(ctx context.Context, tx pgx.Tx, org, recipient, kind, subject, body string) error {
	_, err := tx.Exec(ctx, "SELECT waf.mail_put($1, nullif($2, '')::uuid, $3, $4, $5, $6)", a.Now(), org, recipient, kind, subject, body)
	return err
}

func (a *App) Audit(ctx context.Context, tx pgx.Tx, actor *Actor, action, targetType, targetID string, summary map[string]any, reason string) error {
	if summary == nil {
		summary = map[string]any{}
	}
	encoded, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	kind, id := actor.Kind, actor.UserID
	if actor.Kind == "api_key" {
		id = actor.KeyID
	}
	var ip any
	if actor.IP.IsValid() {
		ip = actor.IP.String()
	}
	_, err = tx.Exec(ctx, "INSERT INTO waf.audit_log (org_id, actor_type, actor_id, action, target_type, target_id, summary, reason, ip, at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
		actor.OrgID, kind, id, action, targetType, targetID, encoded, reason, ip, a.Now())
	return err
}

func RequestID(w http.ResponseWriter) string {
	if id := w.Header().Get("X-Request-Id"); id != "" {
		return id
	}
	id := ids.New("req_")
	w.Header().Set("X-Request-Id", id)
	return id
}

func Fail(w http.ResponseWriter, status int, code string) {
	label := "invalid_request"
	switch {
	case status == http.StatusUnauthorized:
		label = "unauthenticated"
	case status == http.StatusForbidden:
		label = "forbidden"
	case status == http.StatusNotFound:
		label = "not_found"
	case status == http.StatusConflict:
		label = "conflict"
	case status == http.StatusTooManyRequests:
		label = "rate_limited"
		w.Header().Set("Retry-After", "30")
	case status >= 500:
		label = "unavailable"
	}
	httpx.ClientProblem(w, status, label, code, "", RequestID(w))
}

func JSON(w http.ResponseWriter, status int, value any) {
	RequestID(w)
	body, err := json.Marshal(value)
	if err != nil {
		Fail(w, http.StatusInternalServerError, "ENCODING_FAILED")
		return
	}
	header := w.Header()
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	w.Write(body)
}

func Decode(w http.ResponseWriter, r *http.Request, into any) bool {
	media := strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0])
	if !strings.EqualFold(media, "application/json") {
		Fail(w, http.StatusUnsupportedMediaType, "CONTENT_TYPE_INVALID")
		return false
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, MaxJSONBody+1))
	if err != nil || len(data) > MaxJSONBody {
		Fail(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE")
		return false
	}
	if !utf8.Valid(data) {
		Fail(w, http.StatusBadRequest, "JSON_INVALID")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		Fail(w, http.StatusBadRequest, "JSON_INVALID")
		return false
	}
	if dec.More() {
		Fail(w, http.StatusBadRequest, "JSON_INVALID")
		return false
	}
	return true
}

var trustedProxies atomic.Pointer[[]netip.Prefix]

func TrustProxies(prefixes []netip.Prefix) {
	if len(prefixes) == 0 {
		trustedProxies.Store(nil)
		return
	}
	copied := append([]netip.Prefix{}, prefixes...)
	trustedProxies.Store(&copied)
}

func parseOrigins(values []string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		target, err := url.Parse(value)
		if err != nil || target.Scheme != "https" || target.Host == "" || target.User != nil || target.Path != "" || target.RawQuery != "" || target.Fragment != "" {
			return nil, errors.New("allowed origin must be of the form https://host")
		}
		out[target.Scheme+"://"+target.Host] = true
	}
	return out, nil
}

func ClientIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	peer := addr.Unmap()
	trusted := trustedProxies.Load()
	if trusted == nil {
		return peer
	}
	inside := func(candidate netip.Addr) bool {
		for _, prefix := range *trusted {
			if prefix.Contains(candidate) {
				return true
			}
		}
		return false
	}
	if !inside(peer) {
		return peer
	}
	chain := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for index := len(chain) - 1; index >= 0; index-- {
		text := strings.TrimSpace(chain[index])
		if text == "" {
			continue
		}
		hop, err := netip.ParseAddr(text)
		if err != nil || hop.Zone() != "" {
			return peer
		}
		hop = hop.Unmap()
		if !inside(hop) {
			return hop
		}
	}
	return peer
}

func (a *App) Link(path, token string) string {
	target := a.Config.LinkURL + path
	if token == "" {
		return target
	}
	return target + "?token=" + url.QueryEscape(token)
}

func (a *App) SetSession(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, Expires: expires})
}

func (a *App) ClearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

func safe(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

func (a *App) SameOrigin(r *http.Request) bool {
	return a.sameOrigin(r)
}

func (a *App) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != a.origin && !a.origins[origin] {
		return false
	}
	return true
}

func (a *App) authenticate(w http.ResponseWriter, r *http.Request, pending bool) (*Actor, bool) {
	actor := &Actor{IP: ClientIP(r), RequestID: RequestID(w)}
	if bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && strings.HasPrefix(bearer, "wafk_") {
		var environment *string
		var permissions []string
		var creator string
		err := a.System(r.Context(), func(tx pgx.Tx) error {
			return tx.QueryRow(r.Context(), "SELECT id::text, org_id::text, environment_id::text, permissions, created_by::text FROM waf.api_key_lookup($1, $2)", a.Now(), authn.HashToken(bearer)).
				Scan(&actor.KeyID, &actor.OrgID, &environment, &permissions, &creator)
		})
		if errors.Is(err, pgx.ErrNoRows) {
			Fail(w, http.StatusUnauthorized, "API_KEY_INVALID")
			return nil, false
		}
		if err != nil {
			Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
			return nil, false
		}
		actor.Kind, actor.Permissions = "api_key", map[string]bool{}
		if environment != nil {
			actor.Environment = *environment
		}
		for _, permission := range permissions {
			actor.Permissions[permission] = true
		}
		return actor, true
	}
	cookie, err := r.Cookie(CookieName)
	if err != nil || cookie.Value == "" {
		Fail(w, http.StatusUnauthorized, "SESSION_REQUIRED")
		return nil, false
	}
	var csrf []byte
	var reauth, mfa *time.Time
	var staff *string
	var expires time.Time
	err = a.System(r.Context(), func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), "SELECT session_id::text, user_id::text, csrf_hash, pending_mfa, reauth_at, mfa_at, expires_at, email, name, mfa_enabled, staff_role FROM waf.session_lookup($1, $2, $3::interval)",
			a.Now(), authn.HashToken(cookie.Value), a.Config.SessionIdle.String()).
			Scan(&actor.SessionID, &actor.UserID, &csrf, &actor.PendingMFA, &reauth, &mfa, &expires, &actor.Email, &actor.Name, &actor.MFAEnabled, &staff)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		a.ClearSession(w)
		Fail(w, http.StatusUnauthorized, "SESSION_REQUIRED")
		return nil, false
	}
	if err != nil {
		Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
		return nil, false
	}
	if actor.PendingMFA != pending {
		code := "MFA_REQUIRED"
		if pending {
			code = "SESSION_ALREADY_VERIFIED"
		}
		Fail(w, http.StatusForbidden, code)
		return nil, false
	}
	if !safe(r.Method) {
		if !a.sameOrigin(r) || subtle.ConstantTimeCompare(authn.HashToken(r.Header.Get(CSRFHeader)), csrf) != 1 {
			Fail(w, http.StatusForbidden, "CSRF_REJECTED")
			return nil, false
		}
	}
	actor.Kind = "user"
	if reauth != nil {
		actor.ReauthAt = *reauth
	}
	if mfa != nil {
		actor.MFAAt = *mfa
	}
	if staff != nil {
		actor.StaffRole = *staff
	}
	return actor, true
}

func (a *App) Session(next Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := a.authenticate(w, r, false)
		if !ok {
			return
		}
		if actor.Kind != "user" {
			Fail(w, http.StatusForbidden, "SESSION_REQUIRED")
			return
		}
		next(w, r, actor)
	}
}

func (a *App) PendingSession(next Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := a.authenticate(w, r, true)
		if !ok {
			return
		}
		if actor.Kind != "user" {
			Fail(w, http.StatusForbidden, "SESSION_REQUIRED")
			return
		}
		next(w, r, actor)
	}
}

func (a *App) AnySession(next Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(CookieName)
		if err != nil || cookie.Value == "" || strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			RequestID(w)
			Fail(w, http.StatusUnauthorized, "SESSION_REQUIRED")
			return
		}
		pending := false
		err = a.System(r.Context(), func(tx pgx.Tx) error {
			return tx.QueryRow(r.Context(), "SELECT pending_mfa FROM waf.session_lookup($1, $2, $3::interval)", a.Now(), authn.HashToken(cookie.Value), a.Config.SessionIdle.String()).Scan(&pending)
		})
		if errors.Is(err, pgx.ErrNoRows) {
			RequestID(w)
			a.ClearSession(w)
			Fail(w, http.StatusUnauthorized, "SESSION_REQUIRED")
			return
		}
		if err != nil {
			RequestID(w)
			Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
			return
		}
		actor, ok := a.authenticate(w, r, pending)
		if !ok {
			return
		}
		next(w, r, actor)
	}
}

const OrganizationHeader = "X-Waf-Organization"

func (a *App) Org(permission string, next Handler) http.HandlerFunc {
	return a.scoped(func(r *http.Request) string { return r.PathValue("org") }, permission, next)
}

func (a *App) OrgWide(permission string, next Handler) http.HandlerFunc {
	return a.Org(permission, func(w http.ResponseWriter, r *http.Request, actor *Actor) {
		if actor.Environment != "" {
			Fail(w, http.StatusForbidden, "ENVIRONMENT_SCOPE_DENIED")
			return
		}
		next(w, r, actor)
	})
}

func (a *App) Scoped(permission string, next Handler) http.HandlerFunc {
	return a.scoped(func(r *http.Request) string { return r.Header.Get(OrganizationHeader) }, permission, next)
}

func (a *App) scoped(pick func(*http.Request) string, permission string, next Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := pick(r)
		if !UUID.MatchString(org) {
			RequestID(w)
			Fail(w, http.StatusNotFound, "ORGANIZATION_UNKNOWN")
			return
		}
		actor, ok := a.authenticate(w, r, false)
		if !ok {
			return
		}
		if actor.Kind == "api_key" {
			if actor.OrgID != org {
				Fail(w, http.StatusNotFound, "ORGANIZATION_UNKNOWN")
				return
			}
			if !actor.Permissions[permission] {
				Fail(w, http.StatusForbidden, "PERMISSION_DENIED")
				return
			}
			next(w, r, actor)
			return
		}
		var status string
		var custom []string
		var customID, roleName, environment *string
		err := a.Tx(r.Context(), org, actor.UserID, func(tx pgx.Tx) error {
			return tx.QueryRow(r.Context(), `SELECT m.role, m.custom_role_id::text, c.name, c.permissions, m.environment_id::text, o.status
				FROM waf.memberships m JOIN waf.organizations o ON o.id = m.org_id
				LEFT JOIN waf.custom_roles c ON c.org_id = m.org_id AND c.id = m.custom_role_id
				WHERE m.org_id = $1 AND m.user_id = $2`, org, actor.UserID).Scan(&actor.Role, &customID, &roleName, &custom, &environment, &status)
		})
		if errors.Is(err, pgx.ErrNoRows) || err == nil && status == "deleted" {
			Fail(w, http.StatusNotFound, "ORGANIZATION_UNKNOWN")
			return
		}
		if err != nil {
			Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
			return
		}
		actor.OrgID = org
		actor.RoleName = actor.Role
		if customID != nil {
			actor.CustomRoleID = *customID
		}
		if roleName != nil {
			actor.RoleName = *roleName
		}
		if environment != nil {
			actor.Environment = *environment
		}
		actor.Permissions = effectiveSet(actor.Role, custom, actor.Environment)
		if !actor.Permissions[permission] {
			Fail(w, http.StatusForbidden, "PERMISSION_DENIED")
			return
		}
		next(w, r, actor)
	}
}

func (a *App) Fresh(w http.ResponseWriter, actor *Actor) bool {
	if actor.Kind == "api_key" {
		Fail(w, http.StatusForbidden, "SESSION_REQUIRED")
		return false
	}
	limit := a.Now().Add(-a.Config.ReauthWindow)
	if actor.ReauthAt.Before(limit) || actor.MFAEnabled && actor.MFAAt.Before(limit) {
		Fail(w, http.StatusForbidden, "REAUTH_REQUIRED")
		return false
	}
	return true
}

type AgentIdentity struct {
	AgentID       string
	OrgID         string
	SiteID        string
	EnvironmentID string
	Serial        string
	NotAfter      time.Time
}

type AgentHandler func(w http.ResponseWriter, r *http.Request, agent *AgentIdentity)

func Serial(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return ""
	}
	number := r.TLS.VerifiedChains[0][0].SerialNumber
	if number == nil || number.Sign() <= 0 {
		return ""
	}
	text := number.Text(16)
	if len(text) < 32 {
		text = strings.Repeat("0", 32-len(text)) + text
	}
	return text
}

func (a *App) Agent(next AgentHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		RequestID(w)
		serial := Serial(r)
		if serial == "" {
			Fail(w, http.StatusUnauthorized, "AGENT_CERTIFICATE_REQUIRED")
			return
		}
		agent := &AgentIdentity{Serial: serial}
		active := false
		err := a.System(r.Context(), func(tx pgx.Tx) error {
			return tx.QueryRow(r.Context(), "SELECT agent_id::text, org_id::text, site_id::text, environment_id::text, active, not_after FROM waf.agent_identity($1, $2)", a.Now(), serial).
				Scan(&agent.AgentID, &agent.OrgID, &agent.SiteID, &agent.EnvironmentID, &active, &agent.NotAfter)
		})
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !active {
			Fail(w, http.StatusForbidden, "AGENT_CERTIFICATE_REJECTED")
			return
		}
		if err != nil {
			Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
			return
		}
		next(w, r, agent)
	}
}

func (a *App) AsAgent(ctx context.Context, agent *AgentIdentity, fn func(tx pgx.Tx) error) error {
	return a.Tx(ctx, agent.OrgID, "", fn)
}

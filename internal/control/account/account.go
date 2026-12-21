package account

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
)

const (
	shortWindow   = 15 * time.Minute
	longWindow    = time.Hour
	verifyTTL     = 24 * time.Hour
	resetTTL      = time.Hour
	maxEmail      = 254
	maxName       = 120
	maxPassword   = 256
	maxCode       = 64
	maxToken      = 128
	maxSetupToken = 256
	recoveryCount = 10
	listLimit     = 200
	slugMin       = 3
	slugMax       = 40
	slugSuffix    = 6
	slugTries     = 6
	slugFallback  = "org"
	slugUnique    = "organizations_slug_key"
	emailUnique   = "users_email_key"
	setupLock     = "waf.setup"
)

var (
	errFactor      = errors.New("second factor could not be verified")
	errEnabled     = errors.New("multi-factor sign-in is already enabled")
	errNotEnrolled = errors.New("multi-factor sign-in setup has not been started")
	errClosed      = errors.New("initial setup is closed")
	errSlug        = errors.New("organization slug could not be generated")
	emailShape     = regexp.MustCompile(`^[a-z0-9._%+-]{1,64}@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$`)
	totpShape      = regexp.MustCompile(`^[0-9]{6}$`)
	turkish        = strings.NewReplacer("\u00e7", "c", "\u00c7", "c", "\u011f", "g", "\u011e", "g", "\u0131", "i", "\u0130", "i", "\u00f6", "o", "\u00d6", "o", "\u015f", "s", "\u015e", "s", "\u00fc", "u", "\u00dc", "u")
)

type service struct {
	app         *core.App
	verifySetup func(ctx context.Context, token string) (bool, error)
	bootstrap   func(ctx context.Context, tx pgx.Tx) (bool, error)
}

func Register(mux *http.ServeMux, app *core.App, verifySetup func(ctx context.Context, token string) (bool, error)) {
	newService(app, verifySetup).routes(mux)
}

func newService(app *core.App, verifySetup func(ctx context.Context, token string) (bool, error)) *service {
	return &service{app: app, verifySetup: verifySetup, bootstrap: bootstrapNeeded}
}

func bootstrapNeeded(ctx context.Context, tx pgx.Tx) (bool, error) {
	needed := false
	err := tx.QueryRow(ctx, "SELECT waf.bootstrap_needed()").Scan(&needed)
	return needed, err
}

func (s *service) routes(mux *http.ServeMux) {
	app := s.app
	mux.HandleFunc("GET /api/v1/setup", s.public(s.setupStatus))
	mux.HandleFunc("POST /api/v1/setup", s.public(s.setup))
	if app.Config.Signup {
		mux.HandleFunc("POST /api/v1/auth/signup", s.public(s.signup))
	}
	mux.HandleFunc("POST /api/v1/auth/verify-email", s.public(s.verifyEmail))
	mux.HandleFunc("POST /api/v1/auth/verify-email/resend", s.public(s.verifyResend))
	mux.HandleFunc("POST /api/v1/auth/login", s.public(s.login))
	mux.HandleFunc("POST /api/v1/auth/password/forgot", s.public(s.passwordForgot))
	mux.HandleFunc("POST /api/v1/auth/password/reset", s.public(s.passwordReset))
	mux.HandleFunc("POST /api/v1/auth/mfa/verify", app.PendingSession(s.mfaVerify))
	mux.HandleFunc("GET /api/v1/auth/session", app.Session(s.session))
	mux.HandleFunc("POST /api/v1/auth/logout", app.AnySession(s.logout))
	mux.HandleFunc("GET /api/v1/auth/sessions", app.Session(s.sessions))
	mux.HandleFunc("DELETE /api/v1/auth/sessions/{id}", app.Session(s.sessionRevoke))
	mux.HandleFunc("POST /api/v1/auth/sessions/revoke-others", app.Session(s.sessionsRevokeOthers))
	mux.HandleFunc("POST /api/v1/auth/reauth", app.Session(s.reauth))
	mux.HandleFunc("POST /api/v1/auth/password/change", app.Session(s.passwordChange))
	mux.HandleFunc("POST /api/v1/auth/mfa/enroll", app.Session(s.mfaEnroll))
	mux.HandleFunc("POST /api/v1/auth/mfa/activate", app.Session(s.mfaActivate))
	mux.HandleFunc("POST /api/v1/auth/mfa/disable", app.Session(s.mfaDisable))
	mux.HandleFunc("DELETE /api/v1/auth/account", app.Session(s.accountDelete))
}

func (s *service) public(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		core.RequestID(w)
		if !s.app.SameOrigin(r) {
			core.Fail(w, http.StatusForbidden, "CSRF_REJECTED")
			return
		}
		next(w, r)
	}
}

func unavailable(w http.ResponseWriter) {
	core.Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
}

func noContent(w http.ResponseWriter) {
	core.RequestID(w)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func status(w http.ResponseWriter, code int, value string) {
	core.JSON(w, code, map[string]string{"status": value})
}

func text(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func stamp(at time.Time) string {
	return at.UTC().Format(time.RFC3339)
}

func stampOrNil(at time.Time) *string {
	if at.IsZero() {
		return nil
	}
	value := stamp(at)
	return &value
}

func normalize(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func validEmail(email string) bool {
	return len(email) >= 3 && len(email) <= maxEmail && emailShape.MatchString(email)
}

func clean(value string) (string, bool) {
	value = strings.TrimSpace(value)
	length := utf8.RuneCountInString(value)
	if length < 1 || length > maxName {
		return "", false
	}
	for _, r := range value {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return "", false
		}
	}
	return value, true
}

func agentText(r *http.Request) string {
	return strings.Map(func(c rune) rune {
		if c == utf8.RuneError || !unicode.IsPrint(c) {
			return -1
		}
		return c
	}, r.UserAgent())
}

func slugify(name string) string {
	var out strings.Builder
	gap := false
	for _, r := range turkish.Replace(name) {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			gap = true
			continue
		}
		if gap && out.Len() > 0 {
			out.WriteByte('-')
		}
		gap = false
		out.WriteRune(r)
	}
	slug := out.String()
	if len(slug) > slugMax {
		slug = strings.TrimRight(slug[:slugMax], "-")
	}
	return slug
}

func suffixed(base string) string {
	if base == "" {
		base = slugFallback
	}
	if limit := slugMax - slugSuffix - 1; len(base) > limit {
		base = strings.TrimRight(base[:limit], "-")
	}
	return base + "-" + strings.ToLower(rand.Text())[:slugSuffix]
}

func constraint(err error) string {
	var failure *pgconn.PgError
	if errors.As(err, &failure) && failure.Code == "23505" {
		return failure.ConstraintName
	}
	return ""
}

func (s *service) provision(ctx context.Context, organization string, fn func(tx pgx.Tx, slug string) error) error {
	base := slugify(organization)
	slug := base
	if len(slug) < slugMin {
		slug = suffixed(base)
	}
	for range slugTries {
		err := s.app.System(ctx, func(tx pgx.Tx) error { return fn(tx, slug) })
		if constraint(err) != slugUnique {
			return err
		}
		slug = suffixed(base)
	}
	return errSlug
}

func addressKey(r *http.Request) string {
	addr := core.ClientIP(r)
	if !addr.IsValid() {
		return "unknown"
	}
	if addr.Is6() {
		if prefix, err := addr.Prefix(64); err == nil {
			return prefix.Addr().String()
		}
	}
	return addr.String()
}

func addressBucket(scope string, r *http.Request) string {
	return scope + ":ip:" + addressKey(r)
}

func emailBucket(scope, email string) string {
	return scope + ":email:" + hex.EncodeToString(authn.HashToken(email))
}

func userBucket(scope, user string) string {
	return scope + ":user:" + user
}

func (s *service) allow(w http.ResponseWriter, r *http.Request, bucket string, window time.Duration, limit int) bool {
	allowed, err := s.app.Attempt(r.Context(), bucket, window, limit)
	if err != nil {
		unavailable(w)
		return false
	}
	if !allowed {
		core.Fail(w, http.StatusTooManyRequests, "TOO_MANY_ATTEMPTS")
		return false
	}
	return true
}

func (s *service) product() string {
	if s.app.Config.Product != "" {
		return s.app.Config.Product
	}
	return "wafvox"
}

func (s *service) sendVerification(ctx context.Context, tx pgx.Tx, user, email string) error {
	token, digest, err := authn.Token("vfy_")
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "SELECT waf.email_token_create($1, $2, 'verify', $3, $4::interval)", s.app.Now(), user, digest, verifyTTL.String()); err != nil {
		return err
	}
	return s.mailVerify(ctx, tx, email, token)
}

func (s *service) resendPending(ctx context.Context, email string) error {
	allowed, err := s.app.Attempt(ctx, emailBucket("resend", email), longWindow, 3)
	if err != nil || !allowed {
		return err
	}
	return s.app.System(ctx, func(tx pgx.Tx) error {
		var user *string
		if err := tx.QueryRow(ctx, "SELECT waf.pending_user($1)::text", email).Scan(&user); err != nil {
			return err
		}
		if user == nil {
			return nil
		}
		return s.sendVerification(ctx, tx, *user, email)
	})
}

func (s *service) mailVerify(ctx context.Context, tx pgx.Tx, email, token string) error {
	body := "Hello,\n\nTo activate your account, open the link below within 24 hours and enter the password you chose during sign-up:\n" + s.app.Link("/verify-email", token) +
		"\n\nIf you did not make this request, you can ignore this message; nobody can activate the account without knowing the password.\n"
	return s.app.Mail(ctx, tx, "", email, "verify", s.product()+": verify your e-mail address", body)
}

func (s *service) mailExists(ctx context.Context, tx pgx.Tx, email string) error {
	body := "Hello,\n\nSomeone tried to create a new account with this e-mail address, but the address is already registered. You can sign in with your existing account, or reset your password from the sign-in page if you have forgotten it:\n" +
		s.app.Link("/", "") + "\n\nIf you did not make this request, you can ignore this message.\n"
	return s.app.Mail(ctx, tx, "", email, "account_exists", s.product()+": an account already exists for this address", body)
}

func (s *service) mailReset(ctx context.Context, tx pgx.Tx, email, token string) error {
	body := "Hello,\n\nTo reset your password, open the link below within 1 hour:\n" + s.app.Link("/reset-password", token) +
		"\n\nIf you did not make this request, you can ignore this message; your password will not change.\n"
	return s.app.Mail(ctx, tx, "", email, "reset", s.product()+": password reset", body)
}

type account struct {
	id         string
	hash       string
	status     string
	mfaEnabled bool
	found      bool
}

func (s *service) lookup(ctx context.Context, email string) (account, error) {
	found := account{found: true}
	err := s.app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text, password_hash, status, mfa_enabled FROM waf.user_for_login($1)", email).
			Scan(&found.id, &found.hash, &found.status, &found.mfaEnabled)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return account{}, nil
	}
	if err != nil {
		return account{}, err
	}
	return found, nil
}

func (s *service) secondFactor(ctx context.Context, tx pgx.Tx, user, code string, recovery bool) error {
	var sealed []byte
	var last int64
	enabled := false
	if err := tx.QueryRow(ctx, "SELECT mfa_secret, mfa_last_step, mfa_enabled_at IS NOT NULL FROM waf.users WHERE id = $1 FOR UPDATE", user).Scan(&sealed, &last, &enabled); err != nil {
		return err
	}
	if !enabled || len(sealed) == 0 {
		return errFactor
	}
	if digits := compact(code); totpShape.MatchString(digits) {
		secret, err := authn.Open(s.app.Config.MFAKey, sealed)
		if err != nil {
			return err
		}
		step, ok := authn.TOTPVerify(secret, digits, s.app.Now(), last)
		if !ok {
			return errFactor
		}
		_, err = tx.Exec(ctx, "UPDATE waf.users SET mfa_last_step = $1 WHERE id = $2", step, user)
		return err
	}
	if !recovery {
		return errFactor
	}
	tag, err := tx.Exec(ctx, "UPDATE waf.recovery_codes SET used_at = $1 WHERE user_id = $2 AND code_hash = $3 AND used_at IS NULL",
		s.app.Now(), user, authn.HashToken(authn.NormalizeCode(code)))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errFactor
	}
	return nil
}

func compact(code string) string {
	return strings.ReplaceAll(strings.TrimSpace(code), " ", "")
}

func clearBucket(ctx context.Context, tx pgx.Tx, bucket string) error {
	_, err := tx.Exec(ctx, "SELECT waf.attempt_clear($1)", bucket)
	return err
}

func readCode(w http.ResponseWriter, r *http.Request) (string, bool) {
	var in struct {
		Code *string `json:"code"`
	}
	if !core.Decode(w, r, &in) {
		return "", false
	}
	code := strings.TrimSpace(text(in.Code))
	if code == "" || len(code) > maxCode {
		core.Fail(w, http.StatusBadRequest, "VALIDATION_FAILED")
		return "", false
	}
	return code, true
}

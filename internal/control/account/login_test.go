package account

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func TestLoginRateLimitPerEmail(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	victim, other := coretest.NewTenant(t, app), coretest.NewTenant(t, app)
	client := visitor(t, h)
	for i := range 5 {
		if got := enter(client, victim.Email, wrongPassword); got.Status != http.StatusUnauthorized || got.Code() != "CREDENTIALS_INVALID" {
			t.Fatalf("wrong attempt %d: %d %s", i+1, got.Status, got.Body)
		}
	}
	got := enter(client, victim.Email, coretest.Password)
	if got.Status != http.StatusTooManyRequests || got.Code() != "TOO_MANY_ATTEMPTS" || got.Header.Get("Retry-After") == "" || client.Cookie != "" {
		t.Fatalf("sixth attempt passed with the correct password: %d %s", got.Status, got.Body)
	}
	if elsewhere, res := signIn(t, h, strings.ToUpper(victim.Email), coretest.Password); res.Status != http.StatusTooManyRequests || elsewhere.Cookie != "" {
		t.Fatalf("same e-mail from another address exceeded the limit: %d %s", res.Status, res.Body)
	}
	if got := enter(client, other.Email, coretest.Password); got.Status != http.StatusOK {
		t.Fatalf("another e-mail was affected: %d %s", got.Status, got.Body)
	}
	clock.Advance(14 * time.Minute)
	if got := enter(visitor(t, h), victim.Email, coretest.Password); got.Status != http.StatusTooManyRequests {
		t.Fatalf("allowed before the window elapsed: %d", got.Status)
	}
	clock.Advance(time.Minute + time.Second)
	if got := enter(visitor(t, h), victim.Email, coretest.Password); got.Status != http.StatusOK {
		t.Fatalf("sign-in after the window elapsed: %d %s", got.Status, got.Body)
	}
	for round := range 2 {
		for i := range 4 {
			if got := enter(visitor(t, h), victim.Email, wrongPassword); got.Status != http.StatusUnauthorized {
				t.Fatalf("round %d wrong attempt %d: %d", round+1, i+1, got.Status)
			}
		}
		if got := enter(visitor(t, h), victim.Email, coretest.Password); got.Status != http.StatusOK {
			t.Fatalf("successful sign-in did not reset the counter (round %d): %d %s", round+1, got.Status, got.Body)
		}
	}
}

func TestLoginRateLimitPerAddress(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	tenant := coretest.NewTenant(t, app)
	client := visitor(t, h)
	bucket := bucketFor("login", client.Remote)
	for i := range 30 {
		allowed, err := app.Attempt(context.Background(), bucket, 15*time.Minute, 30)
		if err != nil || !allowed {
			t.Fatalf("attempt %d could not be recorded: %v %v", i+1, allowed, err)
		}
	}
	if got := enter(client, tenant.Email, coretest.Password); got.Status != http.StatusTooManyRequests || got.Code() != "TOO_MANY_ATTEMPTS" {
		t.Fatalf("address limit was not applied: %d %s", got.Status, got.Body)
	}
	if got := enter(visitor(t, h), tenant.Email, coretest.Password); got.Status != http.StatusOK {
		t.Fatalf("another address was affected: %d %s", got.Status, got.Body)
	}
	clock.Advance(15*time.Minute + time.Second)
	if got := enter(client, tenant.Email, coretest.Password); got.Status != http.StatusOK {
		t.Fatalf("sign-in after the window elapsed: %d %s", got.Status, got.Body)
	}
}

func TestLoginValidation(t *testing.T) {
	app, _ := coretest.New(t)
	h := serve(app)
	cases := []struct {
		name string
		body any
		code string
	}{
		{"missing password", map[string]string{"email": "person@example.com"}, "VALIDATION_FAILED"},
		{"missing e-mail", map[string]string{"password": coretest.Password}, "VALIDATION_FAILED"},
		{"password too long", map[string]string{"email": "person@example.com", "password": strings.Repeat("a", 257)}, "VALIDATION_FAILED"},
		{"unknown field", map[string]string{"email": "person@example.com", "password": coretest.Password, "user_id": "1"}, "JSON_INVALID"},
		{"malformed body", `{"email":`, "JSON_INVALID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := visitor(t, h)
			if got := client.Do("POST", "/api/v1/auth/login", tc.body); got.Status != http.StatusBadRequest || got.Code() != tc.code || client.Cookie != "" {
				t.Fatalf("expected 400 %s, got %d %s", tc.code, got.Status, got.Body)
			}
		})
	}
}

func TestMFALifecycle(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	ctx := context.Background()
	tenant := coretest.NewTenant(t, app)
	client := coretest.Login(t, app, h, tenant.UserID)
	if got := client.Do("POST", "/api/v1/auth/mfa/activate", map[string]string{"code": "123456"}); got.Status != http.StatusConflict || got.Code() != "MFA_NOT_ENROLLED" {
		t.Fatalf("activation without setup: %d %s", got.Status, got.Body)
	}
	if got := client.Do("POST", "/api/v1/auth/mfa/disable", map[string]string{"code": "123456"}); got.Status != http.StatusConflict || got.Code() != "MFA_NOT_ENABLED" {
		t.Fatalf("disabling while not enabled: %d %s", got.Status, got.Body)
	}
	got := client.Do("POST", "/api/v1/auth/mfa/enroll", nil)
	var enrolled struct {
		Secret string `json:"secret"`
		URI    string `json:"otpauth_uri"`
	}
	got.JSON(t, &enrolled)
	if got.Status != http.StatusOK || !strings.HasPrefix(enrolled.URI, "otpauth://totp/") || !strings.Contains(enrolled.URI, "secret="+enrolled.Secret) || !strings.Contains(enrolled.URI, "issuer=wafvox") {
		t.Fatalf("setup response: %d %s", got.Status, got.Body)
	}
	if whoami(t, client).User.MFAEnabled {
		t.Fatalf("multi-factor sign-in appears enabled before activation")
	}
	secret, codes := enableMFAFrom(t, client, clock, enrolled.Secret)
	codeShape := regexp.MustCompile(`^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$`)
	seen := map[string]bool{}
	for _, code := range codes {
		if !codeShape.MatchString(code) || seen[code] {
			t.Fatalf("recovery code format: %q", code)
		}
		seen[code] = true
	}
	if len(codes) != 10 {
		t.Fatalf("recovery code count: %d", len(codes))
	}
	activation := totp(secret, clock)
	if got := client.Do("POST", "/api/v1/auth/mfa/enroll", nil); got.Status != http.StatusConflict || got.Code() != "MFA_ALREADY_ENABLED" {
		t.Fatalf("setup again while enabled: %d %s", got.Status, got.Body)
	}
	if got := client.Do("POST", "/api/v1/auth/mfa/activate", map[string]string{"code": activation}); got.Status != http.StatusConflict || got.Code() != "MFA_ALREADY_ENABLED" {
		t.Fatalf("enabling again while enabled: %d %s", got.Status, got.Body)
	}
	if !whoami(t, client).User.MFAEnabled {
		t.Fatalf("activation was not reflected in the session info")
	}
	if got := client.Do("POST", "/api/v1/auth/logout", nil); got.Status != http.StatusNoContent {
		t.Fatalf("sign-out: %d", got.Status)
	}

	pending, res := signIn(t, h, tenant.Email, coretest.Password)
	var entered struct {
		MFA bool `json:"mfa_required"`
	}
	res.JSON(t, &entered)
	if res.Status != http.StatusOK || !entered.MFA || pending.Cookie == "" || pending.CSRF == "" {
		t.Fatalf("multi-factor account sign-in: %d %s", res.Status, res.Body)
	}
	pendingCookie, pendingCSRF := pending.Cookie, pending.CSRF
	for _, probe := range [][2]string{{"GET", "/api/v1/auth/session"}, {"GET", "/api/v1/auth/sessions"}, {"POST", "/api/v1/auth/sessions/revoke-others"}, {"POST", "/api/v1/auth/mfa/enroll"}} {
		if got := pending.Do(probe[0], probe[1], nil); got.Status != http.StatusForbidden || got.Code() != "MFA_REQUIRED" {
			t.Fatalf("pending session could be used for %s %s: %d %s", probe[0], probe[1], got.Status, got.Body)
		}
	}
	if got := pending.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": badCode(secret, clock)}); got.Status != http.StatusUnauthorized || got.Code() != "MFA_INVALID" {
		t.Fatalf("wrong code: %d %s", got.Status, got.Body)
	}
	if got := pending.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": activation}); got.Status != http.StatusUnauthorized || got.Code() != "MFA_INVALID" {
		t.Fatalf("code used for activation was accepted again: %d %s", got.Status, got.Body)
	}
	if pending.Cookie != pendingCookie {
		t.Fatalf("failed verification changed the cookie")
	}
	clock.Advance(30 * time.Second)
	second := totp(secret, clock)
	got = pending.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": second})
	var promoted struct {
		CSRF string `json:"csrf_token"`
	}
	got.JSON(t, &promoted)
	if got.Status != http.StatusOK || promoted.CSRF == "" || promoted.CSRF == pendingCSRF || pending.Cookie == "" || pending.Cookie == pendingCookie {
		t.Fatalf("verification did not renew the cookie and token: %d %s", got.Status, got.Body)
	}
	mustNotContain(t, "verification response", got.Body, pending.Cookie, pendingCookie)
	if got := withCookie(t, h, pendingCookie); got.Status != http.StatusUnauthorized {
		t.Fatalf("old cookie stayed valid: %d", got.Status)
	}
	if got := pending.Do("POST", "/api/v1/auth/sessions/revoke-others", nil); got.Status != http.StatusForbidden || got.Code() != "CSRF_REJECTED" {
		t.Fatalf("old request token was accepted: %d %s", got.Status, got.Body)
	}
	pending.CSRF = promoted.CSRF
	if me := whoami(t, pending); !me.User.MFAEnabled || me.Session.ReauthAt == nil {
		t.Fatalf("verified session: %+v", me)
	}
	if got := pending.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": second}); got.Status != http.StatusForbidden || got.Code() != "SESSION_ALREADY_VERIFIED" {
		t.Fatalf("verified session was verified again: %d %s", got.Status, got.Body)
	}

	replay, _ := signIn(t, h, tenant.Email, coretest.Password)
	if got := replay.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": second}); got.Status != http.StatusUnauthorized || got.Code() != "MFA_INVALID" {
		t.Fatalf("same code was accepted a second time: %d %s", got.Status, got.Body)
	}
	if got := replay.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": codes[0]}); got.Status != http.StatusOK {
		t.Fatalf("recovery code: %d %s", got.Status, got.Body)
	}
	recovered, _ := signIn(t, h, tenant.Email, coretest.Password)
	if got := recovered.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": codes[0]}); got.Status != http.StatusUnauthorized || got.Code() != "MFA_INVALID" {
		t.Fatalf("recovery code was accepted a second time: %d %s", got.Status, got.Body)
	}
	got = recovered.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": " " + strings.ToLower(strings.ReplaceAll(codes[1], "-", " "))})
	got.JSON(t, &promoted)
	if got.Status != http.StatusOK {
		t.Fatalf("recovery code written in a different format: %d %s", got.Status, got.Body)
	}
	recovered.CSRF = promoted.CSRF

	clock.Advance(11 * time.Minute)
	if got := recovered.Do("POST", "/api/v1/auth/mfa/disable", map[string]string{"code": totp(secret, clock)}); got.Status != http.StatusForbidden || got.Code() != "REAUTH_REQUIRED" {
		t.Fatalf("disabling without re-verification: %d %s", got.Status, got.Body)
	}
	for name, body := range map[string]map[string]string{
		"no code":       {"password": coretest.Password},
		"wrong code":    {"password": coretest.Password, "code": badCode(secret, clock)},
		"recovery code": {"password": coretest.Password, "code": codes[2]},
	} {
		if got := recovered.Do("POST", "/api/v1/auth/reauth", body); got.Status != http.StatusUnauthorized || got.Code() != "CREDENTIALS_INVALID" {
			t.Fatalf("re-verification (%s): %d %s", name, got.Status, got.Body)
		}
	}
	current := totp(secret, clock)
	if got := recovered.Do("POST", "/api/v1/auth/reauth", map[string]string{"password": coretest.Password, "code": current}); got.Status != http.StatusOK {
		t.Fatalf("re-verification with code: %d %s", got.Status, got.Body)
	}
	if got := recovered.Do("POST", "/api/v1/auth/mfa/disable", map[string]string{}); got.Status != http.StatusBadRequest || got.Code() != "VALIDATION_FAILED" {
		t.Fatalf("disabling without code: %d %s", got.Status, got.Body)
	}
	for name, code := range map[string]string{"wrong code": badCode(secret, clock), "used code": current, "used recovery code": codes[0]} {
		if got := recovered.Do("POST", "/api/v1/auth/mfa/disable", map[string]string{"code": code}); got.Status != http.StatusUnauthorized || got.Code() != "MFA_INVALID" {
			t.Fatalf("disabling (%s): %d %s", name, got.Status, got.Body)
		}
	}
	if !whoami(t, recovered).User.MFAEnabled {
		t.Fatalf("invalid code disabled multi-factor sign-in")
	}
	if got := recovered.Do("POST", "/api/v1/auth/mfa/disable", map[string]string{"code": codes[2]}); got.Status != http.StatusNoContent {
		t.Fatalf("disabling with a recovery code: %d %s", got.Status, got.Body)
	}
	if whoami(t, recovered).User.MFAEnabled {
		t.Fatalf("disabling was not reflected in the session info")
	}
	remaining, hasSecret := -1, true
	err := app.AsUser(ctx, tenant.UserID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM waf.recovery_codes WHERE user_id = $1", tenant.UserID).Scan(&remaining); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT mfa_secret IS NOT NULL FROM waf.users WHERE id = $1", tenant.UserID).Scan(&hasSecret)
	})
	if err != nil || remaining != 0 || hasSecret {
		t.Fatalf("residue after disabling: code=%d secret=%v err=%v", remaining, hasSecret, err)
	}
	plain, res := signIn(t, h, tenant.Email, coretest.Password)
	res.JSON(t, &entered)
	if res.Status != http.StatusOK || entered.MFA {
		t.Fatalf("sign-in after disabling: %d %s", res.Status, res.Body)
	}
	if me := whoami(t, plain); me.User.MFAEnabled {
		t.Fatalf("session after disabling: %+v", me)
	}
}

func enableMFAFrom(t testing.TB, client *coretest.Client, clock *coretest.Clock, encoded string) ([]byte, []string) {
	t.Helper()
	secret := decodeSecret(t, encoded)
	if got := client.Do("POST", "/api/v1/auth/mfa/activate", map[string]string{"code": badCode(secret, clock)}); got.Status != http.StatusUnauthorized || got.Code() != "MFA_INVALID" {
		t.Fatalf("activation with a wrong code: %d %s", got.Status, got.Body)
	}
	got := client.Do("POST", "/api/v1/auth/mfa/activate", map[string]string{"code": totp(secret, clock)})
	if got.Status != http.StatusOK {
		t.Fatalf("activation: %d %s", got.Status, got.Body)
	}
	var activated struct {
		Codes []string `json:"recovery_codes"`
	}
	got.JSON(t, &activated)
	return secret, activated.Codes
}

func TestPendingSessionCanLogOut(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	tenant := coretest.NewTenant(t, app)
	secret, _ := enableMFA(t, coretest.Login(t, app, h, tenant.UserID), clock)
	clock.Advance(time.Minute)
	pending, res := signIn(t, h, tenant.Email, coretest.Password)
	if res.Status != http.StatusOK || pending.Cookie == "" {
		t.Fatalf("sign-in: %d %s", res.Status, res.Body)
	}
	cookie := pending.Cookie
	missing := *pending
	missing.CSRF = ""
	if got := missing.Do("POST", "/api/v1/auth/logout", nil); got.Status != http.StatusForbidden || got.Code() != "CSRF_REJECTED" {
		t.Fatalf("sign-out without token: %d %s", got.Status, got.Body)
	}
	if got := pending.Do("POST", "/api/v1/auth/logout", nil); got.Status != http.StatusNoContent || pending.Cookie != "" {
		t.Fatalf("sign-out from pending session: %d %s", got.Status, got.Body)
	}
	dead := &coretest.Client{T: t, Handler: h, Cookie: cookie, CSRF: pending.CSRF}
	if got := dead.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": totp(secret, clock)}); got.Status != http.StatusUnauthorized || got.Code() != "SESSION_REQUIRED" {
		t.Fatalf("signed-out pending session could be verified: %d %s", got.Status, got.Body)
	}
	if got := withCookie(t, h, cookie); got.Status != http.StatusUnauthorized {
		t.Fatalf("signed-out pending session is valid: %d", got.Status)
	}
	again, res := signIn(t, h, tenant.Email, coretest.Password)
	if res.Status != http.StatusOK {
		t.Fatalf("sign-in again: %d %s", res.Status, res.Body)
	}
	if got := again.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": totp(secret, clock)}); got.Status != http.StatusOK {
		t.Fatalf("verification in a new session: %d %s", got.Status, got.Body)
	}
}

func TestMFAVerifyRateLimit(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	tenant := coretest.NewTenant(t, app)
	secret, _ := enableMFA(t, coretest.Login(t, app, h, tenant.UserID), clock)
	clock.Advance(time.Minute)
	pending, res := signIn(t, h, tenant.Email, coretest.Password)
	if res.Status != http.StatusOK {
		t.Fatalf("sign-in: %d %s", res.Status, res.Body)
	}
	for i := range 5 {
		if got := pending.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": badCode(secret, clock)}); got.Status != http.StatusUnauthorized {
			t.Fatalf("wrong code %d: %d %s", i+1, got.Status, got.Body)
		}
	}
	if got := pending.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": totp(secret, clock)}); got.Status != http.StatusTooManyRequests || got.Code() != "TOO_MANY_ATTEMPTS" {
		t.Fatalf("sixth code attempt: %d %s", got.Status, got.Body)
	}
	if got := pending.Do("GET", "/api/v1/auth/session", nil); got.Status != http.StatusForbidden {
		t.Fatalf("limited session was upgraded: %d", got.Status)
	}
	clock.Advance(15*time.Minute + time.Second)
	if got := pending.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": totp(secret, clock)}); got.Status != http.StatusOK {
		t.Fatalf("verification after the window elapsed: %d %s", got.Status, got.Body)
	}
}

type device struct {
	ID         string  `json:"id"`
	CreatedAt  string  `json:"created_at"`
	LastSeenAt string  `json:"last_seen_at"`
	IP         *string `json:"ip"`
	UserAgent  string  `json:"user_agent"`
	Current    bool    `json:"current"`
}

func devices(t testing.TB, client *coretest.Client) []device {
	t.Helper()
	got := client.Do("GET", "/api/v1/auth/sessions", nil)
	if got.Status != http.StatusOK {
		t.Fatalf("session list: %d %s", got.Status, got.Body)
	}
	mustNotContain(t, "session list", got.Body, client.Cookie, client.CSRF)
	var body struct {
		Sessions []device `json:"sessions"`
	}
	got.JSON(t, &body)
	return body.Sessions
}

func TestSessionListAndRevocation(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	a, b := coretest.NewTenant(t, app), coretest.NewTenant(t, app)
	current, other, foreign := coretest.Login(t, app, h, a.UserID), coretest.Login(t, app, h, a.UserID), coretest.Login(t, app, h, b.UserID)
	list := devices(t, current)
	if len(list) != 2 {
		t.Fatalf("session count: %+v", list)
	}
	var currentID, otherID string
	for _, item := range list {
		if _, err := time.Parse(time.RFC3339, item.CreatedAt); err != nil || item.LastSeenAt == "" || item.IP == nil || *item.IP != "192.0.2.10" || item.UserAgent != "test" || !core.UUID.MatchString(item.ID) {
			t.Fatalf("session record: %+v", item)
		}
		if item.Current {
			currentID = item.ID
		} else {
			otherID = item.ID
		}
	}
	if currentID == "" || otherID == "" || currentID != whoami(t, current).Session.ID {
		t.Fatalf("current session was not marked: %+v", list)
	}
	for _, item := range devices(t, foreign) {
		if item.ID == currentID || item.ID == otherID {
			t.Fatalf("another user's session was listed")
		}
	}
	for _, id := range []string{otherID, "00000000-0000-4000-8000-000000000000", "invalid"} {
		if got := foreign.Do("DELETE", "/api/v1/auth/sessions/"+id, nil); got.Status != http.StatusNotFound || got.Code() != "SESSION_UNKNOWN" {
			t.Fatalf("someone else's session %q: %d %s", id, got.Status, got.Body)
		}
	}
	otherCookie := other.Cookie
	if got := other.Do("GET", "/api/v1/auth/session", nil); got.Status != http.StatusOK {
		t.Fatalf("another user could close the session: %d", got.Status)
	}
	if got := current.Do("DELETE", "/api/v1/auth/sessions/"+otherID, nil); got.Status != http.StatusNoContent {
		t.Fatalf("closing one's own session: %d %s", got.Status, got.Body)
	}
	if got := withCookie(t, h, otherCookie); got.Status != http.StatusUnauthorized {
		t.Fatalf("closed session is valid: %d", got.Status)
	}
	if got := current.Do("DELETE", "/api/v1/auth/sessions/"+otherID, nil); got.Status != http.StatusNotFound {
		t.Fatalf("closed session was closed again: %d", got.Status)
	}

	third, fourth := coretest.Login(t, app, h, a.UserID), coretest.Login(t, app, h, a.UserID)
	got := current.Do("POST", "/api/v1/auth/sessions/revoke-others", nil)
	var revoked struct {
		Revoked int `json:"revoked"`
	}
	got.JSON(t, &revoked)
	if got.Status != http.StatusOK || revoked.Revoked != 2 {
		t.Fatalf("closing the others: %d %s", got.Status, got.Body)
	}
	if withCookie(t, h, third.Cookie).Status != http.StatusUnauthorized || withCookie(t, h, fourth.Cookie).Status != http.StatusUnauthorized {
		t.Fatalf("other sessions stayed open")
	}
	if got := foreign.Do("GET", "/api/v1/auth/session", nil); got.Status != http.StatusOK {
		t.Fatalf("another user's session was closed: %d", got.Status)
	}

	fifth := coretest.Login(t, app, h, a.UserID)
	if got := current.Do("POST", "/api/v1/auth/password/change", map[string]string{"new_password": "short"}); got.Status != http.StatusBadRequest || got.Code() != "PASSWORD_WEAK" {
		t.Fatalf("weak password: %d %s", got.Status, got.Body)
	}
	if got := current.Do("POST", "/api/v1/auth/password/change", map[string]string{"new_password": freshPassword}); got.Status != http.StatusNoContent {
		t.Fatalf("password change: %d %s", got.Status, got.Body)
	}
	if got := withCookie(t, h, fifth.Cookie); got.Status != http.StatusUnauthorized {
		t.Fatalf("other session stayed open after password change: %d", got.Status)
	}
	if len(devices(t, current)) != 1 {
		t.Fatalf("password change affected the current session")
	}
	if _, res := signIn(t, h, a.Email, coretest.Password); res.Status != http.StatusUnauthorized {
		t.Fatalf("old password is valid: %d", res.Status)
	}
	if _, res := signIn(t, h, a.Email, freshPassword); res.Status != http.StatusOK {
		t.Fatalf("new password is invalid: %d %s", res.Status, res.Body)
	}

	idle := coretest.Login(t, app, h, a.UserID)
	clock.Advance(20 * time.Minute)
	if len(devices(t, current)) != 3 {
		t.Fatalf("open sessions were listed incompletely")
	}
	clock.Advance(11 * time.Minute)
	list = devices(t, current)
	if len(list) != 1 || !list[0].Current {
		t.Fatalf("expired sessions were listed: %+v", list)
	}
	if got := withCookie(t, h, idle.Cookie); got.Status != http.StatusUnauthorized {
		t.Fatalf("idle session is still valid: %d", got.Status)
	}
	cookie := current.Cookie
	if got := current.Do("DELETE", "/api/v1/auth/sessions/"+currentID, nil); got.Status != http.StatusNoContent || current.Cookie != "" {
		t.Fatalf("closing the current session: %d %s", got.Status, got.Body)
	}
	if got := withCookie(t, h, cookie); got.Status != http.StatusUnauthorized {
		t.Fatalf("closed current session is open: %d", got.Status)
	}
}

func TestSessionShowsStaffRoleAndHidesDeletedOrganizations(t *testing.T) {
	app, _ := coretest.New(t)
	h := serve(app)
	ctx := context.Background()
	tenant := coretest.NewTenant(t, app)
	member := coretest.NewMember(t, app, tenant, core.RoleReadOnly)
	client := coretest.Login(t, app, h, member.UserID)
	if me := whoami(t, client); len(me.Memberships) != 1 || me.Memberships[0].OrganizationID != tenant.OrgID || me.Memberships[0].Role != "read_only" || me.StaffRole != nil {
		t.Fatalf("membership: %+v", me)
	}
	err := app.System(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT waf.staff_assign($1, 'support')", member.Email)
		return err
	})
	if err != nil {
		t.Fatalf("could not assign staff role: %v", err)
	}
	err = app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT waf.org_offboard($1)", app.Now())
		return err
	})
	if err != nil {
		t.Fatalf("could not delete organization: %v", err)
	}
	if me := whoami(t, client); len(me.Memberships) != 0 || me.StaffRole == nil || *me.StaffRole != "support" {
		t.Fatalf("deleted organization was listed or staff role is missing: %+v", me)
	}
}

func TestAPIKeysCannotUseAccountRoutes(t *testing.T) {
	app, _ := coretest.New(t)
	h := serve(app)
	ctx := context.Background()
	tenant := coretest.NewTenant(t, app)
	key, digest, err := authn.Token("wafk_")
	if err != nil {
		t.Fatal(err)
	}
	err = app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO waf.api_keys (org_id, name, prefix, key_hash, permissions, created_by, expires_at) VALUES ($1, 'test', 'wafk_abcdefgh', $2, $3, $4, $5)",
			tenant.OrgID, digest, []string{core.OrgRead}, tenant.UserID, app.Now().Add(time.Hour))
		return err
	})
	if err != nil {
		t.Fatalf("could not create key: %v", err)
	}
	client := &coretest.Client{T: t, Handler: h, Bearer: key}
	routes := []struct {
		method string
		path   string
		body   any
		status int
	}{
		{"GET", "/api/v1/auth/session", nil, http.StatusForbidden},
		{"GET", "/api/v1/auth/sessions", nil, http.StatusForbidden},
		{"POST", "/api/v1/auth/mfa/verify", map[string]string{"code": "123456"}, http.StatusForbidden},
		{"POST", "/api/v1/auth/mfa/enroll", nil, http.StatusForbidden},
		{"POST", "/api/v1/auth/logout", nil, http.StatusUnauthorized},
		{"DELETE", "/api/v1/auth/account", map[string]string{"confirm_email": tenant.Email}, http.StatusForbidden},
	}
	for _, route := range routes {
		if got := client.Do(route.method, route.path, route.body); got.Status != route.status || got.Code() != "SESSION_REQUIRED" {
			t.Fatalf("key was accepted for %s %s: %d %s", route.method, route.path, got.Status, got.Body)
		}
	}
	if _, res := signIn(t, h, tenant.Email, coretest.Password); res.Status != http.StatusOK {
		t.Fatalf("key attempts affected the account: %d %s", res.Status, res.Body)
	}
}

func TestUnsafeRequestsNeedTokenAndOrigin(t *testing.T) {
	app, _ := coretest.New(t)
	h := serve(app)
	tenant := coretest.NewTenant(t, app)
	client := coretest.Login(t, app, h, tenant.UserID)
	missing := *client
	missing.CSRF = ""
	foreign := *client
	foreign.Origin = foreignOrigin
	routes := []struct {
		method string
		path   string
		body   any
	}{
		{"POST", "/api/v1/auth/logout", nil},
		{"POST", "/api/v1/auth/sessions/revoke-others", nil},
		{"POST", "/api/v1/auth/password/change", map[string]string{"new_password": freshPassword}},
		{"POST", "/api/v1/auth/mfa/enroll", nil},
		{"DELETE", "/api/v1/auth/account", map[string]string{"confirm_email": tenant.Email}},
	}
	for _, route := range routes {
		for name, bad := range map[string]*coretest.Client{"without token": &missing, "foreign origin": &foreign} {
			if got := bad.Do(route.method, route.path, route.body); got.Status != http.StatusForbidden || got.Code() != "CSRF_REJECTED" {
				t.Fatalf("%s %s %s: %d %s", name, route.method, route.path, got.Status, got.Body)
			}
		}
	}
	if me := whoami(t, client); me.User.MFAEnabled || len(me.Memberships) != 1 {
		t.Fatalf("rejected requests left an effect: %+v", me)
	}
	guest := visitor(t, h)
	guest.Origin = foreignOrigin
	if got := enter(guest, tenant.Email, coretest.Password); got.Status != http.StatusForbidden || got.Code() != "CSRF_REJECTED" || guest.Cookie != "" {
		t.Fatalf("sign-in from a foreign origin: %d %s", got.Status, got.Body)
	}
	email := coretest.Email("foreign")
	if got := guest.Do("POST", "/api/v1/auth/signup", signupForm(email, "Foreign "+coretest.Unique("k"))); got.Status != http.StatusForbidden || len(letters(t, app, email)) != 0 {
		t.Fatalf("sign-up from a foreign origin: %d %s", got.Status, got.Body)
	}
	if _, res := signIn(t, h, tenant.Email, coretest.Password); res.Status != http.StatusOK {
		t.Fatalf("password changed by a rejected request: %d", res.Status)
	}
	if got := client.Do("POST", "/api/v1/auth/logout", nil); got.Status != http.StatusNoContent {
		t.Fatalf("valid sign-out: %d %s", got.Status, got.Body)
	}
}

func TestConfiguredPanelOriginIsAcceptedEverywhere(t *testing.T) {
	app, _ := coretest.New(t)
	h := serve(app)
	tenant := coretest.NewTenant(t, app)
	guest := visitor(t, h)
	guest.Origin = coretest.PanelOrigin
	if got := enter(guest, tenant.Email, coretest.Password); got.Status != http.StatusOK || guest.Cookie == "" {
		t.Fatalf("sign-in from the configured panel origin: %d %s", got.Status, got.Body)
	}
	if got := guest.Do("POST", "/api/v1/auth/sessions/revoke-others", nil); got.Status == http.StatusForbidden {
		t.Fatalf("an authenticated write from the configured panel origin was refused: %d %s", got.Status, got.Body)
	}
	nearby := visitor(t, h)
	nearby.Origin = coretest.PanelOrigin + ".attacker.example"
	if got := enter(nearby, tenant.Email, coretest.Password); got.Status != http.StatusForbidden || got.Code() != "CSRF_REJECTED" {
		t.Fatalf("a look-alike origin was accepted: %d %s", got.Status, got.Body)
	}
}

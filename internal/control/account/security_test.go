package account

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func forgot(guest *coretest.Client, email string) coretest.Result {
	return guest.Do("POST", "/api/v1/auth/password/forgot", map[string]string{"email": email})
}

func reset(guest *coretest.Client, token, password string) coretest.Result {
	return guest.Do("POST", "/api/v1/auth/password/reset", map[string]string{"token": token, "password": password})
}

func TestPasswordResetFlow(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	tenant := coretest.NewTenant(t, app)
	first, second := coretest.Login(t, app, h, tenant.UserID), coretest.Login(t, app, h, tenant.UserID)
	guest := visitor(t, h)
	if got := forgot(guest, "  "+strings.ToUpper(tenant.Email)); got.Status != http.StatusAccepted {
		t.Fatalf("reset request: %d %s", got.Status, got.Body)
	}
	inbox := letters(t, app, tenant.Email)
	if len(inbox) != 1 || inbox[0].Kind != "reset" || !strings.Contains(inbox[0].Body, coretest.PublicURL+"/reset-password?token=") {
		t.Fatalf("reset message: %+v", inbox)
	}
	token := mailToken(t, app, tenant.Email, "reset")
	if strings.Contains(inbox[0].Subject, token) {
		t.Fatalf("subject line contains the token")
	}
	if got := reset(guest, token, "short"); got.Status != http.StatusBadRequest || got.Code() != "PASSWORD_WEAK" {
		t.Fatalf("weak password: %d %s", got.Status, got.Body)
	}
	if got := confirm(guest, token, coretest.Password); got.Status != http.StatusBadRequest || got.Code() != "TOKEN_INVALID" {
		t.Fatalf("reset token was accepted for verification: %d %s", got.Status, got.Body)
	}
	if got := first.Do("GET", "/api/v1/auth/session", nil); got.Status != http.StatusOK {
		t.Fatalf("failed reset dropped the session: %d", got.Status)
	}
	firstCookie, secondCookie := first.Cookie, second.Cookie
	done := reset(guest, token, freshPassword)
	if done.Status != http.StatusOK {
		t.Fatalf("reset: %d %s", done.Status, done.Body)
	}
	mustNotContain(t, "reset response", done.Body, token, freshPassword, "argon2")
	for _, cookie := range []string{firstCookie, secondCookie} {
		if got := withCookie(t, h, cookie); got.Status != http.StatusUnauthorized {
			t.Fatalf("old session is valid after reset: %d", got.Status)
		}
	}
	if _, res := signIn(t, h, tenant.Email, coretest.Password); res.Status != http.StatusUnauthorized {
		t.Fatalf("old password is valid: %d", res.Status)
	}
	if _, res := signIn(t, h, tenant.Email, freshPassword); res.Status != http.StatusOK {
		t.Fatalf("new password is invalid: %d %s", res.Status, res.Body)
	}
	unknown := reset(guest, "rst_"+strings.Repeat("A", 43), coretest.Password)
	used := reset(guest, token, coretest.Password)
	if used.Status != http.StatusBadRequest || used.Code() != "TOKEN_INVALID" || shape(t, used) != shape(t, unknown) {
		t.Fatalf("used token: %s / %s", used.Body, unknown.Body)
	}

	forgot(guest, tenant.Email)
	expired := mailToken(t, app, tenant.Email, "reset")
	if expired == token {
		t.Fatalf("new request did not produce a new token")
	}
	clock.Advance(time.Hour + time.Second)
	if got := reset(guest, expired, coretest.Password); got.Status != http.StatusBadRequest || shape(t, got) != shape(t, unknown) {
		t.Fatalf("expired token: %d %s", got.Status, got.Body)
	}
	forgot(guest, tenant.Email)
	superseded := mailToken(t, app, tenant.Email, "reset")
	forgot(guest, tenant.Email)
	latest := mailToken(t, app, tenant.Email, "reset")
	if got := reset(guest, superseded, coretest.Password); got.Status != http.StatusBadRequest || got.Code() != "TOKEN_INVALID" {
		t.Fatalf("superseded token is valid: %d %s", got.Status, got.Body)
	}
	clock.Advance(59 * time.Minute)
	if got := reset(guest, latest, coretest.Password); got.Status != http.StatusOK {
		t.Fatalf("unexpired token: %d %s", got.Status, got.Body)
	}
	if _, res := signIn(t, h, tenant.Email, coretest.Password); res.Status != http.StatusOK {
		t.Fatalf("sign-in after the second reset: %d %s", res.Status, res.Body)
	}
	if _, res := signIn(t, h, tenant.Email, freshPassword); res.Status != http.StatusUnauthorized {
		t.Fatalf("replaced password stayed valid: %d", res.Status)
	}
}

func TestPasswordResetUnlocksLogin(t *testing.T) {
	app, _ := coretest.New(t)
	h := serve(app)
	tenant := coretest.NewTenant(t, app)
	for range 5 {
		enter(visitor(t, h), tenant.Email, wrongPassword)
	}
	if _, res := signIn(t, h, tenant.Email, coretest.Password); res.Status != http.StatusTooManyRequests {
		t.Fatalf("sign-in limit was not applied: %d", res.Status)
	}
	guest := visitor(t, h)
	forgot(guest, tenant.Email)
	if got := reset(guest, mailToken(t, app, tenant.Email, "reset"), freshPassword); got.Status != http.StatusOK {
		t.Fatalf("reset: %d %s", got.Status, got.Body)
	}
	if _, res := signIn(t, h, tenant.Email, freshPassword); res.Status != http.StatusOK {
		t.Fatalf("sign-in after reset: %d %s", res.Status, res.Body)
	}
}

func TestForgotPasswordRateLimits(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	tenant, other := coretest.NewTenant(t, app), coretest.NewTenant(t, app)
	want := ""
	for i := range 5 {
		got := forgot(visitor(t, h), tenant.Email)
		if want == "" {
			want = shape(t, got)
		}
		if got.Status != http.StatusAccepted || shape(t, got) != want {
			t.Fatalf("request %d returned a different response: %d %s", i+1, got.Status, got.Body)
		}
	}
	if sent := count(letters(t, app, tenant.Email), "reset"); sent != 3 {
		t.Fatalf("per-e-mail limit: %d messages", sent)
	}
	clock.Advance(time.Hour + time.Second)
	forgot(visitor(t, h), tenant.Email)
	if sent := count(letters(t, app, tenant.Email), "reset"); sent != 4 {
		t.Fatalf("no message was sent after the window elapsed: %d", sent)
	}
	guest := visitor(t, h)
	for i := range 10 {
		if got := forgot(guest, coretest.Email("missing")); got.Status != http.StatusAccepted {
			t.Fatalf("request %d: %d", i+1, got.Status)
		}
	}
	if got := forgot(guest, other.Email); got.Status != http.StatusAccepted || shape(t, got) != want {
		t.Fatalf("response changed when the address limit was exceeded: %d %s", got.Status, got.Body)
	}
	if sent := len(letters(t, app, other.Email)); sent != 0 {
		t.Fatalf("message was sent although the address limit was exceeded: %d", sent)
	}
}

func TestStepUpRequiredAfterWindow(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	tenant := coretest.NewTenant(t, app)
	client := coretest.Login(t, app, h, tenant.UserID)
	clock.Advance(11 * time.Minute)
	sensitive := []struct {
		method string
		path   string
		body   any
	}{
		{"POST", "/api/v1/auth/password/change", map[string]string{"new_password": freshPassword}},
		{"POST", "/api/v1/auth/mfa/enroll", nil},
		{"POST", "/api/v1/auth/mfa/disable", map[string]string{"code": "123456"}},
		{"DELETE", "/api/v1/auth/account", map[string]string{"confirm_email": tenant.Email}},
	}
	stale := func(stage string) {
		t.Helper()
		for _, route := range sensitive {
			if got := client.Do(route.method, route.path, route.body); got.Status != http.StatusForbidden || got.Code() != "REAUTH_REQUIRED" {
				t.Fatalf("%s: %s %s did not require re-verification: %d %s", stage, route.method, route.path, got.Status, got.Body)
			}
		}
	}
	stale("when it expires")
	for name, body := range map[string]any{"wrong password": map[string]string{"password": wrongPassword}, "no password": map[string]string{"password": ""}} {
		if got := client.Do("POST", "/api/v1/auth/reauth", body); got.Status == http.StatusOK {
			t.Fatalf("re-verification (%s) was accepted: %s", name, got.Body)
		}
	}
	if got := client.Do("POST", "/api/v1/auth/reauth", map[string]string{"password": wrongPassword}); got.Status != http.StatusUnauthorized || got.Code() != "CREDENTIALS_INVALID" {
		t.Fatalf("re-verification with a wrong password: %d %s", got.Status, got.Body)
	}
	stale("after failed verification")
	got := client.Do("POST", "/api/v1/auth/reauth", map[string]string{"password": coretest.Password})
	var confirmed struct {
		ReauthAt string `json:"reauth_at"`
	}
	got.JSON(t, &confirmed)
	want := clock.Now().UTC().Format(time.RFC3339)
	if got.Status != http.StatusOK || confirmed.ReauthAt != want {
		t.Fatalf("re-verification: %d %s", got.Status, got.Body)
	}
	if me := whoami(t, client); me.Session.ReauthAt == nil || *me.Session.ReauthAt != want {
		t.Fatalf("session info does not show the re-verification: %+v", me.Session)
	}
	if got := client.Do("POST", "/api/v1/auth/mfa/enroll", nil); got.Status != http.StatusOK {
		t.Fatalf("setup after re-verification: %d %s", got.Status, got.Body)
	}
	if got := client.Do("POST", "/api/v1/auth/password/change", map[string]string{"new_password": freshPassword}); got.Status != http.StatusNoContent {
		t.Fatalf("password change after re-verification: %d %s", got.Status, got.Body)
	}
	clock.Advance(11 * time.Minute)
	stale("when the second one expires")
	if got := client.Do("POST", "/api/v1/auth/reauth", map[string]string{"password": coretest.Password}); got.Status != http.StatusUnauthorized {
		t.Fatalf("re-verification with the old password: %d %s", got.Status, got.Body)
	}
}

func TestReauthRateLimit(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	tenant, other := coretest.NewTenant(t, app), coretest.NewTenant(t, app)
	client, bystander := coretest.Login(t, app, h, tenant.UserID), coretest.Login(t, app, h, other.UserID)
	for i := range 5 {
		if got := client.Do("POST", "/api/v1/auth/reauth", map[string]string{"password": wrongPassword}); got.Status != http.StatusUnauthorized {
			t.Fatalf("wrong attempt %d: %d %s", i+1, got.Status, got.Body)
		}
	}
	if got := client.Do("POST", "/api/v1/auth/reauth", map[string]string{"password": coretest.Password}); got.Status != http.StatusTooManyRequests || got.Code() != "TOO_MANY_ATTEMPTS" {
		t.Fatalf("sixth attempt: %d %s", got.Status, got.Body)
	}
	if got := bystander.Do("POST", "/api/v1/auth/reauth", map[string]string{"password": coretest.Password}); got.Status != http.StatusOK {
		t.Fatalf("another user was affected: %d %s", got.Status, got.Body)
	}
	clock.Advance(15*time.Minute + time.Second)
	if got := client.Do("POST", "/api/v1/auth/reauth", map[string]string{"password": coretest.Password}); got.Status != http.StatusOK {
		t.Fatalf("after the window elapsed: %d %s", got.Status, got.Body)
	}
}

func TestAccountDeletion(t *testing.T) {
	app, _ := coretest.New(t)
	h := serve(app)
	tenant := coretest.NewTenant(t, app)
	client := coretest.Login(t, app, h, tenant.UserID)
	for name, body := range map[string]any{"another address": map[string]string{"confirm_email": "other@example.com"}, "no confirmation": map[string]string{}} {
		if got := client.Do("DELETE", "/api/v1/auth/account", body); got.Status != http.StatusBadRequest || got.Code() != "CONFIRMATION_MISMATCH" {
			t.Fatalf("unconfirmed deletion (%s): %d %s", name, got.Status, got.Body)
		}
	}
	if got := client.Do("DELETE", "/api/v1/auth/account", map[string]string{"confirm_email": tenant.Email}); got.Status != http.StatusConflict || got.Code() != "LAST_OWNER" {
		t.Fatalf("sole owner could be deleted: %d %s", got.Status, got.Body)
	}
	if me := whoami(t, client); len(me.Memberships) != 1 {
		t.Fatalf("rejected deletion affected the membership: %+v", me.Memberships)
	}
	partner := coretest.NewMember(t, app, tenant, core.RoleOwner)
	cookie := client.Cookie
	if got := client.Do("DELETE", "/api/v1/auth/account", map[string]string{"confirm_email": tenant.Email}); got.Status != http.StatusNoContent || client.Cookie != "" {
		t.Fatalf("account deletion: %d %s", got.Status, got.Body)
	}
	if got := withCookie(t, h, cookie); got.Status != http.StatusUnauthorized {
		t.Fatalf("deleted account's session is valid: %d", got.Status)
	}
	if _, res := signIn(t, h, tenant.Email, coretest.Password); res.Status != http.StatusUnauthorized || res.Code() != "CREDENTIALS_INVALID" {
		t.Fatalf("deleted account signed in: %d %s", res.Status, res.Body)
	}
	if me := whoami(t, coretest.Login(t, app, h, partner.UserID)); len(me.Memberships) != 1 || me.Memberships[0].OrganizationID != tenant.OrgID || me.Memberships[0].Role != "owner" {
		t.Fatalf("other owner's membership was affected: %+v", me.Memberships)
	}
	ctx := context.Background()
	members := 0
	err := app.Tx(ctx, tenant.OrgID, partner.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM waf.memberships WHERE org_id = $1", tenant.OrgID).Scan(&members)
	})
	if err != nil || members != 1 {
		t.Fatalf("deleted account's membership remained: %d %v", members, err)
	}
	registered(t, app, h, tenant.Email, "Again "+coretest.Unique("k"))
	if inbox := letters(t, app, tenant.Email); count(inbox, "verify") != 1 || count(inbox, "account_exists") != 0 {
		t.Fatalf("sign-up again with the deleted address: %+v", inbox)
	}
	again, res := signIn(t, h, tenant.Email, coretest.Password)
	if res.Status != http.StatusOK {
		t.Fatalf("sign-in after signing up again: %d %s", res.Status, res.Body)
	}
	if me := whoami(t, again); me.User.ID == tenant.UserID || len(me.Memberships) != 1 || me.Memberships[0].OrganizationID == tenant.OrgID {
		t.Fatalf("new account inherited the old identity: %+v", me)
	}
}

func TestResponsesAndSubjectsCarryNoSecrets(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	ctx := context.Background()
	email := coretest.Email("leak")
	var bodies [][]byte
	var cookies []string
	keep := func(client *coretest.Client, got coretest.Result) coretest.Result {
		bodies = append(bodies, got.Body)
		for _, values := range got.Header {
			for _, value := range values {
				if !strings.Contains(value, core.CookieName) {
					bodies = append(bodies, []byte(value))
				}
			}
		}
		if client.Cookie != "" {
			cookies = append(cookies, client.Cookie)
		}
		return got
	}
	guest := visitor(t, h)
	keep(guest, guest.Do("POST", "/api/v1/auth/signup", signupForm(email, "Leak "+coretest.Unique("k"))))
	keep(guest, guest.Do("POST", "/api/v1/auth/signup", signupForm(email, "Leak "+coretest.Unique("k"))))
	verifyToken := mailToken(t, app, email, "verify")
	keep(guest, confirm(guest, verifyToken, wrongPassword))
	keep(guest, resend(guest, email))
	verifyToken = mailToken(t, app, email, "verify")
	keep(guest, confirm(guest, verifyToken, coretest.Password))
	keep(guest, guest.Do("POST", "/api/v1/auth/signup", signupForm(email, "Leak "+coretest.Unique("k"))))
	keep(guest, enter(guest, email, wrongPassword))
	client := visitor(t, h)
	keep(client, enter(client, email, coretest.Password))
	keep(client, client.Do("GET", "/api/v1/auth/session", nil))
	keep(client, client.Do("GET", "/api/v1/auth/sessions", nil))
	keep(client, client.Do("POST", "/api/v1/auth/reauth", map[string]string{"password": coretest.Password}))
	enroll := keep(client, client.Do("POST", "/api/v1/auth/mfa/enroll", nil))
	var enrolled struct {
		Secret string `json:"secret"`
	}
	enroll.JSON(t, &enrolled)
	secret := decodeSecret(t, enrolled.Secret)
	keep(client, client.Do("POST", "/api/v1/auth/mfa/activate", map[string]string{"code": totp(secret, clock)}))
	keep(client, client.Do("POST", "/api/v1/auth/password/change", map[string]string{"new_password": freshPassword}))
	keep(client, client.Do("POST", "/api/v1/auth/sessions/revoke-others", nil))
	keep(client, client.Do("POST", "/api/v1/auth/logout", nil))
	clock.Advance(time.Minute)
	pending := visitor(t, h)
	keep(pending, enter(pending, email, freshPassword))
	keep(pending, pending.Do("GET", "/api/v1/auth/session", nil))
	keep(pending, pending.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": totp(secret, clock)}))
	keep(guest, forgot(guest, email))
	resetToken := mailToken(t, app, email, "reset")
	keep(guest, guest.Do("POST", "/api/v1/auth/password/reset", map[string]string{"token": resetToken, "password": coretest.Password}))
	var hash string
	var user string
	last := visitor(t, h)
	keep(last, enter(last, email, coretest.Password))
	err := app.System(ctx, func(tx pgx.Tx) error {
		var state string
		var mfa bool
		return tx.QueryRow(ctx, "SELECT id::text, password_hash, status, mfa_enabled FROM waf.user_for_login($1)", email).Scan(&user, &hash, &state, &mfa)
	})
	if err != nil || !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("could not read password hash: %v", err)
	}
	if len(cookies) < 3 || len(bodies) < 20 {
		t.Fatalf("flow did not produce the expected number of responses: %d cookies, %d bodies", len(cookies), len(bodies))
	}
	secrets := append([]string{hash, "argon2", coretest.Password, freshPassword, wrongPassword, verifyToken, resetToken}, cookies...)
	for _, body := range bodies {
		mustNotContain(t, "response", body, secrets...)
	}
	inbox := letters(t, app, email)
	if count(inbox, "verify") != 3 || count(inbox, "account_exists") != 1 || count(inbox, "reset") != 1 {
		t.Fatalf("mailbox: %+v", inbox)
	}
	for _, item := range inbox {
		mustNotContain(t, "subject line", []byte(item.Subject), append(secrets, "token", "vfy_", "rst_", "ses_", "csrf_", "http")...)
		mustNotContain(t, "message body", []byte(item.Body), append([]string{hash, "argon2", coretest.Password, freshPassword}, cookies...)...)
	}
}

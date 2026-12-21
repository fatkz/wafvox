package account

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func TestSignupVerifyLoginSessionLogout(t *testing.T) {
	app, _ := coretest.New(t)
	h := serve(app)
	email := coretest.Email("signup")
	organization := "Call Metrics " + coretest.Unique("k")
	guest := visitor(t, h)
	got := guest.Do("POST", "/api/v1/auth/signup", signupForm("  "+strings.ToUpper(email)+" ", organization))
	if got.Status != http.StatusAccepted || shape(t, got) != `202 {"status":"verification_sent"}` {
		t.Fatalf("sign-up response: %d %s", got.Status, got.Body)
	}
	if early, res := signIn(t, h, email, coretest.Password); res.Status != http.StatusUnauthorized || res.Code() != "CREDENTIALS_INVALID" || early.Cookie != "" {
		t.Fatalf("unverified account signed in: %d %s", res.Status, res.Body)
	}
	inbox := letters(t, app, email)
	if len(inbox) != 1 || inbox[0].Kind != "verify" || !strings.Contains(inbox[0].Body, coretest.PublicURL+"/verify-email?token=") {
		t.Fatalf("verification message is not in the expected form: %+v", inbox)
	}
	token := mailToken(t, app, email, "verify")
	if strings.Contains(inbox[0].Subject, token) {
		t.Fatalf("subject line contains the token: %q", inbox[0].Subject)
	}
	unknown := confirm(guest, "vfy_"+strings.Repeat("A", 43), coretest.Password)
	if unknown.Status != http.StatusBadRequest || unknown.Code() != "TOKEN_INVALID" {
		t.Fatalf("unknown token: %d %s", unknown.Status, unknown.Body)
	}
	if got := confirm(guest, token, coretest.Password); got.Status != http.StatusOK {
		t.Fatalf("verification: %d %s", got.Status, got.Body)
	}
	used := confirm(guest, token, coretest.Password)
	if used.Status != http.StatusBadRequest || shape(t, used) != shape(t, unknown) {
		t.Fatalf("used token returned a different response: %s / %s", used.Body, unknown.Body)
	}
	client, res := signIn(t, h, email, coretest.Password)
	var entered struct {
		CSRF string `json:"csrf_token"`
		MFA  *bool  `json:"mfa_required"`
	}
	res.JSON(t, &entered)
	if res.Status != http.StatusOK || entered.CSRF == "" || entered.MFA == nil || *entered.MFA || client.Cookie == "" {
		t.Fatalf("sign-in: %d %s", res.Status, res.Body)
	}
	me := whoami(t, client)
	if me.User.Email != email || me.User.Name != "Trial User" || me.User.MFAEnabled || !core.UUID.MatchString(me.User.ID) || !core.UUID.MatchString(me.Session.ID) || me.StaffRole != nil {
		t.Fatalf("session info: %+v", me)
	}
	if _, err := time.Parse(time.RFC3339, me.Session.ExpiresAt); err != nil || me.Session.ReauthAt == nil {
		t.Fatalf("session times: %+v", me.Session)
	}
	if len(me.Memberships) != 1 || me.Memberships[0].Role != "owner" || me.Memberships[0].Name != organization || !strings.HasPrefix(me.Memberships[0].Slug, "call-metrics-k-") || !slugPattern.MatchString(me.Memberships[0].Slug) {
		t.Fatalf("memberships: %+v", me.Memberships)
	}
	cookie := client.Cookie
	if got := client.Do("POST", "/api/v1/auth/logout", nil); got.Status != http.StatusNoContent || client.Cookie != "" {
		t.Fatalf("sign-out: %d %s", got.Status, got.Body)
	}
	if got := withCookie(t, h, cookie); got.Status != http.StatusUnauthorized || got.Code() != "SESSION_REQUIRED" {
		t.Fatalf("session is valid after sign-out: %d %s", got.Status, got.Body)
	}
}

func TestVerifyTokenExpiresAfterOneDay(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	email := coretest.Email("delayed")
	guest := visitor(t, h)
	if got := guest.Do("POST", "/api/v1/auth/signup", signupForm(email, "Delayed "+coretest.Unique("k"))); got.Status != http.StatusAccepted {
		t.Fatalf("sign-up: %d %s", got.Status, got.Body)
	}
	token := mailToken(t, app, email, "verify")
	clock.Advance(24*time.Hour + time.Second)
	if got := confirm(guest, token, coretest.Password); got.Status != http.StatusBadRequest || got.Code() != "TOKEN_INVALID" {
		t.Fatalf("expired token was accepted: %d %s", got.Status, got.Body)
	}
	if _, res := signIn(t, h, email, coretest.Password); res.Status != http.StatusUnauthorized {
		t.Fatalf("unverified account signed in: %d", res.Status)
	}
}

func TestSignupValidation(t *testing.T) {
	app, _ := coretest.New(t)
	h := serve(app)
	valid := func() map[string]any {
		return map[string]any{"email": coretest.Email("invalid"), "name": "Trial", "password": coretest.Password, "organization_name": "Trial " + coretest.Unique("k")}
	}
	cases := []struct {
		name  string
		field string
		value any
		code  string
	}{
		{"e-mail format", "email", "not-an-address", "EMAIL_INVALID"},
		{"e-mail domain", "email", "person@singlelabel", "EMAIL_INVALID"},
		{"e-mail with spaces", "email", "per son@example.com", "EMAIL_INVALID"},
		{"missing e-mail", "email", nil, "EMAIL_INVALID"},
		{"empty name", "name", "   ", "NAME_INVALID"},
		{"long name", "name", strings.Repeat("a", 121), "NAME_INVALID"},
		{"name with control character", "name", "a\u0000b", "NAME_INVALID"},
		{"empty organization", "organization_name", "", "ORGANIZATION_NAME_INVALID"},
		{"long organization", "organization_name", strings.Repeat("k", 121), "ORGANIZATION_NAME_INVALID"},
		{"short password", "password", "short", "PASSWORD_WEAK"},
		{"password repeat", "password", strings.Repeat("a", 20), "PASSWORD_WEAK"},
		{"unknown field", "role", "owner", "JSON_INVALID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			form := valid()
			if tc.value == nil {
				delete(form, tc.field)
			} else {
				form[tc.field] = tc.value
			}
			got := visitor(t, h).Do("POST", "/api/v1/auth/signup", form)
			if got.Status != http.StatusBadRequest || got.Code() != tc.code {
				t.Fatalf("expected 400 %s, got %d %s", tc.code, got.Status, got.Body)
			}
			if email, ok := form["email"].(string); ok && len(letters(t, app, email)) != 0 {
				t.Fatalf("invalid sign-up produced a message")
			}
		})
	}
}

func TestSlugDerivation(t *testing.T) {
	type sample struct {
		name string
		want string
	}
	var folded []struct {
		Name string `json:"name"`
		Want string `json:"want"`
	}
	raw, err := os.ReadFile("testdata/unicode_samples.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &folded); err != nil || len(folded) != 2 {
		t.Fatal(err, len(folded))
	}
	cases := []sample{
		{folded[0].Name, folded[0].Want},
		{folded[1].Name, folded[1].Want},
		{"  Acme   Corp!! ", "acme-corp"},
		{"x--y__z", "x-y-z"},
		{"a", "a"},
		{"日本", ""},
		{strings.Repeat("a", 50), strings.Repeat("a", 40)},
		{strings.Repeat("b", 39) + " cd", strings.Repeat("b", 39)},
	}
	for _, tc := range cases {
		if got := slugify(tc.name); got != tc.want {
			t.Errorf("slug for %q is %q, expected %q", tc.name, got, tc.want)
		}
	}
	for _, base := range []string{"", "a", "acme-corp", strings.Repeat("a", 40), strings.Repeat("b", 32) + "-cdefghi"} {
		got := suffixed(base)
		if !slugPattern.MatchString(got) || len(got) > 40 || strings.Contains(got, "--") {
			t.Errorf("suffixed slug for %q is invalid: %q", base, got)
		}
		if base != "" && !strings.HasPrefix(got, base[:min(len(base), 5)]) {
			t.Errorf("suffixed slug for %q did not keep the stem: %q", base, got)
		}
		if again := suffixed(base); again == got {
			t.Errorf("random suffix was repeated: %q", got)
		}
	}
}

func TestSignupSlugCollisionGetsSuffix(t *testing.T) {
	app, _ := coretest.New(t)
	h := serve(app)
	organization := "Same Name " + coretest.Unique("k")
	slugs := make([]string, 2)
	for i := range slugs {
		email := coretest.Email("collision")
		registered(t, app, h, email, organization)
		client, res := signIn(t, h, email, coretest.Password)
		if res.Status != http.StatusOK {
			t.Fatalf("sign-in: %d %s", res.Status, res.Body)
		}
		me := whoami(t, client)
		if len(me.Memberships) != 1 || !slugPattern.MatchString(me.Memberships[0].Slug) {
			t.Fatalf("membership: %+v", me.Memberships)
		}
		slugs[i] = me.Memberships[0].Slug
	}
	if !strings.HasPrefix(slugs[0], "same-name-k-") || slugs[0] == slugs[1] || !strings.HasPrefix(slugs[1], slugs[0][:20]) {
		t.Fatalf("colliding slugs: %q %q", slugs[0], slugs[1])
	}
	odd := coretest.Email("short")
	registered(t, app, h, odd, "日本")
	client, _ := signIn(t, h, odd, coretest.Password)
	if me := whoami(t, client); len(me.Memberships) != 1 || !slugPattern.MatchString(me.Memberships[0].Slug) || me.Memberships[0].Name != "日本" {
		t.Fatalf("membership for a name that cannot be folded: %+v", me.Memberships)
	}
}

func TestSignupRateLimitByAddress(t *testing.T) {
	app, _ := coretest.New(t)
	h := serve(app)
	guest := visitor(t, h)
	for i := range 10 {
		if got := guest.Do("POST", "/api/v1/auth/signup", signupForm("invalid", "Trial")); got.Status != http.StatusBadRequest {
			t.Fatalf("attempt %d: %d %s", i+1, got.Status, got.Body)
		}
	}
	email := coretest.Email("limit")
	got := guest.Do("POST", "/api/v1/auth/signup", signupForm(email, "Limit "+coretest.Unique("k")))
	if got.Status != http.StatusTooManyRequests || got.Code() != "TOO_MANY_ATTEMPTS" || got.Header.Get("Retry-After") == "" {
		t.Fatalf("eleventh sign-up: %d %s", got.Status, got.Body)
	}
	if len(letters(t, app, email)) != 0 {
		t.Fatalf("limited sign-up produced a message")
	}
	if got := visitor(t, h).Do("POST", "/api/v1/auth/signup", signupForm(email, "Limit "+coretest.Unique("k"))); got.Status != http.StatusAccepted {
		t.Fatalf("sign-up from another address: %d %s", got.Status, got.Body)
	}
}

func TestEnumerationResistance(t *testing.T) {
	app, _ := coretest.New(t)
	h := serve(app)
	ctx := context.Background()
	tenant := coretest.NewTenant(t, app)
	disabled := coretest.NewTenant(t, app)
	err := app.AsUser(ctx, disabled.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE waf.users SET status = 'disabled' WHERE id = $1", disabled.UserID)
		return err
	})
	if err != nil {
		t.Fatalf("could not disable account: %v", err)
	}
	pending, absent := coretest.Email("pending"), coretest.Email("missing")
	guest := visitor(t, h)
	created := guest.Do("POST", "/api/v1/auth/signup", signupForm(pending, "Pending "+coretest.Unique("k")))
	form := signupForm(tenant.Email, "Copy "+coretest.Unique("k"))
	form["password"] = freshPassword
	duplicate := guest.Do("POST", "/api/v1/auth/signup", form)
	if created.Status != http.StatusAccepted || shape(t, created) != shape(t, duplicate) {
		t.Fatalf("existing address returned a different response: %s / %s", created.Body, duplicate.Body)
	}
	inbox := letters(t, app, tenant.Email)
	if len(inbox) != 1 || inbox[0].Kind != "account_exists" || tokenPattern.MatchString(inbox[0].Body) {
		t.Fatalf("message sent to an existing address: %+v", inbox)
	}
	if _, res := signIn(t, h, tenant.Email, freshPassword); res.Status != http.StatusUnauthorized {
		t.Fatalf("duplicate sign-up changed the password: %d", res.Status)
	}
	owner, res := signIn(t, h, tenant.Email, coretest.Password)
	if res.Status != http.StatusOK {
		t.Fatalf("real owner could not sign in: %d %s", res.Status, res.Body)
	}
	if me := whoami(t, owner); len(me.Memberships) != 1 || me.Memberships[0].OrganizationID != tenant.OrgID {
		t.Fatalf("duplicate sign-up created an organization: %+v", me.Memberships)
	}

	known := guest.Do("POST", "/api/v1/auth/password/forgot", map[string]string{"email": tenant.Email})
	missing := guest.Do("POST", "/api/v1/auth/password/forgot", map[string]string{"email": absent})
	waiting := guest.Do("POST", "/api/v1/auth/password/forgot", map[string]string{"email": pending})
	malformed := guest.Do("POST", "/api/v1/auth/password/forgot", map[string]string{"email": "not-an-address"})
	if known.Status != http.StatusAccepted || shape(t, known) != shape(t, missing) || shape(t, known) != shape(t, waiting) || shape(t, known) != shape(t, malformed) {
		t.Fatalf("password reset request reveals the account: %s / %s / %s / %s", known.Body, missing.Body, waiting.Body, malformed.Body)
	}
	if count(letters(t, app, tenant.Email), "reset") != 1 || len(letters(t, app, absent)) != 0 || count(letters(t, app, pending), "reset") != 0 {
		t.Fatalf("reset messages did not go to the expected addresses")
	}

	attempts := map[string][2]string{
		"unknown address":    {absent, coretest.Password},
		"wrong password":     {tenant.Email, wrongPassword},
		"unverified account": {pending, coretest.Password},
		"disabled account":   {disabled.Email, coretest.Password},
		"malformed address":  {coretest.Unique("not-an-address"), coretest.Password},
	}
	want := ""
	for name, attempt := range attempts {
		client, res := signIn(t, h, attempt[0], attempt[1])
		if res.Status != http.StatusUnauthorized || res.Code() != "CREDENTIALS_INVALID" || client.Cookie != "" {
			t.Fatalf("%s: %d %s", name, res.Status, res.Body)
		}
		if want == "" {
			want = shape(t, res)
		}
		if got := shape(t, res); got != want {
			t.Fatalf("%s returned a different response: %s / %s", name, got, want)
		}
	}
}

func setupForm(token, email string) map[string]string {
	form := signupForm(email, "First Organization "+coretest.Unique("k"))
	form["setup_token"] = token
	return form
}

type setupProbe struct {
	calls  int
	tokens []string
	valid  bool
	err    error
}

func (p *setupProbe) verify(_ context.Context, token string) (bool, error) {
	p.calls++
	p.tokens = append(p.tokens, token)
	return p.valid, p.err
}

func scopedSetup(app *core.App, email string, verify func(context.Context, string) (bool, error)) http.Handler {
	s := newService(app, verify)
	s.bootstrap = func(ctx context.Context, tx pgx.Tx) (bool, error) {
		var id, hash, state string
		var mfa bool
		err := tx.QueryRow(ctx, "SELECT id::text, password_hash, status, mfa_enabled FROM waf.user_for_login($1)", email).Scan(&id, &hash, &state, &mfa)
		if errors.Is(err, pgx.ErrNoRows) {
			return true, nil
		}
		return false, err
	}
	mux := http.NewServeMux()
	s.routes(mux)
	return mux
}

func TestSetupClosedWhenUsersExist(t *testing.T) {
	app, _ := coretest.New(t)
	coretest.NewTenant(t, app)
	ctx := context.Background()
	needed := true
	if err := app.System(ctx, func(tx pgx.Tx) error { return tx.QueryRow(ctx, "SELECT waf.bootstrap_needed()").Scan(&needed) }); err != nil || needed {
		t.Fatalf("initial setup appears required although a user exists: %v %v", needed, err)
	}
	probe := &setupProbe{valid: true}
	mux := http.NewServeMux()
	Register(mux, app, probe.verify)
	email := coretest.Email("late")
	secret := coretest.Unique("setup")
	for name, body := range map[string]any{"valid request": setupForm(secret, email), "malformed body": `{"email":`} {
		got := visitor(t, mux).Do("POST", "/api/v1/setup", body)
		if got.Status != http.StatusNotFound {
			t.Fatalf("closed setup (%s): %d %s", name, got.Status, got.Body)
		}
		mustNotContain(t, "setup response", got.Body, secret)
	}
	if probe.calls != 0 {
		t.Fatalf("closed setup consumed the one-time code: %d calls", probe.calls)
	}
	if _, res := signIn(t, mux, email, coretest.Password); res.Status != http.StatusUnauthorized {
		t.Fatalf("closed setup created an account: %d", res.Status)
	}
}

func TestSetupDisabledWithoutVerifier(t *testing.T) {
	app, _ := coretest.New(t)
	email := coretest.Email("closed")
	h := scopedSetup(app, email, nil)
	if got := visitor(t, h).Do("POST", "/api/v1/setup", setupForm("any", email)); got.Status != http.StatusNotFound {
		t.Fatalf("setup is open without a verifier: %d %s", got.Status, got.Body)
	}
	if _, res := signIn(t, h, email, coretest.Password); res.Status != http.StatusUnauthorized {
		t.Fatalf("closed setup created an account: %d", res.Status)
	}
}

func TestSetupConsumesCodeOnlyAfterValidation(t *testing.T) {
	app, _ := coretest.New(t)
	secret := coretest.Unique("setup")
	email := coretest.Email("founder")
	probe := &setupProbe{}
	h := scopedSetup(app, email, probe.verify)
	guest := visitor(t, h)
	invalid := []struct {
		name  string
		field string
		value any
		code  string
	}{
		{"e-mail format", "email", "not-an-address", "EMAIL_INVALID"},
		{"empty name", "name", " ", "NAME_INVALID"},
		{"missing organization", "organization_name", nil, "ORGANIZATION_NAME_INVALID"},
		{"weak password", "password", "short", "PASSWORD_WEAK"},
		{"unknown field", "role", "owner", "JSON_INVALID"},
	}
	for _, tc := range invalid {
		form := map[string]any{}
		for key, value := range setupForm(secret, email) {
			form[key] = value
		}
		if tc.value == nil {
			delete(form, tc.field)
		} else {
			form[tc.field] = tc.value
		}
		if got := guest.Do("POST", "/api/v1/setup", form); got.Status != http.StatusBadRequest || got.Code() != tc.code {
			t.Fatalf("%s: expected 400 %s, got %d %s", tc.name, tc.code, got.Status, got.Body)
		}
	}
	if probe.calls != 0 {
		t.Fatalf("invalid request consumed the one-time code: %d calls", probe.calls)
	}
	for _, token := range []string{"", strings.Repeat("a", 2000)} {
		if got := guest.Do("POST", "/api/v1/setup", setupForm(token, email)); got.Status != http.StatusForbidden || got.Code() != "SETUP_TOKEN_INVALID" {
			t.Fatalf("malformed code: %d %s", got.Status, got.Body)
		}
	}
	if probe.calls != 0 {
		t.Fatalf("malformed code was passed to the verifier: %d calls", probe.calls)
	}
	got := guest.Do("POST", "/api/v1/setup", setupForm("wrong", email))
	if got.Status != http.StatusForbidden || got.Code() != "SETUP_TOKEN_INVALID" || probe.calls != 1 || probe.tokens[0] != "wrong" {
		t.Fatalf("wrong code: %d %s (%d calls)", got.Status, got.Body, probe.calls)
	}
	probe.err = errors.New("store closed")
	got = guest.Do("POST", "/api/v1/setup", setupForm(secret, email))
	if got.Status != http.StatusServiceUnavailable || got.Code() != "STORE_UNAVAILABLE" || probe.calls != 2 {
		t.Fatalf("verifier error: %d %s (%d calls)", got.Status, got.Body, probe.calls)
	}
	mustNotContain(t, "setup response", got.Body, secret, "store closed")
	if _, res := signIn(t, h, email, coretest.Password); res.Status != http.StatusUnauthorized {
		t.Fatalf("rejected setup created an account: %d", res.Status)
	}
	probe.err, probe.valid = nil, true
	got = guest.Do("POST", "/api/v1/setup", setupForm(secret, "  "+strings.ToUpper(email)))
	if got.Status != http.StatusCreated || probe.calls != 3 || probe.tokens[2] != secret {
		t.Fatalf("setup: %d %s (%d calls)", got.Status, got.Body, probe.calls)
	}
	mustNotContain(t, "setup response", got.Body, secret, coretest.Password, "argon2")
	admin, res := signIn(t, h, email, coretest.Password)
	if res.Status != http.StatusOK {
		t.Fatalf("first administrator could not sign in: %d %s", res.Status, res.Body)
	}
	if me := whoami(t, admin); len(me.Memberships) != 1 || me.Memberships[0].Role != "owner" || !strings.HasPrefix(me.Memberships[0].Slug, "first-organization-k-") {
		t.Fatalf("first administrator membership: %+v", me.Memberships)
	}
	if pendingUser(t, app, email) || len(letters(t, app, email)) != 0 {
		t.Fatalf("first administrator is awaiting verification or received a message")
	}
	for _, token := range []string{secret, "wrong"} {
		if again := visitor(t, h).Do("POST", "/api/v1/setup", setupForm(token, coretest.Email("second"))); again.Status != http.StatusNotFound {
			t.Fatalf("setup is open after the first user: %d %s", again.Status, again.Body)
		}
	}
	if probe.calls != 3 {
		t.Fatalf("closed setup called the verifier: %d calls", probe.calls)
	}
}

func setupNeeded(t testing.TB, h http.Handler) bool {
	t.Helper()
	got := visitor(t, h).Do("GET", "/api/v1/setup", nil)
	if got.Status != http.StatusOK || got.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("setup status: %d %s %q", got.Status, got.Body, got.Header.Get("Cache-Control"))
	}
	var body struct {
		Needed *bool `json:"needed"`
	}
	got.JSON(t, &body)
	if body.Needed == nil {
		t.Fatalf("setup status has no needed field: %s", got.Body)
	}
	return *body.Needed
}

func TestSetupStatusFollowsTheBootstrapCondition(t *testing.T) {
	app, _ := coretest.New(t)
	email := coretest.Email("status")
	if setupNeeded(t, scopedSetup(app, email, nil)) {
		t.Fatalf("setup is reported as needed although it is disabled")
	}
	probe := &setupProbe{valid: true}
	h := scopedSetup(app, email, probe.verify)
	if !setupNeeded(t, h) {
		t.Fatalf("setup is not reported as needed before the first administrator exists")
	}
	if probe.calls != 0 {
		t.Fatalf("the status check consumed the one-time code: %d calls", probe.calls)
	}
	if got := visitor(t, h).Do("POST", "/api/v1/setup", setupForm(coretest.Unique("setup"), email)); got.Status != http.StatusCreated {
		t.Fatalf("setup: %d %s", got.Status, got.Body)
	}
	if setupNeeded(t, h) {
		t.Fatalf("setup is still reported as needed after the first administrator was created")
	}
	mux := http.NewServeMux()
	Register(mux, app, probe.verify)
	coretest.NewTenant(t, app)
	if setupNeeded(t, mux) {
		t.Fatalf("setup is reported as needed although users exist")
	}
}

func TestSetupStatusTellsADemoInstallationFromARealOne(t *testing.T) {
	read := func(app *core.App) *bool {
		got := visitor(t, scopedSetup(app, coretest.Email("kind"), nil)).Do("GET", "/api/v1/setup", nil)
		if got.Status != http.StatusOK {
			t.Fatalf("setup status: %d %s", got.Status, got.Body)
		}
		var body struct {
			Demo *bool `json:"demo"`
		}
		got.JSON(t, &body)
		return body.Demo
	}
	demo, _ := coretest.New(t)
	if got := read(demo); got == nil || !*got {
		t.Fatalf("an installation that runs with the demo setting does not say so in the setup status: %v", got)
	}
	plain, _ := coretest.New(t)
	plain.Config.Demo = false
	if got := read(plain); got == nil || *got {
		t.Fatalf("an installation without the demo setting must report demo false so that the panel leads to the first-run steps: %v", got)
	}
}

func TestSetupOpensASession(t *testing.T) {
	app, _ := coretest.New(t)
	email := coretest.Email("opener")
	probe := &setupProbe{valid: true}
	h := scopedSetup(app, email, probe.verify)
	guest := visitor(t, h)
	got := guest.Do("POST", "/api/v1/setup", setupForm(coretest.Unique("setup"), email))
	var created struct {
		Status string `json:"status"`
		CSRF   string `json:"csrf_token"`
		MFA    *bool  `json:"mfa_required"`
	}
	got.JSON(t, &created)
	if got.Status != http.StatusCreated || created.Status != "created" || !strings.HasPrefix(created.CSRF, "csrf_") || created.MFA == nil || *created.MFA || guest.Cookie == "" {
		t.Fatalf("setup did not open a session: %d %s", got.Status, got.Body)
	}
	if got.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("setup response may be cached: %q", got.Header.Get("Cache-Control"))
	}
	me := whoami(t, guest)
	if me.User.Email != email || len(me.Memberships) != 1 || me.Memberships[0].Role != "owner" || me.Session.ReauthAt == nil {
		t.Fatalf("setup session: %+v", me)
	}
	if _, err := time.Parse(time.RFC3339, me.Session.ExpiresAt); err != nil {
		t.Fatalf("setup session expiry: %+v", me.Session)
	}
	devices := guest.Do("GET", "/api/v1/auth/sessions", nil)
	var listed struct {
		Sessions []struct {
			IP      *string `json:"ip"`
			Current bool    `json:"current"`
		} `json:"sessions"`
	}
	devices.JSON(t, &listed)
	if devices.Status != http.StatusOK || len(listed.Sessions) != 1 || !listed.Sessions[0].Current || listed.Sessions[0].IP == nil || *listed.Sessions[0].IP == "" {
		t.Fatalf("setup session devices: %d %s", devices.Status, devices.Body)
	}
	forged := &coretest.Client{T: t, Handler: h, Cookie: guest.Cookie, CSRF: "csrf_forged", Remote: guest.Remote}
	if res := forged.Do("POST", "/api/v1/auth/sessions/revoke-others", nil); res.Status != http.StatusForbidden {
		t.Fatalf("setup session accepted a forged CSRF token: %d %s", res.Status, res.Body)
	}
	guest.CSRF = created.CSRF
	if res := guest.Do("POST", "/api/v1/auth/sessions/revoke-others", nil); res.Status != http.StatusOK {
		t.Fatalf("setup session could not make an authenticated change: %d %s", res.Status, res.Body)
	}
	if res := guest.Do("POST", "/api/v1/auth/logout", nil); res.Status != http.StatusNoContent || guest.Cookie != "" {
		t.Fatalf("setup session could not sign out: %d %s", res.Status, res.Body)
	}
}

func TestMailLinksUseTheLinkAddress(t *testing.T) {
	base, clock := coretest.New(t)
	const panel = "https://console.test.invalid"
	app, err := core.New(base.Pool, core.Config{PublicURL: coretest.PublicURL, LinkURL: panel + "/", Origins: []string{coretest.PanelOrigin}, Product: "wafvox", Signup: true, MFAKey: base.Config.MFAKey}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if app.Config.PublicURL != coretest.PublicURL {
		t.Fatalf("public address changed: %q", app.Config.PublicURL)
	}
	h := serve(app)
	email := coretest.Email("linked")
	if got := visitor(t, h).Do("POST", "/api/v1/auth/signup", signupForm(email, "Linked "+coretest.Unique("k"))); got.Status != http.StatusAccepted {
		t.Fatalf("sign-up: %d %s", got.Status, got.Body)
	}
	tenant := coretest.NewTenant(t, app)
	if got := forgot(visitor(t, h), tenant.Email); got.Status != http.StatusAccepted {
		t.Fatalf("reset request: %d %s", got.Status, got.Body)
	}
	for address, path := range map[string]string{email: "/verify-email?token=", tenant.Email: "/reset-password?token="} {
		inbox := letters(t, app, address)
		if len(inbox) != 1 || !strings.Contains(inbox[0].Body, panel+path) || strings.Contains(inbox[0].Body, coretest.PublicURL) {
			t.Fatalf("message link does not use the link address: %+v", inbox)
		}
	}
	for _, link := range []string{"http://console.test.invalid", "https://", "console.test.invalid"} {
		if _, err := core.New(base.Pool, core.Config{PublicURL: coretest.PublicURL, LinkURL: link, MFAKey: base.Config.MFAKey}, clock.Now); err == nil {
			t.Fatalf("link address %q was accepted", link)
		}
	}
	plain, err := core.New(base.Pool, core.Config{PublicURL: coretest.PublicURL, MFAKey: base.Config.MFAKey}, clock.Now)
	if err != nil || plain.Link("/setup", "a b") != coretest.PublicURL+"/setup?token=a+b" {
		t.Fatalf("link address does not default to the public address: %v", err)
	}
}

func TestVerificationNeedsAccountPassword(t *testing.T) {
	app, _ := coretest.New(t)
	h := serve(app)
	email := coretest.Email("passworded")
	guest := visitor(t, h)
	if got := guest.Do("POST", "/api/v1/auth/signup", signupForm(email, "Passworded "+coretest.Unique("k"))); got.Status != http.StatusAccepted {
		t.Fatalf("sign-up: %d %s", got.Status, got.Body)
	}
	token := mailToken(t, app, email, "verify")
	unknown := confirm(guest, "vfy_"+strings.Repeat("B", 43), coretest.Password)
	wrong := confirm(guest, token, wrongPassword)
	if wrong.Status != http.StatusBadRequest || wrong.Code() != "TOKEN_INVALID" || shape(t, wrong) != shape(t, unknown) {
		t.Fatalf("verification with a wrong password: %s / %s", wrong.Body, unknown.Body)
	}
	for name, body := range map[string]map[string]string{"no password": {"token": token}, "empty password": {"token": token, "password": ""}, "no token": {"password": coretest.Password}} {
		if got := guest.Do("POST", "/api/v1/auth/verify-email", body); got.Status != http.StatusBadRequest || got.Code() != "VALIDATION_FAILED" {
			t.Fatalf("%s: %d %s", name, got.Status, got.Body)
		}
	}
	if !pendingUser(t, app, email) {
		t.Fatalf("wrong password activated the account")
	}
	if _, res := signIn(t, h, email, coretest.Password); res.Status != http.StatusUnauthorized {
		t.Fatalf("unverified account signed in: %d", res.Status)
	}
	if got := confirm(guest, token, coretest.Password); got.Status != http.StatusOK {
		t.Fatalf("wrong attempts consumed the token: %d %s", got.Status, got.Body)
	}
	if pendingUser(t, app, email) {
		t.Fatalf("correct password did not activate the account")
	}
	if _, res := signIn(t, h, email, coretest.Password); res.Status != http.StatusOK {
		t.Fatalf("verified account could not sign in: %d %s", res.Status, res.Body)
	}
}

func TestPreHijackedAddressStaysPending(t *testing.T) {
	app, _ := coretest.New(t)
	h := serve(app)
	victim := coretest.Email("victim")
	attackerPassword, victimPassword := freshPassword, coretest.Password
	attacker := visitor(t, h)
	form := signupForm(victim, "Attacker "+coretest.Unique("k"))
	form["password"] = attackerPassword
	first := attacker.Do("POST", "/api/v1/auth/signup", form)
	if first.Status != http.StatusAccepted {
		t.Fatalf("attacker sign-up: %d %s", first.Status, first.Body)
	}
	owner := visitor(t, h)
	planted := mailToken(t, app, victim, "verify")
	for name, password := range map[string]string{"the victim's password": victimPassword, "random password": wrongPassword} {
		if got := confirm(owner, planted, password); got.Status != http.StatusBadRequest || got.Code() != "TOKEN_INVALID" {
			t.Fatalf("verification without knowing the password (%s): %d %s", name, got.Status, got.Body)
		}
	}
	if !pendingUser(t, app, victim) {
		t.Fatalf("the victim's click activated the account")
	}
	if _, res := signIn(t, h, victim, attackerPassword); res.Status != http.StatusUnauthorized || res.Code() != "CREDENTIALS_INVALID" {
		t.Fatalf("attacker signed in: %d %s", res.Status, res.Body)
	}

	own := owner.Do("POST", "/api/v1/auth/signup", signupForm(victim, "Victim "+coretest.Unique("k")))
	if own.Status != http.StatusAccepted || shape(t, own) != shape(t, first) {
		t.Fatalf("sign-up for a pending address returned a different response: %s / %s", own.Body, first.Body)
	}
	inbox := letters(t, app, victim)
	if count(inbox, "verify") != 2 || count(inbox, "account_exists") != 0 {
		t.Fatalf("sign-up for a pending address did not produce a new verification message: %+v", inbox)
	}
	latest := mailToken(t, app, victim, "verify")
	if latest == planted {
		t.Fatalf("new message carries the old token")
	}
	if got := confirm(owner, latest, victimPassword); got.Status != http.StatusBadRequest || got.Code() != "TOKEN_INVALID" {
		t.Fatalf("sign-up for a pending address changed the password: %d %s", got.Status, got.Body)
	}
	if got := confirm(attacker, planted, attackerPassword); got.Status != http.StatusBadRequest {
		t.Fatalf("superseded token is valid: %d %s", got.Status, got.Body)
	}
	if !pendingUser(t, app, victim) {
		t.Fatalf("account was activated unexpectedly")
	}
	for _, password := range []string{attackerPassword, victimPassword} {
		if _, res := signIn(t, h, victim, password); res.Status != http.StatusUnauthorized {
			t.Fatalf("pending account signed in: %d", res.Status)
		}
	}
	if got := confirm(attacker, latest, attackerPassword); got.Status != http.StatusOK {
		t.Fatalf("original password and current token were rejected: %d %s", got.Status, got.Body)
	}
	if _, res := signIn(t, h, victim, victimPassword); res.Status != http.StatusUnauthorized {
		t.Fatalf("password from the second sign-up took effect: %d", res.Status)
	}
	holder, res := signIn(t, h, victim, attackerPassword)
	if res.Status != http.StatusOK {
		t.Fatalf("sign-in with the original password: %d %s", res.Status, res.Body)
	}
	if me := whoami(t, holder); len(me.Memberships) != 1 || !strings.HasPrefix(me.Memberships[0].Name, "Attacker ") || me.User.Name != "Trial User" {
		t.Fatalf("sign-up for a pending address changed the account: %+v", me)
	}
}

func TestResendVerification(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	email, absent := coretest.Email("again"), coretest.Email("missing")
	active := coretest.NewTenant(t, app)
	guest := visitor(t, h)
	if got := guest.Do("POST", "/api/v1/auth/signup", signupForm(email, "Again "+coretest.Unique("k"))); got.Status != http.StatusAccepted {
		t.Fatalf("sign-up: %d %s", got.Status, got.Body)
	}
	stale := mailToken(t, app, email, "verify")
	clock.Advance(25 * time.Hour)
	if got := confirm(guest, stale, coretest.Password); got.Status != http.StatusBadRequest || got.Code() != "TOKEN_INVALID" {
		t.Fatalf("expired token: %d %s", got.Status, got.Body)
	}
	sent := resend(guest, "  "+strings.ToUpper(email))
	if sent.Status != http.StatusAccepted || shape(t, sent) != `202 {"status":"verification_sent"}` {
		t.Fatalf("resend: %d %s", sent.Status, sent.Body)
	}
	for name, address := range map[string]string{"unknown address": absent, "active account": active.Email, "malformed address": "not-an-address"} {
		if got := resend(guest, address); shape(t, got) != shape(t, sent) {
			t.Fatalf("%s returned a different response: %s / %s", name, got.Body, sent.Body)
		}
	}
	if len(letters(t, app, absent)) != 0 || len(letters(t, app, active.Email)) != 0 || pendingUser(t, app, absent) {
		t.Fatalf("resend produced a message for an unknown or active address")
	}
	if _, res := signIn(t, h, active.Email, coretest.Password); res.Status != http.StatusOK {
		t.Fatalf("active account was affected: %d %s", res.Status, res.Body)
	}
	inbox := letters(t, app, email)
	if count(inbox, "verify") != 2 || !strings.Contains(inbox[0].Body, coretest.PublicURL+"/verify-email?token=") {
		t.Fatalf("resent message: %+v", inbox)
	}
	current := mailToken(t, app, email, "verify")
	if current == stale {
		t.Fatalf("resend did not produce a new token")
	}
	clock.Advance(23 * time.Hour)
	if got := confirm(guest, current, coretest.Password); got.Status != http.StatusOK {
		t.Fatalf("resent token: %d %s", got.Status, got.Body)
	}
	if _, res := signIn(t, h, email, coretest.Password); res.Status != http.StatusOK {
		t.Fatalf("verified account could not sign in: %d %s", res.Status, res.Body)
	}
	if got := resend(guest, email); shape(t, got) != shape(t, sent) || count(letters(t, app, email), "verify") != 2 {
		t.Fatalf("resent to an activated account: %d %s", got.Status, got.Body)
	}
}

func TestResendRateLimits(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	email, other := coretest.Email("frequent"), coretest.Email("other")
	for _, address := range []string{email, other} {
		if got := visitor(t, h).Do("POST", "/api/v1/auth/signup", signupForm(address, "Frequent "+coretest.Unique("k"))); got.Status != http.StatusAccepted {
			t.Fatalf("sign-up: %d %s", got.Status, got.Body)
		}
	}
	want := ""
	for i := range 5 {
		got := resend(visitor(t, h), email)
		if want == "" {
			want = shape(t, got)
		}
		if got.Status != http.StatusAccepted || shape(t, got) != want {
			t.Fatalf("request %d returned a different response: %d %s", i+1, got.Status, got.Body)
		}
	}
	if sent := count(letters(t, app, email), "verify"); sent != 4 {
		t.Fatalf("per-e-mail limit: %d messages", sent)
	}
	again := visitor(t, h).Do("POST", "/api/v1/auth/signup", signupForm(email, "Frequent "+coretest.Unique("k")))
	if again.Status != http.StatusAccepted || count(letters(t, app, email), "verify") != 4 {
		t.Fatalf("sign-up produced a new message while the limit was exceeded: %d %s", again.Status, again.Body)
	}
	usable := mailToken(t, app, email, "verify")
	clock.Advance(time.Hour + time.Second)
	resend(visitor(t, h), email)
	if sent := count(letters(t, app, email), "verify"); sent != 5 {
		t.Fatalf("no message was sent after the window elapsed: %d", sent)
	}
	if got := confirm(visitor(t, h), usable, coretest.Password); got.Status != http.StatusBadRequest {
		t.Fatalf("superseded token is valid: %d %s", got.Status, got.Body)
	}
	guest := visitor(t, h)
	for i := range 10 {
		if got := resend(guest, coretest.Email("missing")); got.Status != http.StatusAccepted {
			t.Fatalf("request %d: %d", i+1, got.Status)
		}
	}
	if got := resend(guest, other); shape(t, got) != want || count(letters(t, app, other), "verify") != 1 {
		t.Fatalf("message was sent although the address limit was exceeded: %d %s", got.Status, got.Body)
	}
}

func TestVerificationRateLimitByAddress(t *testing.T) {
	app, clock := coretest.New(t)
	h := serve(app)
	email := coretest.Email("trial")
	guest := visitor(t, h)
	if got := guest.Do("POST", "/api/v1/auth/signup", signupForm(email, "Trial "+coretest.Unique("k"))); got.Status != http.StatusAccepted {
		t.Fatalf("sign-up: %d %s", got.Status, got.Body)
	}
	token := mailToken(t, app, email, "verify")
	bucket := bucketFor("verify", guest.Remote)
	for i := range 30 {
		if allowed, err := app.Attempt(context.Background(), bucket, 15*time.Minute, 30); err != nil || !allowed {
			t.Fatalf("attempt %d could not be recorded: %v %v", i+1, allowed, err)
		}
	}
	if got := confirm(guest, token, coretest.Password); got.Status != http.StatusTooManyRequests || got.Code() != "TOO_MANY_ATTEMPTS" || !pendingUser(t, app, email) {
		t.Fatalf("address limit was not applied: %d %s", got.Status, got.Body)
	}
	clock.Advance(15*time.Minute + time.Second)
	if got := confirm(guest, token, coretest.Password); got.Status != http.StatusOK {
		t.Fatalf("verification after the window elapsed: %d %s", got.Status, got.Body)
	}
}

func TestClosedSignupLooksLikeAnUnknownRouteAndWritesNothing(t *testing.T) {
	app, _ := coretest.New(t)
	app.Config.Signup = false
	h := serve(app)
	email := coretest.Email("closed")
	form := signupForm(email, "Closed "+coretest.Unique("k"))
	foreign := visitor(t, h)
	foreign.Origin = foreignOrigin
	for name, client := range map[string]*coretest.Client{"panel": visitor(t, h), "foreign origin": foreign} {
		for _, method := range []string{"POST", "GET", "PUT"} {
			got := client.Do(method, "/api/v1/auth/signup", form)
			unknown := client.Do(method, "/api/v1/auth/no-such-route", form)
			if got.Status != http.StatusNotFound || got.Status != unknown.Status || string(got.Body) != string(unknown.Body) || got.Header.Get("Content-Type") != unknown.Header.Get("Content-Type") || got.Header.Get("Allow") != "" {
				t.Fatalf("closed sign-up (%s %s) differs from an unknown route: %d %q %s / %d %q %s", name, method, got.Status, got.Header.Get("Content-Type"), got.Body, unknown.Status, unknown.Header.Get("Content-Type"), unknown.Body)
			}
		}
	}
	if pendingUser(t, app, email) || len(letters(t, app, email)) != 0 {
		t.Fatalf("closed sign-up stored an account or a message")
	}
	if found, err := newService(app, nil).lookup(context.Background(), email); err != nil || found.found {
		t.Fatalf("closed sign-up created a user: %+v %v", found, err)
	}
	if _, res := signIn(t, h, email, coretest.Password); res.Status != http.StatusUnauthorized {
		t.Fatalf("closed sign-up created an account that signs in: %d", res.Status)
	}
	app.Config.Signup = true
	if got := visitor(t, serve(app)).Do("POST", "/api/v1/auth/signup", form); got.Status != http.StatusAccepted || shape(t, got) != `202 {"status":"verification_sent"}` {
		t.Fatalf("open sign-up: %d %s", got.Status, got.Body)
	}
	if !pendingUser(t, app, email) || len(letters(t, app, email)) != 1 {
		t.Fatalf("open sign-up did not store the pending account and its message")
	}
}

func TestSetupStatusTellsWhetherSignupIsOpen(t *testing.T) {
	read := func(app *core.App) *bool {
		got := visitor(t, scopedSetup(app, coretest.Email("open"), nil)).Do("GET", "/api/v1/setup", nil)
		if got.Status != http.StatusOK {
			t.Fatalf("setup status: %d %s", got.Status, got.Body)
		}
		var body struct {
			Signup *bool `json:"signup"`
		}
		got.JSON(t, &body)
		return body.Signup
	}
	open, _ := coretest.New(t)
	if got := read(open); got == nil || !*got {
		t.Fatalf("an installation with open sign-up must report signup true: %v", got)
	}
	closed, _ := coretest.New(t)
	closed.Config.Signup = false
	if got := read(closed); got == nil || *got {
		t.Fatalf("an installation with closed sign-up must report signup false: %v", got)
	}
}

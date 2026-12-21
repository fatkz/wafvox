package account

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

const (
	freshPassword = "brand new password 2026 red"
	wrongPassword = "wrong password 12345 blue"
	foreignOrigin = "https://evil.example.net"
)

var (
	tokenPattern = regexp.MustCompile(`token=([A-Za-z0-9_-]+)`)
	slugPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$`)
)

func serve(app *core.App) http.Handler {
	mux := http.NewServeMux()
	Register(mux, app, nil)
	return mux
}

func remote() string {
	raw := make([]byte, 8)
	rand.Read(raw)
	raw[0] = 0xfd
	return fmt.Sprintf("[%x:%x:%x:%x::1]:40000", binary.BigEndian.Uint16(raw[0:2]), binary.BigEndian.Uint16(raw[2:4]), binary.BigEndian.Uint16(raw[4:6]), binary.BigEndian.Uint16(raw[6:8]))
}

func visitor(t testing.TB, h http.Handler) *coretest.Client {
	return &coretest.Client{T: t, Handler: h, Remote: remote()}
}

func enter(client *coretest.Client, email, password string) coretest.Result {
	got := client.Do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": password})
	if got.Status == http.StatusOK {
		var body struct {
			CSRF string `json:"csrf_token"`
		}
		json.Unmarshal(got.Body, &body)
		client.CSRF = body.CSRF
	}
	return got
}

func signIn(t testing.TB, h http.Handler, email, password string) (*coretest.Client, coretest.Result) {
	t.Helper()
	client := visitor(t, h)
	return client, enter(client, email, password)
}

func withCookie(t testing.TB, h http.Handler, cookie string) coretest.Result {
	t.Helper()
	client := &coretest.Client{T: t, Handler: h, Cookie: cookie}
	return client.Do("GET", "/api/v1/auth/session", nil)
}

func shape(t testing.TB, got coretest.Result) string {
	t.Helper()
	var body map[string]any
	got.JSON(t, &body)
	delete(body, "request_id")
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%d %s", got.Status, encoded)
}

type letter struct {
	Kind    string
	Subject string
	Body    string
}

func letters(t testing.TB, app *core.App, email string) []letter {
	t.Helper()
	var out []letter
	ctx := context.Background()
	err := app.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT * FROM waf.mail_list($1, 20)", email)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var recipient string
			var created time.Time
			var item letter
			if err := rows.Scan(&id, &recipient, &item.Kind, &item.Subject, &item.Body, &created); err != nil {
				return err
			}
			out = append(out, item)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatalf("could not read mailbox: %v", err)
	}
	return out
}

func count(items []letter, kind string) int {
	total := 0
	for _, item := range items {
		if item.Kind == kind {
			total++
		}
	}
	return total
}

func mailToken(t testing.TB, app *core.App, email, kind string) string {
	t.Helper()
	for _, item := range letters(t, app, email) {
		if item.Kind != kind {
			continue
		}
		match := tokenPattern.FindStringSubmatch(item.Body)
		if match == nil {
			t.Fatalf("no link in the %s message: %q", kind, item.Body)
		}
		return match[1]
	}
	t.Fatalf("no message of type %s found: %s", kind, email)
	return ""
}

func signupForm(email, organization string) map[string]string {
	return map[string]string{"email": email, "name": "Trial User", "password": coretest.Password, "organization_name": organization}
}

func confirm(guest *coretest.Client, token, password string) coretest.Result {
	return guest.Do("POST", "/api/v1/auth/verify-email", map[string]string{"token": token, "password": password})
}

func resend(guest *coretest.Client, email string) coretest.Result {
	return guest.Do("POST", "/api/v1/auth/verify-email/resend", map[string]string{"email": email})
}

func pendingUser(t testing.TB, app *core.App, email string) bool {
	t.Helper()
	ctx := context.Background()
	var user *string
	err := app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.pending_user($1)::text", email).Scan(&user)
	})
	if err != nil {
		t.Fatalf("could not query pending account: %v", err)
	}
	return user != nil
}

func registered(t testing.TB, app *core.App, h http.Handler, email, organization string) {
	t.Helper()
	guest := visitor(t, h)
	if got := guest.Do("POST", "/api/v1/auth/signup", signupForm(email, organization)); got.Status != http.StatusAccepted {
		t.Fatalf("sign-up: %d %s", got.Status, got.Body)
	}
	if got := confirm(guest, mailToken(t, app, email, "verify"), coretest.Password); got.Status != http.StatusOK {
		t.Fatalf("verification: %d %s", got.Status, got.Body)
	}
}

type profile struct {
	User struct {
		ID         string `json:"id"`
		Email      string `json:"email"`
		Name       string `json:"name"`
		MFAEnabled bool   `json:"mfa_enabled"`
	} `json:"user"`
	Session struct {
		ID        string  `json:"id"`
		ExpiresAt string  `json:"expires_at"`
		ReauthAt  *string `json:"reauth_at"`
	} `json:"session"`
	StaffRole   *string `json:"staff_role"`
	Memberships []struct {
		OrganizationID string `json:"organization_id"`
		Slug           string `json:"slug"`
		Name           string `json:"name"`
		Role           string `json:"role"`
	} `json:"memberships"`
}

func whoami(t testing.TB, client *coretest.Client) profile {
	t.Helper()
	got := client.Do("GET", "/api/v1/auth/session", nil)
	if got.Status != http.StatusOK {
		t.Fatalf("session info: %d %s", got.Status, got.Body)
	}
	var out profile
	got.JSON(t, &out)
	return out
}

func totp(secret []byte, clock *coretest.Clock) string {
	return authn.TOTPCode(secret, authn.TOTPStepAt(clock.Now()))
}

func badCode(secret []byte, clock *coretest.Clock) string {
	step := authn.TOTPStepAt(clock.Now())
	for candidate := range 10 {
		code := fmt.Sprintf("%06d", candidate)
		if code != authn.TOTPCode(secret, step-1) && code != authn.TOTPCode(secret, step) && code != authn.TOTPCode(secret, step+1) {
			return code
		}
	}
	return "999999"
}

func enableMFA(t testing.TB, client *coretest.Client, clock *coretest.Clock) ([]byte, []string) {
	t.Helper()
	got := client.Do("POST", "/api/v1/auth/mfa/enroll", nil)
	if got.Status != http.StatusOK {
		t.Fatalf("could not start setup: %d %s", got.Status, got.Body)
	}
	var enrolled struct {
		Secret string `json:"secret"`
	}
	got.JSON(t, &enrolled)
	secret := decodeSecret(t, enrolled.Secret)
	got = client.Do("POST", "/api/v1/auth/mfa/activate", map[string]string{"code": totp(secret, clock)})
	if got.Status != http.StatusOK {
		t.Fatalf("activation: %d %s", got.Status, got.Body)
	}
	var activated struct {
		Codes []string `json:"recovery_codes"`
	}
	got.JSON(t, &activated)
	return secret, activated.Codes
}

func decodeSecret(t testing.TB, encoded string) []byte {
	t.Helper()
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(encoded)
	if err != nil || len(secret) != 20 {
		t.Fatalf("secret key is not base32: %q", encoded)
	}
	return secret
}

func bucketFor(scope, address string) string {
	req := httptest.NewRequest("POST", "/", nil)
	req.RemoteAddr = address
	return addressBucket(scope, req)
}

func mustNotContain(t testing.TB, label string, body []byte, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && bytes.Contains(body, []byte(secret)) {
			t.Fatalf("%s contains a secret value: %s", label, body)
		}
	}
}

package custom_test

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/custom"
	"wafcore/internal/waf/custom/customfake"
)

var (
	apiKeySecret = strings.Join([]string{"key", "SECRET", "41c0d2aa97"}, "-")
	hmacSecret   = strings.Join([]string{"hmac", "SECRET", "0f6e2b7719c4d5a3"}, "-")
	oauthSecret  = strings.Join([]string{"oauth", "SECRET", "93ab+/=55e1"}, "-")
)

type recorder struct {
	mu    sync.Mutex
	lines []string
}

func (r *recorder) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		var line strings.Builder
		line.WriteString(req.Host + " " + req.Method + " " + req.URL.Path + "\n")
		for name, values := range req.Header {
			line.WriteString(name + ": " + strings.Join(values, ",") + "\n")
		}
		line.Write(body)
		r.mu.Lock()
		r.lines = append(r.lines, line.String())
		r.mu.Unlock()
		req.Body = io.NopCloser(strings.NewReader(string(body)))
		next.ServeHTTP(w, req)
	})
}

func (r *recorder) text() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.lines, "\n")
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.lines)
}

func lifecycle(t *testing.T, conn waf.Connector, c *clock) waf.Member {
	t.Helper()
	m := member(c)
	status, err := conn.Add(context.Background(), m)
	if err != nil || status.Presence != waf.Present || status.Owner != waf.OwnerOurs {
		t.Fatalf("add failed: %+v %v", status, err)
	}
	m = held(m, status)
	read, err := conn.Status(context.Background(), m)
	if err != nil || read.Presence != waf.Present {
		t.Fatalf("status could not be read: %+v %v", read, err)
	}
	m.OperationID = "act_demo_000001-unban"
	gone, err := conn.Remove(context.Background(), m)
	if err != nil || gone.Presence != waf.Absent || gone.Evidence != waf.EvidenceRemoval {
		t.Fatalf("removal failed: %+v %v", gone, err)
	}
	return m
}

func TestAPIKeyHeaderEndToEnd(t *testing.T) {
	auth := func(m map[string]any) {
		m["auth"] = map[string]any{"type": "api_key_header", "header": "x-api-key", "secret_ref": "agent://secret/api-key"}
	}
	c := newClock()
	fake := customfake.New(c.Now, customfake.WithAPIKey("X-API-Key", apiKeySecret))
	s := listen(t, fake.Handler(), nil)
	tn := newTenant(t, c)
	tn.secret("api-key", apiKeySecret)
	conn, err := custom.New(config(liveTemplate(t, s.url(apiHost), auth), waf.ModeLive), tn.deps(roots(s), apiHost+":"+s.port))
	if err != nil {
		t.Fatalf("connector could not be built: %v", err)
	}
	m := lifecycle(t, conn, c)
	for _, request := range fake.Requests() {
		if request.Header.Get("X-Api-Key") != apiKeySecret || request.Header.Get("Authorization") != "" {
			t.Fatalf("key must travel only in the allowed header: %v", request.Header)
		}
	}
	tn.secret("api-key", "wrong-key")
	status, err := conn.Status(context.Background(), m)
	want(t, err, waf.Auth, "AUTH_REJECTED")
	empty(t, status)
	if leaks(err.Error(), apiKeySecret, "wrong-key") {
		t.Fatalf("error carries a secret value")
	}
}

func TestHMACEndToEndBehindAPrefixedLocalEndpoint(t *testing.T) {
	auth := func(m map[string]any) {
		m["auth"] = map[string]any{"type": "hmac", "secret_ref": "agent://secret/hmac-key", "signature_header": "X-Signature", "timestamp_header": "X-Timestamp", "key_id": "agent-1", "key_id_header": "X-Key-Id"}
		m["base_url"] = "https://waf.example.invalid"
	}
	c := newClock()
	fake := customfake.New(c.Now, customfake.WithHMAC([]byte(hmacSecret), "X-Signature", "X-Timestamp"), customfake.WithPrefix("/sim/custom"))
	s := listen(t, fake.Handler(), nil)
	tn := newTenant(t, c)
	tn.secret("hmac-key", hmacSecret)
	deps := tn.deps(roots(s), apiHost+":"+s.port)
	deps.Endpoint = s.url(apiHost) + "/sim/custom/"
	conn, err := custom.New(config(liveTemplate(t, "", auth), waf.ModeLive), deps)
	if err != nil {
		t.Fatalf("connector could not be built: %v", err)
	}
	if conn.Account() != "custom_rest:waf.example.invalid" {
		t.Fatalf("queue name must be derived from the root in the template: %s", conn.Account())
	}
	c.Advance(37 * time.Second)
	m := lifecycle(t, conn, c)
	for _, request := range fake.Requests() {
		if !strings.HasPrefix(request.Path, "/sim/custom/api/v1/restrictions") || request.Header.Get("X-Key-Id") != "agent-1" ||
			request.Header.Get("X-Timestamp") != "1797530437" || !strings.HasPrefix(request.Header.Get("X-Signature"), "v1=") || request.Header.Get("Authorization") != "" {
			t.Fatalf("unexpected signed request: %s %v", request.Path, request.Header)
		}
	}
	if leaks(seenText(fake.Requests()), hmacSecret) {
		t.Fatalf("signing key was written to the request")
	}
	steps, err := conn.Preview(waf.OpStatus, m)
	if err != nil || steps[0].URL != s.url(apiHost)+"/sim/custom/api/v1/restrictions/"+m.RemoteRef {
		t.Fatalf("preview must show the address of the real request: %+v %v", steps, err)
	}
	calls := fake.Calls()
	tn.secret("hmac-key", "another-key-0123456789")
	status, err := conn.Status(context.Background(), m)
	want(t, err, waf.Auth, "AUTH_REJECTED")
	empty(t, status)
	tn.secret("hmac-key", "short")
	status, err = conn.Status(context.Background(), m)
	want(t, err, waf.Auth, "SECRET_TOO_SHORT")
	empty(t, status)
	if fake.Calls() != calls+1 {
		t.Fatalf("no request must be sent with a short key")
	}
	tn.secret("hmac-key", hmacSecret)
	late := newClock()
	late.Advance(-time.Hour)
	stale, err := custom.New(config(liveTemplate(t, "", auth), waf.ModeLive), waf.Deps{HTTP: deps.HTTP, Secrets: tn.vault, Now: late.Now, Endpoint: deps.Endpoint})
	if err != nil {
		t.Fatalf("connector could not be built: %v", err)
	}
	status, err = stale.Status(context.Background(), m)
	want(t, err, waf.Auth, "AUTH_REJECTED")
	empty(t, status)
}

type oauthRig struct {
	clock    *clock
	fake     *customfake.Server
	api, idp *site
	apiSeen  *recorder
	idpSeen  *recorder
	tenant   *tenant
	pool     *x509.CertPool
	template []byte
}

func oauthSetup(t *testing.T) *oauthRig {
	t.Helper()
	r := &oauthRig{clock: newClock(), apiSeen: &recorder{}, idpSeen: &recorder{}}
	r.fake = customfake.New(r.clock.Now, customfake.WithOAuth("wafvox-agent", oauthSecret))
	r.api = listen(t, r.apiSeen.wrap(r.fake.Handler()), nil)
	r.idp = listen(t, r.idpSeen.wrap(r.fake.Handler()), nil)
	r.pool = roots(r.api, r.idp)
	r.tenant = newTenant(t, r.clock)
	r.tenant.secret("oauth", oauthSecret)
	r.template = liveTemplate(t, r.api.url(apiHost), func(m map[string]any) {
		m["auth"] = map[string]any{
			"type": "oauth2_client_credentials", "token_url": r.idp.url("idp.example.com") + "/oauth/token",
			"client_id": "wafvox-agent", "client_secret_ref": "agent://secret/oauth", "scope": "waf.write",
		}
		withProbe(m)
	})
	return r
}

func (r *oauthRig) connect(t *testing.T, tn *tenant) waf.Connector {
	t.Helper()
	conn, err := custom.New(config(r.template, waf.ModeLive), tn.deps(r.pool, apiHost+":"+r.api.port, "idp.example.com:"+r.idp.port))
	if err != nil {
		t.Fatalf("connector could not be built: %v", err)
	}
	return conn
}

func TestOAuthClientCredentialsEndToEnd(t *testing.T) {
	r := oauthSetup(t)
	conn := r.connect(t, r.tenant)
	m := lifecycle(t, conn, r.clock)
	if r.fake.TokenCalls() != 1 || r.idpSeen.count() != 1 {
		t.Fatalf("token must be fetched once and reused from the cache: %d", r.fake.TokenCalls())
	}
	idp, api := r.idpSeen.text(), r.apiSeen.text()
	if !strings.Contains(idp, "idp.example.com:"+r.idp.port+" POST /oauth/token") || !strings.Contains(idp, "grant_type=client_credentials") || !strings.Contains(idp, "scope=waf.write") || !strings.Contains(idp, "Authorization: Basic ") {
		t.Fatalf("unexpected token request: %s", idp)
	}
	if strings.Contains(idp, "Bearer ") || strings.Contains(idp, "/api/v1/") {
		t.Fatalf("access token or API request went to the identity provider")
	}
	if leaks(api, oauthSecret) || strings.Contains(api, "Basic ") || strings.Contains(api, "/oauth/token") || !strings.Contains(api, "Authorization: Bearer tok1_") {
		t.Fatalf("client secret went to the API address or the token is missing")
	}
	r.clock.Advance(9*time.Minute + 20*time.Second)
	if status, err := conn.Status(context.Background(), m); err != nil || status.Presence != waf.Absent || r.fake.TokenCalls() != 1 {
		t.Fatalf("unexpired token must be reused: %+v %v %d", status, err, r.fake.TokenCalls())
	}
	r.clock.Advance(15 * time.Second)
	if status, err := conn.Status(context.Background(), m); err != nil || status.Presence != waf.Absent || r.fake.TokenCalls() != 2 {
		t.Fatalf("token about to expire must be refreshed: %+v %v %d", status, err, r.fake.TokenCalls())
	}
	r.fake.ExpireTokens()
	status, err := conn.Status(context.Background(), m)
	want(t, err, waf.Auth, "AUTH_REJECTED")
	empty(t, status)
	if status, err := conn.Status(context.Background(), m); err != nil || status.Presence != waf.Absent || r.fake.TokenCalls() != 3 {
		t.Fatalf("rejected token must be dropped from the cache: %+v %v %d", status, err, r.fake.TokenCalls())
	}
}

func TestOAuthFailuresNeverLeakOrFallThrough(t *testing.T) {
	r := oauthSetup(t)
	conn := r.connect(t, r.tenant)
	m := member(r.clock)
	r.tenant.secret("oauth", "wrong-client-secret")
	status, err := conn.Add(context.Background(), m)
	want(t, err, waf.Auth, "TOKEN_REJECTED")
	empty(t, status)
	if r.apiSeen.count() != 0 || leaks(err.Error(), oauthSecret, "wrong-client-secret") {
		t.Fatalf("API call was made without a token or the error carries a secret")
	}
	r.tenant.secret("oauth", oauthSecret)
	other := listen(t, r.idpSeen.wrap(r.fake.Handler()), nil)
	r.fake.RedirectNext(other.url("idp.example.com") + "/oauth/token")
	status, err = conn.Add(context.Background(), m)
	want(t, err, waf.Rejected, "REDIRECT_REFUSED")
	empty(t, status)
	if other.hits.Load() != 0 || r.apiSeen.count() != 0 {
		t.Fatalf("token request followed a redirect")
	}
	r.fake.SetTokenType("mac")
	status, err = conn.Add(context.Background(), m)
	want(t, err, waf.Auth, "TOKEN_RESPONSE_INVALID")
	empty(t, status)
	r.fake.SetTokenType("bearer")
	if status, err := conn.Add(context.Background(), m); err != nil || status.Presence != waf.Present {
		t.Fatalf("add must succeed with a valid token: %+v %v", status, err)
	}
	r.tenant.drop("oauth")
	r.clock.Advance(time.Hour)
	fresh := member(r.clock)
	status, err = conn.Add(context.Background(), fresh)
	want(t, err, waf.Auth, "SECRET_NOT_FOUND")
	empty(t, status)

	r = oauthSetup(t)
	second := newTenant(t, r.clock)
	second.secret("oauth", oauthSecret)
	first := r.connect(t, r.tenant)
	twin := r.connect(t, second)
	if _, err := first.Test(context.Background(), scope()); err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if report, err := twin.Test(context.Background(), scope()); err != nil || !report.Authorized || r.fake.TokenCalls() != 2 {
		t.Fatalf("connections with the same id must not share the token cache: %v %d", err, r.fake.TokenCalls())
	}
	second.secret("oauth", "revoked-for-second")
	r.clock.Advance(time.Hour)
	if report, err := first.Test(context.Background(), scope()); err != nil || !report.Authorized {
		t.Fatalf("first tenant must work with its own secret: %v", err)
	}
	if _, err := twin.Test(context.Background(), scope()); waf.CodeOf(err) != "TOKEN_REJECTED" {
		t.Fatalf("second tenant must not use the first tenant's token: %v", err)
	}
}

func TestMutualTLSEndToEnd(t *testing.T) {
	c := newClock()
	identity, err := customfake.ClientIdentity(time.Now, "wafvox-agent-test")
	if err != nil {
		t.Fatalf("client identity could not be generated: %v", err)
	}
	stranger, err := customfake.ClientIdentity(time.Now, "foreign")
	if err != nil {
		t.Fatalf("client identity could not be generated: %v", err)
	}
	fake := customfake.New(c.Now, customfake.WithMTLS())
	s := listen(t, fake.Handler(), identity.Pool)
	tn := newTenant(t, c)
	tn.secret("mtls-cert", string(identity.CertPEM))
	tn.secret("mtls-key", string(identity.KeyPEM))
	template := liveTemplate(t, s.url(apiHost), func(m map[string]any) {
		m["auth"] = map[string]any{"type": "mtls", "cert_ref": "agent://secret/mtls-cert", "key_ref": "agent://secret/mtls-key"}
	})
	connect := func() waf.Connector {
		conn, err := custom.New(config(template, waf.ModeLive), tn.deps(roots(s), apiHost+":"+s.port))
		if err != nil {
			t.Fatalf("connector could not be built: %v", err)
		}
		return conn
	}
	m := lifecycle(t, connect(), c)
	for _, request := range fake.Requests() {
		if request.Header.Get("Authorization") != "" {
			t.Fatalf("mtls identity must not carry a header")
		}
	}
	if leaks(seenText(fake.Requests()), "PRIVATE KEY") {
		t.Fatalf("private key was written to the request")
	}
	steps, err := connect().Preview(waf.OpStatus, m)
	if err != nil || len(steps) != 1 || len(steps[0].Headers) != 0 {
		t.Fatalf("mtls preview must not show a credential header: %+v %v", steps, err)
	}
	if _, err := custom.New(config(template, waf.ModeLive), offline(t, c)); err == nil {
		t.Fatalf("mtls must not be set up with a client lacking egress protection")
	}
	calls := fake.Calls()
	tn.secret("mtls-cert", string(stranger.CertPEM))
	tn.secret("mtls-key", string(stranger.KeyPEM))
	status, err := connect().Status(context.Background(), m)
	want(t, err, waf.Auth, "TLS_REJECTED")
	empty(t, status)
	tn.secret("mtls-key", string(identity.KeyPEM))
	status, err = connect().Status(context.Background(), m)
	want(t, err, waf.Auth, "CLIENT_CERTIFICATE_INVALID")
	empty(t, status)
	tn.secret("mtls-cert", "not a certificate")
	status, err = connect().Status(context.Background(), m)
	want(t, err, waf.Auth, "CLIENT_CERTIFICATE_INVALID")
	empty(t, status)
	tn.drop("mtls-key")
	status, err = connect().Status(context.Background(), m)
	want(t, err, waf.Auth, "SECRET_NOT_FOUND")
	empty(t, status)
	if fake.Calls() != calls {
		t.Fatalf("request must not reach the target with an invalid client identity")
	}
	tn.secret("mtls-cert", string(identity.CertPEM))
	tn.secret("mtls-key", string(identity.KeyPEM))
	if status, err := connect().Status(context.Background(), m); err != nil || status.Presence != waf.Absent {
		t.Fatalf("rotated identity must be used on the new connection: %+v %v", status, err)
	}
}

func TestUntrustedServerCertificateIsNotATemporaryFailure(t *testing.T) {
	c := newClock()
	fake := customfake.New(c.Now, customfake.WithBearer(bearerSecret))
	s := listen(t, fake.Handler(), nil)
	tn := newTenant(t, c)
	tn.secret("custom-waf-demo", bearerSecret)
	conn, err := custom.New(config(liveTemplate(t, s.url(apiHost), nil), waf.ModeLive), tn.deps(x509.NewCertPool(), apiHost+":"+s.port))
	if err != nil {
		t.Fatalf("connector could not be built: %v", err)
	}
	status, err := conn.Add(context.Background(), member(c))
	want(t, err, waf.Rejected, "TLS_VERIFICATION_FAILED")
	empty(t, status)
	if fake.Calls() != 0 {
		t.Fatalf("request was sent to an unverified server")
	}
}

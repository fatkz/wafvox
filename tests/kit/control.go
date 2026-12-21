package kit

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"wafcore/internal/ids"
)

const PanelPassword = "correct horse battery staple 42"

type Panel struct {
	t      testing.TB
	base   string
	origin string
	client *http.Client
	CSRF   string
	Bearer string
	Email  string
	OrgID  string
	UserID string
	Extra  map[string]string
}

func (p *Panel) For(t testing.TB) *Panel {
	copied := *p
	copied.t = t
	return &copied
}

func (p *Panel) With(headers map[string]string) *Panel {
	copied := *p
	copied.Extra = headers
	return &copied
}

type Mail struct {
	ID        int64     `json:"id"`
	Recipient string    `json:"recipient"`
	Kind      string    `json:"kind"`
	Subject   string    `json:"subject"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

func NewPanel(t testing.TB) *Panel {
	t.Helper()
	jar, err := cookiejar.New(nil)
	Infra(t, err, "cookie jar")
	transport := &http.Transport{TLSClientConfig: TLS(t, "control", false), DisableKeepAlives: true}
	return &Panel{t: t, base: Env(t, "CONTROL_URL"), origin: Env(t, "CONTROL_PUBLIC_URL"), client: &http.Client{Timeout: 20 * time.Second, Jar: jar, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (p *Panel) Do(method, path string, body any) Reply {
	p.t.Helper()
	var reader io.Reader
	if body != nil {
		switch typed := body.(type) {
		case string:
			reader = strings.NewReader(typed)
		case []byte:
			reader = bytes.NewReader(typed)
		default:
			data, err := json.Marshal(body)
			Infra(p.t, err, "request body")
			reader = bytes.NewReader(data)
		}
	}
	req := Request(p.t, method, p.base+path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if p.Bearer != "" {
		req.Header.Set("Authorization", "Bearer "+p.Bearer)
	}
	if p.OrgID != "" {
		req.Header.Set("X-Waf-Organization", p.OrgID)
	}
	for name, value := range p.Extra {
		req.Header.Set(name, value)
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Origin", p.origin)
		if p.CSRF != "" {
			req.Header.Set("X-CSRF-Token", p.CSRF)
		}
	}
	reply := Do(p.t, p.client, req)
	p.observe(method, path, body, reply)
	return reply
}

func (p *Panel) Cookie() string {
	target, _ := url.Parse(p.base)
	for _, cookie := range p.client.Jar.Cookies(target) {
		if cookie.Name == "__Host-waf_admin" {
			return cookie.Value
		}
	}
	return ""
}

func (p *Panel) Forget() {
	jar, _ := cookiejar.New(nil)
	p.client.Jar = jar
	p.CSRF = ""
}

func (r Reply) Code() string {
	var body struct {
		Code string `json:"code"`
	}
	json.Unmarshal(r.Body, &body)
	return body.Code
}

func hooks(t testing.TB) *http.Client {
	t.Helper()
	return Client(TLS(t, "control", true))
}

func Mailbox(t testing.TB, recipient string) []Mail {
	t.Helper()
	reply := Do(t, hooks(t), Request(t, http.MethodGet, Env(t, "CONTROL_HOOKS_URL")+"/__test/mailbox?to="+url.QueryEscape(recipient), nil))
	if reply.Status != http.StatusOK {
		t.Fatalf("%s could not read the test mailbox: %d %s", marker, reply.Status, reply.Body)
	}
	var page struct {
		Items []Mail `json:"items"`
	}
	JSON(t, reply, &page)
	return page.Items
}

var mailToken = regexp.MustCompile(`token=([A-Za-z0-9_-]+)`)

func MailToken(t testing.TB, recipient, kind string) string {
	t.Helper()
	for _, mail := range Mailbox(t, recipient) {
		if mail.Kind != kind {
			continue
		}
		if match := mailToken.FindStringSubmatch(mail.Body); match != nil {
			return match[1]
		}
	}
	t.Fatalf("no mail of kind %s found for %s", kind, recipient)
	return ""
}

func UniqueEmail(prefix string) string {
	return prefix + "-" + strings.ToLower(ids.New("")[10:]) + "@example.com"
}

func (p *Panel) Login(email, password string) Reply {
	p.t.Helper()
	reply := p.Do(http.MethodPost, "/api/v1/auth/login", map[string]string{"email": email, "password": password})
	if reply.Status == http.StatusOK {
		var body struct {
			CSRF string `json:"csrf_token"`
		}
		JSON(p.t, reply, &body)
		p.CSRF, p.Email = body.CSRF, email
	}
	return reply
}

func SignUp(t testing.TB, organization string) *Panel {
	t.Helper()
	p := NewPanel(t)
	email := UniqueEmail("owner")
	reply := p.Do(http.MethodPost, "/api/v1/auth/signup", map[string]string{"email": email, "name": "Test Owner", "password": PanelPassword, "organization_name": organization})
	if reply.Status != http.StatusAccepted {
		t.Fatalf("signup: %d %s", reply.Status, reply.Body)
	}
	verify := p.Do(http.MethodPost, "/api/v1/auth/verify-email", map[string]string{"token": MailToken(t, email, "verify"), "password": PanelPassword})
	if verify.Status != http.StatusOK {
		t.Fatalf("email verification: %d %s", verify.Status, verify.Body)
	}
	if login := p.Login(email, PanelPassword); login.Status != http.StatusOK {
		t.Fatalf("login: %d %s", login.Status, login.Body)
	}
	p.Refresh()
	return p
}

func (p *Panel) Refresh() {
	p.t.Helper()
	reply := p.Do(http.MethodGet, "/api/v1/auth/session", nil)
	if reply.Status != http.StatusOK {
		p.t.Fatalf("session info: %d %s", reply.Status, reply.Body)
	}
	var body struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		Memberships []struct {
			OrganizationID string `json:"organization_id"`
		} `json:"memberships"`
	}
	JSON(p.t, reply, &body)
	p.UserID = body.User.ID
	if p.Email != "" {
		amend(p.Email, func(known *account) {
			for _, membership := range body.Memberships {
				if !slices.Contains(known.Orgs, membership.OrganizationID) {
					known.Orgs = append(known.Orgs, membership.OrganizationID)
				}
			}
		})
	}
	if len(body.Memberships) > 0 && p.OrgID == "" {
		p.OrgID = body.Memberships[0].OrganizationID
	}
}

func (p *Panel) Org(path string) string {
	return "/api/v1/orgs/" + p.OrgID + path
}

func AgentTLS(t testing.TB, certPEM, keyPEM []byte) *tls.Config {
	t.Helper()
	cfg := TLS(t, "control", false)
	if certPEM != nil {
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		Infra(t, err, "agent certificate")
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg
}

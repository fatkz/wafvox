package fleet_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/fleet"
	"wafcore/internal/enroll"
	"wafcore/internal/localpki"
)

const (
	demoHost = "demo.wafvox.test"
	origin   = "https://origin.internal:8443"
)

type proofs struct {
	mu        sync.Mutex
	records   map[string][]string
	lookupErr error
	status    int
	body      []byte
	fetchErr  error
	names     []string
	urls      []string
}

func (p *proofs) resolve(_ context.Context, name string) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.names = append(p.names, name)
	if p.lookupErr != nil {
		return nil, p.lookupErr
	}
	return p.records[name], nil
}

func (p *proofs) fetch(_ context.Context, target string) (int, []byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.urls = append(p.urls, target)
	if p.fetchErr != nil {
		return 0, nil, p.fetchErr
	}
	return p.status, p.body, nil
}

func (p *proofs) publish(name string, values ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.records[name] = values
	p.lookupErr = nil
}

func (p *proofs) serve(status int, body string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status, p.body, p.fetchErr = status, []byte(body), err
}

func (p *proofs) failLookup(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lookupErr = err
}

func (p *proofs) seen() ([]string, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.names...), append([]string(nil), p.urls...)
}

type harness struct {
	t       *testing.T
	app     *core.App
	clock   *coretest.Clock
	handler http.Handler
	proofs  *proofs
	ca      *localpki.Authority
	remote  string
}

func address(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 4)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("[2001:db8:%x:%x::1]:40000", uint16(raw[0])<<8|uint16(raw[1]), uint16(raw[2])<<8|uint16(raw[3]))
}

func setup(t *testing.T, adjust ...func(app *core.App, deps *fleet.Deps)) *harness {
	t.Helper()
	app, clock := coretest.New(t)
	ca, err := localpki.NewAuthority("Test Agent Authority", clock.Now())
	if err != nil {
		t.Fatalf("could not create authority: %v", err)
	}
	issuer, err := enroll.NewIssuer(ca, 0)
	if err != nil {
		t.Fatalf("could not create issuer: %v", err)
	}
	fake := &proofs{records: map[string][]string{}, status: http.StatusNotFound}
	deps := fleet.Deps{Issuer: issuer, Resolver: fake.resolve, Fetch: fake.fetch, DemoHosts: []string{demoHost}}
	for _, change := range adjust {
		change(app, &deps)
	}
	mux := http.NewServeMux()
	fleet.Register(mux, mux, app, deps)
	return &harness{t: t, app: app, clock: clock, handler: mux, proofs: fake, ca: ca, remote: address(t)}
}

type kit struct {
	h      *harness
	tenant coretest.Tenant
	client *coretest.Client
	base   string
}

func (h *harness) tenant() *kit {
	h.t.Helper()
	tenant := coretest.NewTenant(h.t, h.app)
	return &kit{h: h, tenant: tenant, client: coretest.Login(h.t, h.app, h.handler, tenant.UserID), base: "/api/v1/orgs/" + tenant.OrgID}
}

func (k *kit) member(role string) *coretest.Client {
	k.h.t.Helper()
	member := coretest.NewMember(k.h.t, k.h.app, k.tenant, role)
	return coretest.Login(k.h.t, k.h.app, k.h.handler, member.UserID)
}

func expect(t *testing.T, got coretest.Result, status int, code, what string) coretest.Result {
	t.Helper()
	if got.Status != status || code != "" && got.Code() != code {
		t.Fatalf("%s: expected %d %q, got %d %s", what, status, code, got.Status, got.Body)
	}
	return got
}

type siteView struct {
	ID               string  `json:"id"`
	EnvironmentID    string  `json:"environment_id"`
	Name             string  `json:"name"`
	Hostname         string  `json:"hostname"`
	Profile          string  `json:"profile"`
	OriginURL        string  `json:"origin_url"`
	OriginServerName string  `json:"origin_server_name"`
	Verified         bool    `json:"verified"`
	VerifiedAt       *string `json:"verified_at"`
	Verification     struct {
		Method   string `json:"method"`
		DNSName  string `json:"dns_name"`
		DNSValue string `json:"dns_value"`
		HTTPURL  string `json:"http_url"`
	} `json:"verification"`
}

type agentView struct {
	ID            string  `json:"id"`
	SiteID        string  `json:"site_id"`
	Name          string  `json:"name"`
	Status        string  `json:"status"`
	Version       string  `json:"version"`
	PolicyVersion string  `json:"policy_version"`
	Health        string  `json:"health"`
	EnrolledAt    string  `json:"enrolled_at"`
	LastSeenAt    *string `json:"last_seen_at"`
	Certificate   *struct {
		Serial   string `json:"serial"`
		NotAfter string `json:"not_after"`
		Revoked  bool   `json:"revoked"`
	} `json:"certificate"`
	Connected bool `json:"connected"`
	Inactive  bool `json:"inactive"`
	Origin    struct {
		Kind    string  `json:"kind"`
		TokenID *string `json:"join_token_id"`
		Label   *string `json:"label"`
	} `json:"origin"`
}

type credentialView struct {
	AgentID        string `json:"agent_id"`
	OrganizationID string `json:"organization_id"`
	SiteID         string `json:"site_id"`
	EnvironmentID  string `json:"environment_id"`
	Hostname       string `json:"hostname"`
	Certificate    string `json:"certificate"`
	Chain          string `json:"chain"`
	NotAfter       string `json:"not_after"`
}

type named struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
}

func (k *kit) project(name string) string {
	k.h.t.Helper()
	var out named
	expect(k.h.t, k.client.Do("POST", k.base+"/projects", map[string]string{"name": name}), 201, "", "project creation").JSON(k.h.t, &out)
	if !core.UUID.MatchString(out.ID) || out.Name != name {
		k.h.t.Fatalf("project response: %+v", out)
	}
	return out.ID
}

func (k *kit) environment(project, name, kind string) string {
	k.h.t.Helper()
	var out named
	expect(k.h.t, k.client.Do("POST", k.base+"/projects/"+project+"/environments", map[string]string{"name": name, "kind": kind}), 201, "", "environment creation").JSON(k.h.t, &out)
	if !core.UUID.MatchString(out.ID) || out.Name != name || out.Kind != kind || out.ProjectID != project {
		k.h.t.Fatalf("environment response: %+v", out)
	}
	return out.ID
}

func siteBody(name, hostname string) map[string]string {
	return map[string]string{"name": name, "hostname": hostname, "profile": "inline", "origin_url": origin}
}

func (k *kit) site(environment, name, hostname string) siteView {
	k.h.t.Helper()
	var out siteView
	expect(k.h.t, k.client.Do("POST", k.base+"/environments/"+environment+"/sites", siteBody(name, hostname)), 201, "", "site creation").JSON(k.h.t, &out)
	if !core.UUID.MatchString(out.ID) {
		k.h.t.Fatalf("site response: %+v", out)
	}
	return out
}

func (k *kit) lookup(id string) siteView {
	k.h.t.Helper()
	var out siteView
	expect(k.h.t, k.client.Do("GET", k.base+"/sites/"+id, nil), 200, "", "site read").JSON(k.h.t, &out)
	return out
}

func (k *kit) verify(target siteView) {
	k.h.t.Helper()
	k.h.proofs.publish(target.Verification.DNSName, target.Verification.DNSValue)
	expect(k.h.t, k.client.Do("POST", k.base+"/sites/"+target.ID+"/verify", map[string]string{"method": "dns_txt"}), 200, "", "ownership verification")
}

func (k *kit) code(site string) string {
	k.h.t.Helper()
	var out struct {
		Code      string `json:"code"`
		ExpiresAt string `json:"expires_at"`
	}
	expect(k.h.t, k.client.Do("POST", k.base+"/sites/"+site+"/enrollment-codes", nil), 201, "", "enrollment code creation").JSON(k.h.t, &out)
	if out.Code == "" || out.ExpiresAt == "" {
		k.h.t.Fatalf("enrollment code response is incomplete: %+v", out)
	}
	return out.Code
}

func (k *kit) verifiedSite(hostname string) siteView {
	k.h.t.Helper()
	project := k.project(coretest.Unique("project"))
	environment := k.environment(project, "test", "test")
	created := k.site(environment, "shop", hostname)
	k.verify(created)
	return created
}

func (k *kit) agents(query string) []agentView {
	k.h.t.Helper()
	var out []agentView
	expect(k.h.t, k.client.Do("GET", k.base+"/agents"+query, nil), 200, "", "agent list").JSON(k.h.t, &out)
	return out
}

func csr(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "setup"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func (h *harness) anonymous() *coretest.Client {
	return &coretest.Client{T: h.t, Handler: h.handler, Remote: h.remote}
}

func (h *harness) withCertificate(serial string) *coretest.Client {
	return &coretest.Client{T: h.t, Handler: h.handler, Remote: h.remote, Serial: serial}
}

func enrollBody(code, name string, request string) map[string]string {
	return map[string]string{"code": code, "csr": request, "name": name, "version": "1.4.0"}
}

type enrolled struct {
	credentialView
	Serial string
	Cert   *x509.Certificate
}

func (h *harness) credential(got coretest.Result) enrolled {
	h.t.Helper()
	var out enrolled
	got.JSON(h.t, &out.credentialView)
	block, rest := pem.Decode([]byte(out.Certificate))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		h.t.Fatalf("certificate is not in PEM format: %s", got.Body)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		h.t.Fatalf("could not parse certificate: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(out.Chain)) {
		h.t.Fatalf("could not read chain: %s", got.Body)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: h.clock.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		h.t.Fatalf("certificate was not verified with the returned chain: %v", err)
	}
	if err := cert.CheckSignatureFrom(h.ca.Cert); err != nil {
		h.t.Fatalf("certificate is not signed by the agent authority: %v", err)
	}
	if cert.Subject.CommonName != out.AgentID || len(cert.URIs) != 1 || cert.URIs[0].String() != "urn:waf:agent:"+out.AgentID {
		h.t.Fatalf("certificate identity does not match the agent: %s %v", cert.Subject, cert.URIs)
	}
	if out.NotAfter != cert.NotAfter.UTC().Format(time.RFC3339) {
		h.t.Fatalf("expiry time does not match the certificate: %s", out.NotAfter)
	}
	out.Serial = fmt.Sprintf("%032x", cert.SerialNumber)
	out.Cert = cert
	return out
}

func (h *harness) enroll(code, name string) enrolled {
	h.t.Helper()
	got := expect(h.t, h.anonymous().Do("POST", "/agent/v1/enroll", enrollBody(code, name, csr(h.t))), 201, "", "agent enrollment")
	return h.credential(got)
}

func heartbeatBody(health string) map[string]string {
	return map[string]string{"version": "1.4.0", "policy_version": "rev-17", "health": health}
}

type auditRow struct {
	Action    string
	ActorType string
	ActorID   string
	TargetID  string
	Summary   string
	Reason    string
}

func (h *harness) audit(tenant coretest.Tenant) []auditRow {
	h.t.Helper()
	var out []auditRow
	ctx := context.Background()
	err := h.app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT action, actor_type, actor_id, target_id, summary::text, reason FROM waf.audit_log ORDER BY id")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row auditRow
			if err := rows.Scan(&row.Action, &row.ActorType, &row.ActorID, &row.TargetID, &row.Summary, &row.Reason); err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	})
	if err != nil {
		h.t.Fatalf("could not read audit records: %v", err)
	}
	return out
}

func actions(rows []auditRow, action string) []auditRow {
	var out []auditRow
	for _, row := range rows {
		if row.Action == action {
			out = append(out, row)
		}
	}
	return out
}

func (h *harness) apiKey(tenant coretest.Tenant, environment string, permissions ...string) string {
	h.t.Helper()
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		h.t.Fatal(err)
	}
	key := "wafk_" + hex.EncodeToString(raw)
	var scope any
	if environment != "" {
		scope = environment
	}
	ctx := context.Background()
	err := h.app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO waf.api_keys (org_id, environment_id, name, prefix, key_hash, permissions, created_by, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
			tenant.OrgID, scope, coretest.Unique("key"), key[:13], authn.HashToken(key), permissions, tenant.UserID, h.app.Now().Add(24*time.Hour))
		return err
	})
	if err != nil {
		h.t.Fatalf("could not create API key: %v", err)
	}
	return key
}

var errLookup = errors.New("name could not be resolved")

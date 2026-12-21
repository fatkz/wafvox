package stage06

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"wafcore/internal/agentlink"
	"wafcore/internal/authn"
	"wafcore/internal/ids"
	"wafcore/internal/tlsx"
	"wafcore/tests/kit"
)

type site struct {
	Project     string
	Environment string
	Site        string
}

func field(t *testing.T, reply kit.Reply, want int, name string) string {
	t.Helper()
	if reply.Status != want {
		t.Fatalf("status %d, want %d: %s", reply.Status, want, reply.Body)
	}
	var body map[string]any
	kit.JSON(t, reply, &body)
	value, _ := body[name].(string)
	if value == "" {
		t.Fatalf("response has no %s field: %s", name, reply.Body)
	}
	return value
}

func prepare(t *testing.T, p *kit.Panel, hostname string) site {
	t.Helper()
	var s site
	s.Project = field(t, p.Do("POST", p.Org("/projects"), map[string]string{"name": "web"}), 201, "id")
	s.Environment = field(t, p.Do("POST", p.Org("/projects/"+s.Project+"/environments"), map[string]string{"name": "test", "kind": "test"}), 201, "id")
	s.Site = field(t, p.Do("POST", p.Org("/environments/"+s.Environment+"/sites"), map[string]string{"name": "shop", "hostname": hostname, "profile": "inline", "origin_url": "https://shop:8443", "origin_server_name": "shop"}), 201, "id")
	if reply := p.Do("POST", p.Org("/sites/"+s.Site+"/verify"), map[string]string{"method": "local_demo"}); reply.Status != http.StatusOK {
		t.Fatalf("site verification: %d %s", reply.Status, reply.Body)
	}
	return s
}

func link(t *testing.T) agentlink.Link {
	t.Helper()
	cfg := kit.TLS(t, "control", false)
	return agentlink.Link{Base: kit.Env(t, "CONTROL_AGENT_URL"), ServerName: "control", Roots: cfg.RootCAs, Timeout: 15 * time.Second}
}

func code(t *testing.T, p *kit.Panel, s site) string {
	t.Helper()
	return field(t, p.Do("POST", p.Org("/sites/"+s.Site+"/enrollment-codes"), map[string]string{}), 201, "code")
}

func enroll(t *testing.T, p *kit.Panel, s site, name string) *agentlink.Identity {
	t.Helper()
	id, err := link(t).Enroll(context.Background(), code(t, p, s), name, "1.0.0-test")
	if err != nil {
		t.Fatalf("agent enrollment: %v", err)
	}
	return id
}

func agentCall(t *testing.T, cfg *tls.Config, path string, body any) kit.Reply {
	t.Helper()
	data, _ := json.Marshal(body)
	req := kit.Request(t, http.MethodPost, kit.Env(t, "CONTROL_AGENT_URL")+path, strings.NewReader(string(data)))
	req.Header.Set("Content-Type", "application/json")
	return kit.Do(t, kit.Client(cfg), req)
}

func event(request, route, action, address, subject string, at time.Time) map[string]any {
	status := 200
	origin, severity, reason, would := "policy", "NONE", "POLICY_OK", action
	if action == "block" {
		status, origin, severity, reason = 403, "security", "HIGH", "SECURITY_XSS"
	}
	return map[string]any{"request_id": request, "decision_id": "dec_" + request[4:], "route_id": route, "policy_version": "rev-1", "mode": "enforce", "action": action, "would_action": would,
		"origin": origin, "severity": severity, "reason_code": reason, "http_status": status, "client_address": address, "subject_ref": subject, "at": at.UTC().Format(time.RFC3339)}
}

func TestAccountLifecycleOverHTTPS(t *testing.T) {
	p := kit.SignUp(t, "Pine Software")
	if p.OrgID == "" || p.UserID == "" || p.Cookie() == "" || p.CSRF == "" {
		t.Fatalf("session is incomplete after signup: organization %q user %q", p.OrgID, p.UserID)
	}
	var org map[string]any
	reply := p.Do("GET", p.Org(""), nil)
	kit.JSON(t, reply, &org)
	if reply.Status != 200 || org["name"] != "Pine Software" || org["role"] != "owner" || reply.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("organization: %d %s", reply.Status, reply.Body)
	}
	for _, mail := range kit.Mailbox(t, p.Email) {
		if strings.Contains(mail.Body, kit.PanelPassword) || strings.Contains(mail.Body, p.Cookie()) || strings.Contains(mail.Subject, "token=") {
			t.Fatalf("mail carries a secret value: %s", mail.Subject)
		}
	}
	again := kit.NewPanel(t).Do("POST", "/api/v1/auth/signup", map[string]string{"email": p.Email, "name": "Someone Else", "password": kit.PanelPassword, "organization_name": "Copy"})
	fresh := kit.NewPanel(t).Do("POST", "/api/v1/auth/signup", map[string]string{"email": kit.UniqueEmail("new"), "name": "Newcomer", "password": kit.PanelPassword, "organization_name": "New Organization"})
	if again.Status != fresh.Status || string(again.Body) != string(fresh.Body) {
		t.Fatalf("response differs for an existing email: %d %s / %d %s", again.Status, again.Body, fresh.Status, fresh.Body)
	}
	wrong := kit.NewPanel(t).Login(p.Email, "wrong password 123456")
	unknown := kit.NewPanel(t).Login(kit.UniqueEmail("nobody"), kit.PanelPassword)
	if wrong.Status != 401 || unknown.Status != 401 || wrong.Code() != unknown.Code() {
		t.Fatalf("failed login responses are distinguishable: %d %s / %d %s", wrong.Status, wrong.Body, unknown.Status, unknown.Body)
	}
	stolen := kit.NewPanel(t)
	stolen.CSRF = p.CSRF
	if reply := stolen.Do("PATCH", p.Org(""), map[string]string{"name": "Hijacked"}); reply.Status != 401 {
		t.Fatalf("write without a cookie: %d", reply.Status)
	}
	token := p.CSRF
	p.CSRF = ""
	if reply := p.Do("PATCH", p.Org(""), map[string]string{"name": "No Token"}); reply.Status != 403 || reply.Code() != "CSRF_REJECTED" {
		t.Fatalf("write without a token: %d %s", reply.Status, reply.Body)
	}
	p.CSRF = token
	if reply := p.Do("POST", "/api/v1/auth/logout", map[string]string{}); reply.Status != http.StatusNoContent {
		t.Fatalf("logout: %d %s", reply.Status, reply.Body)
	}
	if reply := p.Do("GET", "/api/v1/auth/session", nil); reply.Status != 401 {
		t.Fatalf("session is valid after logout: %d", reply.Status)
	}
}

func TestMultiFactorLoginOverHTTPS(t *testing.T) {
	p := kit.SignUp(t, "Two Step")
	var enrolled struct {
		Secret string `json:"secret"`
		URI    string `json:"otpauth_uri"`
	}
	reply := p.Do("POST", "/api/v1/auth/mfa/enroll", map[string]string{})
	kit.JSON(t, reply, &enrolled)
	if reply.Status != 200 || enrolled.Secret == "" || !strings.HasPrefix(enrolled.URI, "otpauth://totp/") {
		t.Fatalf("multi-factor enrollment: %d %s", reply.Status, reply.Body)
	}
	secret, err := decode32(enrolled.Secret)
	if err != nil {
		t.Fatal(err)
	}
	now := authn.TOTPStepAt(time.Now())
	var activated struct {
		Codes []string `json:"recovery_codes"`
	}
	reply = p.Do("POST", "/api/v1/auth/mfa/activate", map[string]string{"code": authn.TOTPCode(secret, now)})
	kit.JSON(t, reply, &activated)
	if reply.Status != 200 || len(activated.Codes) != 10 {
		t.Fatalf("activation: %d %s", reply.Status, reply.Body)
	}
	p.Do("POST", "/api/v1/auth/logout", map[string]string{})
	login := p.Login(p.Email, kit.PanelPassword)
	var state struct {
		Required bool `json:"mfa_required"`
	}
	kit.JSON(t, login, &state)
	if login.Status != 200 || !state.Required {
		t.Fatalf("second step was not required: %d %s", login.Status, login.Body)
	}
	pending := p.Cookie()
	if reply := p.Do("GET", "/api/v1/auth/session", nil); reply.Status != 403 || reply.Code() != "MFA_REQUIRED" {
		t.Fatalf("session was usable before the second step: %d %s", reply.Status, reply.Body)
	}
	if reply := p.Do("GET", p.Org(""), nil); reply.Status != 403 {
		t.Fatalf("organization was read before the second step: %d", reply.Status)
	}
	if reply := p.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": "000000"}); reply.Status != 401 {
		t.Fatalf("wrong code: %d %s", reply.Status, reply.Body)
	}
	var verified struct {
		CSRF string `json:"csrf_token"`
	}
	reply = p.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": activated.Codes[0]})
	kit.JSON(t, reply, &verified)
	if reply.Status != 200 || verified.CSRF == "" || verified.CSRF == p.CSRF || p.Cookie() == pending {
		t.Fatalf("second step did not rotate the session: %d %s", reply.Status, reply.Body)
	}
	p.CSRF = verified.CSRF
	if reply := p.Do("GET", "/api/v1/auth/session", nil); reply.Status != 200 {
		t.Fatalf("session after the second step: %d %s", reply.Status, reply.Body)
	}
	p.Do("POST", "/api/v1/auth/logout", map[string]string{})
	p.Login(p.Email, kit.PanelPassword)
	if reply := p.Do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": activated.Codes[0]}); reply.Status != 401 {
		t.Fatalf("used recovery code was accepted: %d", reply.Status)
	}
}

func decode32(text string) ([]byte, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	out := []byte{}
	bits, value := 0, 0
	for _, r := range strings.TrimRight(text, "=") {
		index := strings.IndexRune(alphabet, r)
		if index < 0 {
			return nil, fmt.Errorf("not base32: %q", text)
		}
		value = value<<5 | index
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(value>>bits))
			value &= 1<<bits - 1
		}
	}
	return out, nil
}

func TestInvitationAndRoleChangeApplyToLiveSessions(t *testing.T) {
	owner := kit.SignUp(t, "Invitation Organization")
	invitee := kit.UniqueEmail("member")
	reply := owner.Do("POST", owner.Org("/invitations"), map[string]string{"email": invitee, "role": "read_only"})
	if reply.Status != 201 || strings.Contains(string(reply.Body), "inv_") {
		t.Fatalf("invitation: %d %s", reply.Status, reply.Body)
	}
	token := kit.MailToken(t, invitee, "invitation")
	member := kit.NewPanel(t)
	registered := member.Do("POST", "/api/v1/invitations/register", map[string]string{"token": token, "name": "New Member", "password": kit.PanelPassword})
	if registered.Status != 201 {
		t.Fatalf("registration by invitation: %d %s", registered.Status, registered.Body)
	}
	if again := kit.NewPanel(t).Do("POST", "/api/v1/invitations/register", map[string]string{"token": token, "name": "Second", "password": kit.PanelPassword}); again.Status != 404 {
		t.Fatalf("used invitation was reused: %d", again.Status)
	}
	if login := member.Login(invitee, kit.PanelPassword); login.Status != 200 {
		t.Fatalf("member login: %d %s", login.Status, login.Body)
	}
	member.OrgID = owner.OrgID
	member.Refresh()
	if reply := member.Do("GET", member.Org("/members"), nil); reply.Status != 200 {
		t.Fatalf("read-only member could not read the list: %d %s", reply.Status, reply.Body)
	}
	if reply := member.Do("POST", member.Org("/projects"), map[string]string{"name": "unauthorised"}); reply.Status != 403 || reply.Code() != "PERMISSION_DENIED" {
		t.Fatalf("read-only member created a project: %d %s", reply.Status, reply.Body)
	}
	if reply := owner.Do("PATCH", owner.Org("/members/"+member.UserID), map[string]string{"role": "developer"}); reply.Status != 200 {
		t.Fatalf("role change: %d %s", reply.Status, reply.Body)
	}
	if reply := member.Do("POST", member.Org("/projects"), map[string]string{"name": "authorised"}); reply.Status != 201 {
		t.Fatalf("role change did not reach the live session: %d %s", reply.Status, reply.Body)
	}
	if reply := owner.Do("DELETE", owner.Org("/members/"+member.UserID), nil); reply.Status != 200 && reply.Status != 204 {
		t.Fatalf("member removal: %d %s", reply.Status, reply.Body)
	}
	if reply := member.Do("GET", member.Org("/members"), nil); reply.Status != 404 {
		t.Fatalf("removed member could still see the organization: %d", reply.Status)
	}
	if reply := owner.Do("DELETE", owner.Org("/members/"+owner.UserID), nil); reply.Status != 409 || reply.Code() != "LAST_OWNER" {
		t.Fatalf("last owner was able to leave: %d %s", reply.Status, reply.Body)
	}
}

func TestTenantsSharingRouteAddressAndUserStayIsolated(t *testing.T) {
	a, b := kit.SignUp(t, "Acacia"), kit.SignUp(t, "Begonia")
	hostname := "shop.example.com"
	sa, sb := prepare(t, a, hostname), prepare(t, b, hostname)
	agentA, agentB := enroll(t, a, sa, "edge"), enroll(t, b, sb, "edge")
	if agentA.OrganizationID != a.OrgID || agentB.OrganizationID != b.OrgID || agentA.AgentID == agentB.AgentID {
		t.Fatalf("agent scopes: %+v %+v", agentA, agentB)
	}
	subject := strings.Repeat("ab", 32)
	now := time.Now().Add(-time.Minute)
	shared := []string{ids.New("req_"), ids.New("req_"), ids.New("req_")}
	send := func(id *agentlink.Identity, actions ...string) {
		events := []map[string]any{}
		for index, action := range actions {
			events = append(events, event(shared[index], "search-v1", action, "203.0.113.7", subject, now.Add(time.Duration(index)*time.Second)))
		}
		reply := agentCall(t, kit.AgentTLS(t, id.CertPEM, id.KeyPEM), "/agent/v1/events", map[string]any{"events": events})
		if reply.Status != http.StatusAccepted {
			t.Fatalf("event delivery: %d %s", reply.Status, reply.Body)
		}
	}
	send(agentA, "allow", "block", "block")
	send(agentB, "allow")
	smuggled := event(ids.New("req_"), "search-v1", "block", "203.0.113.7", subject, now)
	smuggled["org_id"] = a.OrgID
	if reply := agentCall(t, kit.AgentTLS(t, agentB.CertPEM, agentB.KeyPEM), "/agent/v1/events", map[string]any{"events": []any{smuggled}}); reply.Status != 400 {
		t.Fatalf("event choosing its organization in the body was accepted: %d %s", reply.Status, reply.Body)
	}
	type page struct {
		Items []map[string]any `json:"items"`
	}
	list := func(p *kit.Panel, query string) []map[string]any {
		reply := p.Do("GET", p.Org("/events?"+query), nil)
		if reply.Status != 200 {
			t.Fatalf("event list: %d %s", reply.Status, reply.Body)
		}
		var out page
		kit.JSON(t, reply, &out)
		return out.Items
	}
	for _, query := range []string{"", "route_id=search-v1", "client_address=203.0.113.7", "subject_ref=" + subject, "action=block", "route_id=search-v1&client_address=203.0.113.7&subject_ref=" + subject} {
		wantA, wantB := 3, 1
		if strings.Contains(query, "action=block") {
			wantA, wantB = 2, 0
		}
		if got := list(a, query); len(got) != wantA {
			t.Fatalf("query %q returned %d rows for A, want %d", query, len(got), wantA)
		}
		if got := list(b, query); len(got) != wantB {
			t.Fatalf("query %q returned %d rows for B, want %d", query, len(got), wantB)
		}
	}
	for _, item := range list(b, "") {
		if item["agent_id"] != agentB.AgentID || item["site_id"] != sb.Site {
			t.Fatalf("foreign row in the list of B: %v", item)
		}
	}
	summary := func(p *kit.Panel) (float64, float64, bool) {
		reply := p.Do("GET", p.Org("/events/summary?window=1h"), nil)
		if reply.Status != 200 {
			t.Fatalf("summary: %d %s", reply.Status, reply.Body)
		}
		var body struct {
			Total    float64            `json:"total"`
			ByAction map[string]float64 `json:"by_action"`
			Cached   bool               `json:"cached"`
		}
		kit.JSON(t, reply, &body)
		return body.Total, body.ByAction["block"], body.Cached
	}
	if total, blocked, cached := summary(a); total != 3 || blocked != 2 || cached {
		t.Fatalf("summary of A: %v %v cached=%v", total, blocked, cached)
	}
	if total, blocked, cached := summary(b); total != 1 || blocked != 0 || cached {
		t.Fatalf("summary of B was affected by the cache of A: %v %v cached=%v", total, blocked, cached)
	}
	if total, _, cached := summary(a); total != 3 || !cached {
		t.Fatalf("summary of A did not come from the cache: %v cached=%v", total, cached)
	}
	export := func(p *kit.Panel, format string) (string, string) {
		created := p.Do("POST", p.Org("/exports"), map[string]any{"from": now.Add(-time.Hour).UTC().Format(time.RFC3339), "to": now.Add(time.Hour).UTC().Format(time.RFC3339), "format": format})
		id := field(t, created, 201, "id")
		file := p.Do("GET", p.Org("/exports/"+id), nil)
		if file.Status != 200 || file.Header.Get("Cache-Control") != "no-store" || !strings.HasPrefix(file.Header.Get("Content-Disposition"), "attachment") {
			t.Fatalf("export download: %d %v", file.Status, file.Header)
		}
		return id, string(file.Body)
	}
	exportA, csvA := export(a, "csv")
	_, csvB := export(b, "csv")
	rowsA, err := csv.NewReader(strings.NewReader(csvA)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	rowsB, err := csv.NewReader(strings.NewReader(csvB)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rowsA) != 4 || len(rowsB) != 2 || strings.Contains(csvB, agentA.AgentID) || strings.Contains(csvA, agentB.AgentID) {
		t.Fatalf("export rows: A %d B %d", len(rowsA), len(rowsB))
	}
	_, ndjson := export(b, "ndjson")
	if strings.Count(strings.TrimSpace(ndjson), "\n") != 0 || strings.Contains(ndjson, agentA.AgentID) {
		t.Fatalf("line-delimited export of B: %q", ndjson)
	}
	probes := []string{"/exports/" + exportA, "/sites/" + sa.Site, "/projects/" + sa.Project + "/environments", "/environments/" + sa.Environment + "/sites", "/agents?site=" + sa.Site}
	for _, path := range probes {
		reply := b.Do("GET", b.Org(path), nil)
		if reply.Status == 200 {
			if strings.Contains(string(reply.Body), sa.Site) || strings.Contains(string(reply.Body), agentA.AgentID) || strings.Contains(string(reply.Body), sa.Environment) {
				t.Fatalf("B saw a record of A at path %s: %s", path, reply.Body)
			}
			continue
		}
		if reply.Status != 404 {
			t.Fatalf("path %s gave B status %d: %s", path, reply.Status, reply.Body)
		}
	}
	if reply := b.Do("GET", "/api/v1/orgs/"+a.OrgID+"/events", nil); reply.Status != 404 {
		t.Fatalf("B read the organization path of A: %d", reply.Status)
	}
	if reply := b.Do("POST", b.Org("/agents/"+agentA.AgentID+"/revoke"), map[string]string{"reason": "Agent of another organization"}); reply.Status != 404 {
		t.Fatalf("B was able to revoke the agent of A: %d %s", reply.Status, reply.Body)
	}
	if _, err := link(t).Heartbeat(context.Background(), agentA, "1.0.0", "rev-1", "ok"); err != nil {
		t.Fatalf("agent of A stopped working after the attempt by B: %v", err)
	}
	audit := b.Do("GET", b.Org("/audit"), nil)
	if audit.Status != 200 || strings.Contains(string(audit.Body), a.OrgID) || strings.Contains(string(audit.Body), agentA.AgentID) {
		t.Fatalf("audit log of B carries traces of A: %d", audit.Status)
	}
}

func selfSigned(t *testing.T, name string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	number, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	template := &x509.Certificate{SerialNumber: number, Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})
}

func TestEnrollmentIsSingleUseAndOnlyLiveCertificatesAreAccepted(t *testing.T) {
	p := kit.SignUp(t, "Certificate Organization")
	s := prepare(t, p, "shop.example.com")
	once := code(t, p, s)
	first, err := link(t).Enroll(context.Background(), once, "edge-1", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := link(t).Enroll(context.Background(), once, "edge-2", "1.0.0"); err == nil {
		t.Fatal("a second agent enrolled with the same enrollment code")
	}
	if _, err := link(t).Enroll(context.Background(), "AAAAA-BBBBB-CCCCC-DDDDD", "edge-3", "1.0.0"); err == nil {
		t.Fatal("made-up enrollment code was accepted")
	}
	beat := map[string]string{"version": "1.0.0", "policy_version": "rev-1", "health": "ok"}
	if reply := agentCall(t, kit.AgentTLS(t, first.CertPEM, first.KeyPEM), "/agent/v1/heartbeat", beat); reply.Status != 200 {
		t.Fatalf("valid certificate: %d %s", reply.Status, reply.Body)
	}
	if reply := agentCall(t, kit.AgentTLS(t, nil, nil), "/agent/v1/heartbeat", beat); reply.Status != 401 {
		t.Fatalf("heartbeat without a certificate: %d %s", reply.Status, reply.Body)
	}
	local, err := tlsx.Client(kit.Env(t, "SECRETS_DIR"), "control", true)
	kit.Infra(t, err, "tester identity")
	if reply := agentCall(t, local, "/agent/v1/heartbeat", beat); reply.Status != 401 && reply.Status != 403 {
		t.Fatalf("certificate issued by the local root was treated as an agent: %d %s", reply.Status, reply.Body)
	}
	certPEM, keyPEM := selfSigned(t, first.AgentID)
	forged := kit.AgentTLS(t, certPEM, keyPEM)
	req := kit.Request(t, http.MethodPost, kit.Env(t, "CONTROL_AGENT_URL")+"/agent/v1/heartbeat", strings.NewReader(`{"version":"1","policy_version":"rev-1","health":"ok"}`))
	req.Header.Set("Content-Type", "application/json")
	if resp, err := kit.Client(forged).Do(req); err == nil {
		resp.Body.Close()
		if resp.StatusCode != 401 && resp.StatusCode != 403 {
			t.Fatalf("self-signed certificate was accepted: %d", resp.StatusCode)
		}
	}
	renewed, err := link(t).Renew(context.Background(), first)
	if err != nil {
		t.Fatalf("renewal: %v", err)
	}
	if renewed.AgentID != first.AgentID {
		t.Fatalf("renewal changed the agent id")
	}
	if reply := agentCall(t, kit.AgentTLS(t, first.CertPEM, first.KeyPEM), "/agent/v1/heartbeat", beat); reply.Status != 403 {
		t.Fatalf("old certificate was accepted after renewal: %d", reply.Status)
	}
	if reply := agentCall(t, kit.AgentTLS(t, renewed.CertPEM, renewed.KeyPEM), "/agent/v1/heartbeat", beat); reply.Status != 200 {
		t.Fatalf("renewed certificate: %d %s", reply.Status, reply.Body)
	}
	var listed []struct {
		ID        string `json:"id"`
		Status    string `json:"status"`
		Connected bool   `json:"connected"`
		Version   string `json:"version"`
	}
	agents := p.Do("GET", p.Org("/agents"), nil)
	kit.JSON(t, agents, &listed)
	if agents.Status != 200 || len(listed) != 1 || listed[0].ID != first.AgentID || !listed[0].Connected || listed[0].Status != "active" {
		t.Fatalf("agent list: %d %s", agents.Status, agents.Body)
	}
	if reply := p.Do("POST", p.Org("/agents/"+first.AgentID+"/revoke"), map[string]string{"reason": "Test revocation"}); reply.Status != 200 {
		t.Fatalf("agent revocation: %d %s", reply.Status, reply.Body)
	}
	if reply := agentCall(t, kit.AgentTLS(t, renewed.CertPEM, renewed.KeyPEM), "/agent/v1/heartbeat", beat); reply.Status != 403 {
		t.Fatalf("revoked agent was accepted: %d", reply.Status)
	}
	if _, err := link(t).Renew(context.Background(), renewed); err == nil {
		t.Fatal("revoked agent renewed its certificate")
	}
	if reply := agentCall(t, kit.AgentTLS(t, renewed.CertPEM, renewed.KeyPEM), "/agent/v1/events", map[string]any{"events": []any{event(ids.New("req_"), "search-v1", "allow", "203.0.113.9", "", time.Now())}}); reply.Status != 403 {
		t.Fatalf("revoked agent was able to send events: %d", reply.Status)
	}
}

func TestAgentAndHooksListenersAreSeparateFromPanel(t *testing.T) {
	p := kit.NewPanel(t)
	for _, path := range []string{"/agent/v1/enroll", "/agent/v1/heartbeat", "/__test/mailbox?to=a@example.com"} {
		method := "POST"
		if strings.HasPrefix(path, "/__test") {
			method = "GET"
		}
		if reply := p.Do(method, path, map[string]string{}); reply.Status != 404 {
			t.Fatalf("panel listener answered path %s: %d", path, reply.Status)
		}
	}
	req := kit.Request(t, http.MethodGet, kit.Env(t, "CONTROL_HOOKS_URL")+"/__test/mailbox?to=a@example.com", nil)
	if resp, err := kit.Client(kit.TLS(t, "control", false)).Do(req); err == nil {
		resp.Body.Close()
		t.Fatalf("test hook accepted an unauthenticated client: %d", resp.StatusCode)
	}
	api := kit.Request(t, http.MethodGet, kit.Env(t, "CONTROL_AGENT_URL")+"/api/v1/auth/session", nil)
	reply := kit.Do(t, kit.Client(kit.TLS(t, "control", false)), api)
	if reply.Status != 404 {
		t.Fatalf("agent listener answered a panel path: %d", reply.Status)
	}
}

func TestDemoAgentsRegisterThemselves(t *testing.T) {
	kit.SignUp(t, "Demo Owner")
	deadline := time.Now().Add(90 * time.Second)
	for {
		reply := kit.Do(t, kit.Client(kit.TLS(t, "control", true)), kit.Request(t, http.MethodGet, kit.Env(t, "CONTROL_HOOKS_URL")+"/__test/demo", nil))
		if reply.Status != http.StatusOK {
			t.Fatalf("could not read the demo state: %d %s", reply.Status, reply.Body)
		}
		var state struct {
			Hostname string `json:"hostname"`
			Agents   []struct {
				Name      string `json:"name"`
				Connected bool   `json:"connected"`
				Policy    string `json:"policy_version"`
			} `json:"agents"`
		}
		kit.JSON(t, reply, &state)
		seen := map[string]bool{}
		for _, agent := range state.Agents {
			if agent.Connected && agent.Policy == "rev-1" {
				seen[agent.Name] = true
			}
		}
		if state.Hostname == "shop.example.com" && seen["demo-1"] && seen["demo-2"] {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("demo agents did not enroll with the control service: %s", reply.Body)
		}
		time.Sleep(2 * time.Second)
	}
}

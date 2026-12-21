package fleet_test

import (
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/fleet"
)

func TestFleetLifecycleEndToEnd(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	project := k.project("web")
	environment := k.environment(project, "test", "test")
	created := k.site(environment, "shop", "shop.example.com")
	if created.EnvironmentID != environment || created.Hostname != "shop.example.com" || created.Profile != "inline" || created.OriginURL != origin || created.Verified || created.VerifiedAt != nil {
		t.Fatalf("new site response: %+v", created)
	}
	proof := created.Verification
	if proof.Method != "none" || proof.DNSName != "_waf-challenge.shop.example.com" || !strings.HasPrefix(proof.DNSValue, "own_") || len(proof.DNSValue) < 40 || proof.HTTPURL != "https://shop.example.com/.well-known/waf-challenge.txt" {
		t.Fatalf("verification instruction: %+v", proof)
	}
	expect(t, k.client.Do("POST", k.base+"/sites/"+created.ID+"/enrollment-codes", nil), 409, "SITE_NOT_VERIFIED", "code for an unverified site")
	h.proofs.publish(proof.DNSName, "other-enrollment", proof.DNSValue)
	var verified siteView
	expect(t, k.client.Do("POST", k.base+"/sites/"+created.ID+"/verify", map[string]string{"method": "dns_txt"}), 200, "", "DNS verification").JSON(t, &verified)
	if !verified.Verified || verified.VerifiedAt == nil || *verified.VerifiedAt != h.clock.Now().Format(time.RFC3339) || verified.Verification.Method != "dns_txt" {
		t.Fatalf("verified site response: %+v", verified)
	}
	if names, _ := h.proofs.seen(); len(names) != 1 || names[0] != "_waf-challenge.shop.example.com" {
		t.Fatalf("names asked of the resolver: %v", names)
	}
	if stored := k.lookup(created.ID); !stored.Verified || stored.Verification.Method != "dns_txt" {
		t.Fatalf("verification is not persistent: %+v", stored)
	}
	var issued struct {
		Code      string `json:"code"`
		ExpiresAt string `json:"expires_at"`
	}
	expect(t, k.client.Do("POST", k.base+"/sites/"+created.ID+"/enrollment-codes", nil), 201, "", "enrollment code").JSON(t, &issued)
	if len(authn.NormalizeCode(issued.Code)) != 20 || issued.ExpiresAt != h.clock.Now().Add(15*time.Minute).Format(time.RFC3339) {
		t.Fatalf("enrollment code response: %+v", issued)
	}
	if got := k.agents(""); len(got) != 0 {
		t.Fatalf("agent list is not empty before enrollment: %+v", got)
	}
	agent := h.enroll(issued.Code, "edge-1")
	if agent.OrganizationID != k.tenant.OrgID || agent.SiteID != created.ID || agent.EnvironmentID != environment || agent.Hostname != "shop.example.com" || !core.UUID.MatchString(agent.AgentID) {
		t.Fatalf("enrollment response: %+v", agent.credentialView)
	}
	if !agent.Cert.NotAfter.Equal(h.clock.Now().Add(30*24*time.Hour)) || !agent.Cert.NotBefore.Equal(h.clock.Now().Add(-time.Minute)) {
		t.Fatalf("certificate range: %s – %s", agent.Cert.NotBefore, agent.Cert.NotAfter)
	}
	listed := k.agents("")
	if len(listed) != 1 || listed[0].ID != agent.AgentID || listed[0].SiteID != created.ID || listed[0].Name != "edge-1" || listed[0].Status != "active" || listed[0].Version != "1.4.0" || listed[0].Health != "unknown" || listed[0].LastSeenAt != nil || listed[0].Connected {
		t.Fatalf("list before heartbeat: %+v", listed)
	}
	if listed[0].Certificate == nil || listed[0].Certificate.Serial != agent.Serial || listed[0].Certificate.Revoked || listed[0].Certificate.NotAfter != agent.NotAfter {
		t.Fatalf("certificate in the list: %+v", listed[0].Certificate)
	}
	h.clock.Advance(10 * time.Second)
	var beat struct {
		NotAfter   string `json:"certificate_not_after"`
		RenewAfter string `json:"renew_after"`
	}
	expect(t, h.withCertificate(agent.Serial).Do("POST", "/agent/v1/heartbeat", map[string]string{"version": "1.5.0", "policy_version": "rev-17", "health": "degraded"}), 200, "", "heartbeat").JSON(t, &beat)
	wantRenew := agent.Cert.NotBefore.Add(agent.Cert.NotAfter.Sub(agent.Cert.NotBefore) / 3 * 2)
	if beat.NotAfter != agent.NotAfter || beat.RenewAfter != wantRenew.UTC().Format(time.RFC3339) {
		t.Fatalf("heartbeat response: %+v, expected renewal %s", beat, wantRenew)
	}
	listed = k.agents("?site=" + created.ID)
	if len(listed) != 1 || !listed[0].Connected || listed[0].Version != "1.5.0" || listed[0].PolicyVersion != "rev-17" || listed[0].Health != "degraded" || listed[0].LastSeenAt == nil || *listed[0].LastSeenAt != h.clock.Now().Format(time.RFC3339) {
		t.Fatalf("list after heartbeat: %+v", listed)
	}
	h.clock.Advance(90 * time.Second)
	if listed = k.agents(""); !listed[0].Connected {
		t.Fatal("does not appear connected at second 90")
	}
	h.clock.Advance(30 * time.Second)
	if listed = k.agents(""); len(listed) != 1 || listed[0].Connected || listed[0].Status != "active" {
		t.Fatalf("still connected after two minutes: %+v", listed)
	}
	rows := h.audit(k.tenant)
	for action, target := range map[string]string{"project.create": project, "environment.create": environment, "site.create": created.ID, "site.verify": created.ID, "agent.enroll": agent.AgentID} {
		found := actions(rows, action)
		if len(found) != 1 || found[0].TargetID != target {
			t.Fatalf("%s audit record: %+v", action, found)
		}
	}
	if codes := actions(rows, "enrollment_code.create"); len(codes) != 1 || codes[0].ActorType != "user" || codes[0].ActorID != k.tenant.UserID {
		t.Fatalf("code audit record: %+v", codes)
	}
	for _, row := range rows {
		text := strings.ToUpper(row.Summary + row.Reason + row.TargetID)
		if strings.Contains(text, issued.Code) || strings.Contains(text, authn.NormalizeCode(issued.Code)) || strings.Contains(row.Summary, proof.DNSValue) {
			t.Fatalf("audit record contains a secret value: %+v", row)
		}
	}
}

func TestHeartbeatValidationAndCertificateRequirement(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	agent := h.enroll(k.code(created.ID), "edge-1")
	expect(t, h.anonymous().Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 401, "AGENT_CERTIFICATE_REQUIRED", "heartbeat without certificate")
	expect(t, h.anonymous().Do("POST", "/agent/v1/renew", map[string]string{"csr": csr(t)}), 401, "AGENT_CERTIFICATE_REQUIRED", "renewal without certificate")
	expect(t, h.withCertificate(strings.Repeat("ab", 16)).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 403, "AGENT_CERTIFICATE_REJECTED", "unknown serial")
	client := h.withCertificate(agent.Serial)
	cases := map[string]struct {
		body any
		code string
	}{
		"unknown health":         {heartbeatBody("unknown"), "HEALTH_INVALID"},
		"missing health":         {map[string]string{"version": "1.4.0", "policy_version": "rev-1"}, "HEALTH_INVALID"},
		"missing version":        {map[string]string{"policy_version": "rev-1", "health": "ok"}, "VERSION_INVALID"},
		"long version":           {map[string]string{"version": strings.Repeat("9", 61), "policy_version": "rev-1", "health": "ok"}, "VERSION_INVALID"},
		"version with spaces":    {map[string]string{"version": "1.4 beta", "policy_version": "rev-1", "health": "ok"}, "VERSION_INVALID"},
		"long policy":            {map[string]string{"version": "1.4.0", "policy_version": strings.Repeat("r", 101), "health": "ok"}, "POLICY_VERSION_INVALID"},
		"policy with line break": {map[string]string{"version": "1.4.0", "policy_version": "rev-1\nrev-2", "health": "ok"}, "POLICY_VERSION_INVALID"},
		"unknown field":          {map[string]string{"version": "1.4.0", "policy_version": "rev-1", "health": "ok", "agent_id": agent.AgentID}, "JSON_INVALID"},
	}
	for name, tc := range cases {
		expect(t, client.Do("POST", "/agent/v1/heartbeat", tc.body), 400, tc.code, name)
	}
	if listed := k.agents(""); len(listed) != 1 || listed[0].LastSeenAt != nil || listed[0].Health != "unknown" {
		t.Fatalf("invalid heartbeat changed the state: %+v", listed)
	}
	for _, health := range []string{"ok", "degraded", "failing"} {
		expect(t, client.Do("POST", "/agent/v1/heartbeat", heartbeatBody(health)), 200, "", "valid heartbeat")
		if listed := k.agents(""); listed[0].Health != health || !listed[0].Connected {
			t.Fatalf("health %q was not recorded: %+v", health, listed)
		}
	}
	expect(t, client.Do("POST", "/agent/v1/heartbeat", map[string]string{"version": "", "policy_version": "", "health": "ok"}), 200, "", "heartbeat without policy")
}

func TestEnrollmentCodeIsSingleUseAndExpires(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	first := k.code(created.ID)
	typed := strings.ToLower(strings.ReplaceAll(first, "-", " "))
	agent := h.enroll("  "+typed+" ", "edge-1")
	expect(t, h.anonymous().Do("POST", "/agent/v1/enroll", enrollBody(first, "edge-2", csr(t))), 403, "ENROLLMENT_REJECTED", "second enrollment with the same code")
	late := k.code(created.ID)
	h.clock.Advance(16 * time.Minute)
	expired := h.anonymous().Do("POST", "/agent/v1/enroll", enrollBody(late, "edge-3", csr(t)))
	expect(t, expired, 403, "ENROLLMENT_REJECTED", "expired code")
	unknown := h.anonymous().Do("POST", "/agent/v1/enroll", enrollBody("AAAAA-BBBBB-CCCCC-DDDDD", "edge-4", csr(t)))
	expect(t, unknown, 403, "ENROLLMENT_REJECTED", "unknown code")
	used := h.anonymous().Do("POST", "/agent/v1/enroll", enrollBody(first, "edge-5", csr(t)))
	expect(t, used, 403, "ENROLLMENT_REJECTED", "used code")
	if expired.Status != unknown.Status || expired.Code() != unknown.Code() || used.Code() != unknown.Code() {
		t.Fatal("responses for used, expired and unknown codes can be told apart")
	}
	edge := k.code(created.ID)
	h.clock.Advance(15*time.Minute - time.Second)
	second := h.enroll(edge, "edge-6")
	listed := k.agents("")
	if len(listed) != 2 || listed[0].ID != agent.AgentID || listed[1].ID != second.AgentID {
		t.Fatalf("only two agents were expected: %+v", listed)
	}
	exact := k.code(created.ID)
	h.clock.Advance(15 * time.Minute)
	expect(t, h.anonymous().Do("POST", "/agent/v1/enroll", enrollBody(exact, "edge-7", csr(t))), 403, "ENROLLMENT_REJECTED", "code at exactly minute 15")
}

func TestEnrollmentStaysInsideIssuingTenant(t *testing.T) {
	h := setup(t)
	a, b := h.tenant(), h.tenant()
	siteA := a.verifiedSite("shop.example.com")
	siteB := b.verifiedSite("shop.example.com")
	agentA := h.enroll(a.code(siteA.ID), "edge-a")
	if agentA.OrganizationID != a.tenant.OrgID || agentA.SiteID != siteA.ID {
		t.Fatalf("code A enrolled into another organization: %+v", agentA.credentialView)
	}
	if listed := b.agents(""); len(listed) != 0 {
		t.Fatalf("code A created an agent in organization B: %+v", listed)
	}
	if rows := actions(h.audit(b.tenant), "agent.enroll"); len(rows) != 0 {
		t.Fatalf("agent A in the audit record of B: %+v", rows)
	}
	agentB := h.enroll(b.code(siteB.ID), "edge-b")
	if agentB.OrganizationID != b.tenant.OrgID || agentB.SiteID != siteB.ID {
		t.Fatalf("code B enrolled into another organization: %+v", agentB.credentialView)
	}
	listedA, listedB := a.agents(""), b.agents("")
	if len(listedA) != 1 || listedA[0].ID != agentA.AgentID || len(listedB) != 1 || listedB[0].ID != agentB.AgentID {
		t.Fatalf("agents were mixed across organizations: A=%+v B=%+v", listedA, listedB)
	}
}

func TestBadCSRDoesNotBurnCode(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	code := k.code(created.ID)
	good := csr(t)
	broken := map[string]string{
		"not PEM":             "not a certificate request",
		"wrong type":          strings.ReplaceAll(good, "CERTIFICATE REQUEST", "CERTIFICATE"),
		"extra data":          good + good,
		"empty":               "",
		"exceeding the limit": "-----BEGIN CERTIFICATE REQUEST-----\n" + strings.Repeat("A", 20000),
		"with malformed body": strings.Replace(good, "\n", "\nAAAA", 1),
		"only spaces":         "   ",
		"another PEM type":    strings.ReplaceAll(good, "CERTIFICATE REQUEST", "EC PARAMETERS"),
	}
	for name, request := range broken {
		expect(t, h.anonymous().Do("POST", "/agent/v1/enroll", enrollBody(code, "edge-1", request)), 400, "CSR_INVALID", name)
	}
	if listed := k.agents(""); len(listed) != 0 {
		t.Fatalf("invalid request left an agent: %+v", listed)
	}
	if rows := actions(h.audit(k.tenant), "agent.enroll"); len(rows) != 0 {
		t.Fatalf("invalid request left an audit record: %+v", rows)
	}
	agent := h.enroll(code, "edge-1")
	if listed := k.agents(""); len(listed) != 1 || listed[0].ID != agent.AgentID {
		t.Fatalf("enrollment with a valid request is not in the list: %+v", listed)
	}
	if rows := actions(h.audit(k.tenant), "agent.enroll"); len(rows) != 1 {
		t.Fatalf("a single enrollment audit record was expected: %+v", rows)
	}
}

func TestEnrollmentInputValidation(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	code := k.code(created.ID)
	good := csr(t)
	cases := map[string]struct {
		body any
		code string
	}{
		"missing code":     {map[string]string{"csr": good, "name": "edge", "version": "1"}, "CODE_INVALID"},
		"empty code":       {enrollBody(" - ", "edge", good), "CODE_INVALID"},
		"overly long code": {enrollBody(strings.Repeat("A", 65), "edge", good), "CODE_INVALID"},
		"missing name":     {map[string]string{"code": code, "csr": good, "version": "1"}, "NAME_INVALID"},
		"empty name":       {enrollBody(code, "   ", good), "NAME_INVALID"},
		"long name":        {enrollBody(code, strings.Repeat("a", 81), good), "NAME_INVALID"},
		"control char.":    {enrollBody(code, "edge\n1", good), "NAME_INVALID"},
		"long version":     {map[string]string{"code": code, "csr": good, "name": "edge", "version": strings.Repeat("1", 61)}, "VERSION_INVALID"},
		"missing request":  {map[string]string{"code": code, "name": "edge", "version": "1"}, "CSR_INVALID"},
		"ID field":         {map[string]string{"code": code, "csr": good, "name": "edge", "version": "1", "organization_id": k.tenant.OrgID}, "JSON_INVALID"},
	}
	for name, tc := range cases {
		expect(t, h.anonymous().Do("POST", "/agent/v1/enroll", tc.body), 400, tc.code, name)
	}
	if listed := k.agents(""); len(listed) != 0 {
		t.Fatalf("invalid input created an agent: %+v", listed)
	}
	h.enroll(code, strings.Repeat("é", 80))
}

func TestOutstandingCodesAreCapped(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	path := k.base + "/sites/" + created.ID + "/enrollment-codes"
	seen := map[string]bool{}
	var last string
	for range 10 {
		last = k.code(created.ID)
		if seen[last] {
			t.Fatalf("enrollment code was repeated: %s", last)
		}
		seen[last] = true
	}
	expect(t, k.client.Do("POST", path, nil), 409, "TOO_MANY_CODES", "eleventh open code")
	h.enroll(last, "edge-1")
	freed := k.code(created.ID)
	expect(t, k.client.Do("POST", path, nil), 409, "TOO_MANY_CODES", "second code in place of the used one")
	other := k.site(created.EnvironmentID, "blog", "blog.example.com")
	k.verify(other)
	k.code(other.ID)
	h.clock.Advance(16 * time.Minute)
	k.code(created.ID)
	expect(t, h.anonymous().Do("POST", "/agent/v1/enroll", enrollBody(freed, "edge-2", csr(t))), 403, "ENROLLMENT_REJECTED", "expiring code")
	if rows := actions(h.audit(k.tenant), "enrollment_code.create"); len(rows) != 13 {
		t.Fatalf("code audit record count: %d", len(rows))
	}
	expect(t, k.client.Do("POST", path, map[string]string{"site_id": other.ID}), 400, "JSON_INVALID", "site ID in body")
}

func TestConcurrentEnrollmentUsesCodeOnce(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	code := k.code(created.ID)
	requests := make([]string, 6)
	for i := range requests {
		requests[i] = csr(t)
	}
	statuses := make([]int, len(requests))
	var wg sync.WaitGroup
	for i := range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses[i] = h.anonymous().Do("POST", "/agent/v1/enroll", enrollBody(code, "edge", requests[i])).Status
		}()
	}
	wg.Wait()
	created201 := 0
	for _, status := range statuses {
		switch status {
		case 201:
			created201++
		case 403:
		default:
			t.Fatalf("unexpected state: %v", statuses)
		}
	}
	if created201 != 1 {
		t.Fatalf("a single code produced %d enrollments: %v", created201, statuses)
	}
	if listed := k.agents(""); len(listed) != 1 {
		t.Fatalf("agent count after concurrent enrollment: %d", len(listed))
	}
}

func TestEnrollmentRateLimitPerAddress(t *testing.T) {
	h := setup(t)
	body := enrollBody("AAAAA-BBBBB-CCCCC-DDDDD", "edge", "invalid")
	client := h.anonymous()
	for i := range 20 {
		if got := client.Do("POST", "/agent/v1/enroll", body); got.Status != 403 || got.Code() != "ENROLLMENT_REJECTED" {
			t.Fatalf("attempt %d: %d %s", i+1, got.Status, got.Body)
		}
	}
	limited := expect(t, client.Do("POST", "/agent/v1/enroll", body), 429, "ENROLL_RATE_LIMITED", "twenty-first attempt")
	if limited.Header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After in the rate limit response")
	}
	neighbour := &coretest.Client{T: t, Handler: h.handler, Remote: strings.Replace(h.remote, "::1]", "::2]", 1)}
	expect(t, neighbour.Do("POST", "/agent/v1/enroll", body), 429, "ENROLL_RATE_LIMITED", "attempt from within the same /64")
	elsewhere := &coretest.Client{T: t, Handler: h.handler, Remote: address(t)}
	expect(t, elsewhere.Do("POST", "/agent/v1/enroll", body), 403, "ENROLLMENT_REJECTED", "attempt from another address")
	h.clock.Advance(15*time.Minute + time.Second)
	expect(t, client.Do("POST", "/agent/v1/enroll", body), 403, "ENROLLMENT_REJECTED", "attempt after the window")
}

func TestEnrollmentUnavailableWithoutIssuer(t *testing.T) {
	h := setup(t, func(_ *core.App, deps *fleet.Deps) { deps.Issuer = nil })
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	code := k.code(created.ID)
	expect(t, h.anonymous().Do("POST", "/agent/v1/enroll", enrollBody(code, "edge", csr(t))), 503, "ENROLLMENT_UNAVAILABLE", "enrollment without issuer")
	if listed := k.agents(""); len(listed) != 0 {
		t.Fatalf("an agent was created without an issuer: %+v", listed)
	}
}

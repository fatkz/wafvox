package fleet_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func TestRenewRotatesCertificate(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	agent := h.enroll(k.code(created.ID), "edge-1")
	old := h.withCertificate(agent.Serial)
	expect(t, old.Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "heartbeat with the first certificate")
	for name, body := range map[string]any{"missing request": map[string]string{}, "malformed request": map[string]string{"csr": "broken"}, "ID field": map[string]string{"csr": csr(t), "agent_id": agent.AgentID}} {
		got := old.Do("POST", "/agent/v1/renew", body)
		if got.Status != 400 || (got.Code() != "CSR_INVALID" && got.Code() != "JSON_INVALID") {
			t.Fatalf("%s: %d %s", name, got.Status, got.Body)
		}
	}
	expect(t, old.Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "old certificate after invalid renewal")
	h.clock.Advance(20 * 24 * time.Hour)
	k.client = coretest.Login(t, h.app, h.handler, k.tenant.UserID)
	renewed := h.credential(expect(t, old.Do("POST", "/agent/v1/renew", map[string]string{"csr": csr(t)}), 201, "", "renewal"))
	if renewed.AgentID != agent.AgentID || renewed.OrganizationID != k.tenant.OrgID || renewed.SiteID != created.ID || renewed.EnvironmentID != created.EnvironmentID || renewed.Hostname != "shop.example.com" {
		t.Fatalf("renewal response changed the identity: %+v", renewed.credentialView)
	}
	if renewed.Serial == agent.Serial || !renewed.Cert.NotAfter.Equal(h.clock.Now().Add(30*24*time.Hour)) {
		t.Fatalf("new certificate: serial %s, expiry %s", renewed.Serial, renewed.Cert.NotAfter)
	}
	fresh := h.withCertificate(renewed.Serial)
	expect(t, fresh.Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "heartbeat with the new certificate")
	expect(t, old.Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 403, "AGENT_CERTIFICATE_REJECTED", "heartbeat with the old certificate")
	expect(t, old.Do("POST", "/agent/v1/renew", map[string]string{"csr": csr(t)}), 403, "AGENT_CERTIFICATE_REJECTED", "renewal with the old certificate")
	listed := k.agents("")
	if len(listed) != 1 || listed[0].ID != agent.AgentID || listed[0].Status != "active" || listed[0].Certificate == nil || listed[0].Certificate.Serial != renewed.Serial || listed[0].Certificate.Revoked || !listed[0].Connected {
		t.Fatalf("list after renewal: %+v", listed)
	}
	rows := actions(h.audit(k.tenant), "agent.renew")
	if len(rows) != 1 || rows[0].ActorType != "agent" || rows[0].ActorID != agent.AgentID || rows[0].TargetID != agent.AgentID || !strings.Contains(rows[0].Summary, renewed.Serial) || !strings.Contains(rows[0].Summary, agent.Serial) {
		t.Fatalf("renewal audit record: %+v", rows)
	}
	var reason string
	ctx := context.Background()
	err := h.app.Tx(ctx, k.tenant.OrgID, k.tenant.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT revoke_reason FROM waf.agent_certificates WHERE serial = $1 AND revoked_at = $2", agent.Serial, h.clock.Now()).Scan(&reason)
	})
	if err != nil || reason != "renewed" {
		t.Fatalf("old certificate's revocation reason: %q %v", reason, err)
	}
	again := h.credential(expect(t, fresh.Do("POST", "/agent/v1/renew", map[string]string{"csr": csr(t)}), 201, "", "second renewal"))
	if again.AgentID != agent.AgentID || again.Serial == renewed.Serial {
		t.Fatalf("second renewal: %+v", again.credentialView)
	}
	expect(t, fresh.Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 403, "AGENT_CERTIFICATE_REJECTED", "previous certificate after the second renewal")
	expect(t, h.withCertificate(again.Serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "heartbeat with the last certificate")
}

func TestExpiredCertificateCannotRenew(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	agent := h.enroll(k.code(created.ID), "edge-1")
	h.clock.Advance(30*24*time.Hour + time.Second)
	client := h.withCertificate(agent.Serial)
	expect(t, client.Do("POST", "/agent/v1/renew", map[string]string{"csr": csr(t)}), 403, "AGENT_CERTIFICATE_REJECTED", "renewal with an expired certificate")
	expect(t, client.Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 403, "AGENT_CERTIFICATE_REJECTED", "heartbeat with an expired certificate")
}

func TestRevokeAgent(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	agent := h.enroll(k.code(created.ID), "edge-1")
	h.clock.Advance(time.Second)
	keeper := h.enroll(k.code(created.ID), "edge-2")
	client := h.withCertificate(agent.Serial)
	renewed := h.credential(expect(t, client.Do("POST", "/agent/v1/renew", map[string]string{"csr": csr(t)}), 201, "", "renewal before revocation"))
	client = h.withCertificate(renewed.Serial)
	expect(t, client.Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "heartbeat before revocation")
	path := k.base + "/agents/" + agent.AgentID + "/revoke"
	reason := map[string]string{"reason": "Server compromised"}
	h.clock.Advance(11 * time.Minute)
	expect(t, k.client.Do("POST", path, reason), 403, "REAUTH_REQUIRED", "revocation without re-verification")
	expect(t, client.Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "heartbeat after rejected revocation")
	owner := coretest.Login(t, h.app, h.handler, k.tenant.UserID)
	for name, body := range map[string]any{"missing reason": map[string]string{}, "short reason": map[string]string{"reason": "abcd"}, "short reason with spaces": map[string]string{"reason": "  ab     "}, "long reason": map[string]string{"reason": strings.Repeat("a", 251)}, "reason with line break": map[string]string{"reason": "first\nsecond"}} {
		expect(t, owner.Do("POST", path, body), 400, "REASON_INVALID", name)
	}
	expect(t, owner.Do("POST", path, map[string]string{"reason": "Server compromised", "agent_id": keeper.AgentID}), 400, "JSON_INVALID", "agent ID in body")
	expect(t, client.Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "heartbeat after invalid revocation")
	var first struct {
		ID             string `json:"id"`
		Status         string `json:"status"`
		RevokedAt      string `json:"revoked_at"`
		AlreadyRevoked bool   `json:"already_revoked"`
	}
	expect(t, owner.Do("POST", path, reason), 200, "", "cancel").JSON(t, &first)
	if first.ID != agent.AgentID || first.Status != "revoked" || first.AlreadyRevoked || first.RevokedAt != h.clock.Now().Format(time.RFC3339) {
		t.Fatalf("revocation response: %+v", first)
	}
	expect(t, client.Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 403, "AGENT_CERTIFICATE_REJECTED", "heartbeat after revocation")
	expect(t, client.Do("POST", "/agent/v1/renew", map[string]string{"csr": csr(t)}), 403, "AGENT_CERTIFICATE_REJECTED", "renewal after revocation")
	expect(t, h.withCertificate(agent.Serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 403, "AGENT_CERTIFICATE_REJECTED", "first certificate after revocation")
	expect(t, h.withCertificate(keeper.Serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "other agent's heartbeat")
	listed := k.agents("")
	if len(listed) != 2 || listed[0].ID != agent.AgentID || listed[0].Status != "revoked" || listed[0].Connected || listed[0].Certificate == nil || !listed[0].Certificate.Revoked {
		t.Fatalf("list after revocation: %+v", listed)
	}
	if listed[1].ID != keeper.AgentID || listed[1].Status != "active" || !listed[1].Connected || listed[1].Certificate.Revoked {
		t.Fatalf("revocation affected the other agent: %+v", listed[1])
	}
	h.clock.Advance(time.Minute)
	var second struct {
		Status         string `json:"status"`
		RevokedAt      string `json:"revoked_at"`
		AlreadyRevoked bool   `json:"already_revoked"`
	}
	expect(t, owner.Do("POST", path, map[string]string{"reason": "Second attempt"}), 200, "", "second revocation").JSON(t, &second)
	if !second.AlreadyRevoked || second.Status != "revoked" || second.RevokedAt != first.RevokedAt {
		t.Fatalf("second revocation response: %+v", second)
	}
	rows := actions(h.audit(k.tenant), "agent.revoke")
	if len(rows) != 1 || rows[0].Reason != "Server compromised" || rows[0].TargetID != agent.AgentID || rows[0].ActorType != "user" || rows[0].ActorID != k.tenant.UserID {
		t.Fatalf("revocation audit record: %+v", rows)
	}
	active := 0
	ctx := context.Background()
	err := h.app.Tx(ctx, k.tenant.OrgID, k.tenant.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM waf.agent_certificates WHERE agent_id = $1 AND revoked_at IS NULL", agent.AgentID).Scan(&active)
	})
	if err != nil || active != 0 {
		t.Fatalf("revoked agent still has a valid certificate: %d %v", active, err)
	}
	unknown := "00000000-0000-4000-8000-000000000000"
	expect(t, owner.Do("POST", k.base+"/agents/"+unknown+"/revoke", reason), 404, "AGENT_UNKNOWN", "unknown agent")
	expect(t, owner.Do("POST", k.base+"/agents/invalid/revoke", reason), 404, "AGENT_UNKNOWN", "invalid agent ID")
	key := h.apiKey(k.tenant, "", core.AgentRevoke, core.AgentRead)
	bearer := &coretest.Client{T: t, Handler: h.handler, Bearer: key}
	expect(t, bearer.Do("POST", k.base+"/agents/"+keeper.AgentID+"/revoke", reason), 403, "SESSION_REQUIRED", "revocation with an API key")
	expect(t, h.withCertificate(keeper.Serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "heartbeat after the API key attempt")
}

func TestAgentListFiltersAndPages(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	first := k.verifiedSite("shop.example.com")
	second := k.site(first.EnvironmentID, "blog", "blog.example.com")
	k.verify(second)
	var ids []string
	for i := range 3 {
		h.clock.Advance(time.Second)
		target := first
		if i == 2 {
			target = second
		}
		ids = append(ids, h.enroll(k.code(target.ID), "edge").AgentID)
	}
	all := k.agents("")
	if len(all) != 3 || all[0].ID != ids[0] || all[1].ID != ids[1] || all[2].ID != ids[2] {
		t.Fatalf("list in enrollment order: %+v", all)
	}
	if only := k.agents("?site=" + second.ID); len(only) != 1 || only[0].ID != ids[2] || only[0].SiteID != second.ID {
		t.Fatalf("site filter: %+v", only)
	}
	if none := k.agents("?site=00000000-0000-4000-8000-000000000000"); len(none) != 0 {
		t.Fatalf("unknown site filter: %+v", none)
	}
	page := k.agents("?limit=2")
	if len(page) != 2 || page[1].ID != ids[1] {
		t.Fatalf("first page: %+v", page)
	}
	if rest := k.agents("?limit=2&after=" + page[1].ID); len(rest) != 1 || rest[0].ID != ids[2] {
		t.Fatalf("second page: %+v", rest)
	}
	expect(t, k.client.Do("GET", k.base+"/agents?site=invalid", nil), 400, "SITE_INVALID", "invalid site filter")
	expect(t, k.client.Do("GET", k.base+"/agents?limit=0", nil), 400, "LIMIT_INVALID", "zero limit")
	expect(t, k.client.Do("GET", k.base+"/agents?after=invalid", nil), 400, "CURSOR_INVALID", "invalid cursor")
}

func TestListsAreBoundedAndPaged(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	ctx := context.Background()
	err := h.app.Tx(ctx, k.tenant.OrgID, k.tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO waf.projects (org_id, name, created_at) SELECT $1::uuid, 'bulk-' || g, $2::timestamptz FROM generate_series(1, 205) g", k.tenant.OrgID, h.clock.Now())
		return err
	})
	if err != nil {
		t.Fatalf("could not create projects in bulk: %v", err)
	}
	fetch := func(query string) []named {
		t.Helper()
		var out []named
		expect(t, k.client.Do("GET", k.base+"/projects"+query, nil), 200, "", "project list "+query).JSON(t, &out)
		return out
	}
	if got := fetch(""); len(got) != 50 {
		t.Fatalf("default limit is not 50: %d", len(got))
	}
	if got := fetch("?limit=7"); len(got) != 7 {
		t.Fatalf("requested limit was not applied: %d", len(got))
	}
	if got := fetch("?limit=100000"); len(got) != 200 {
		t.Fatalf("upper limit is not 200: %d", len(got))
	}
	seen := map[string]bool{}
	cursor := ""
	for range 10 {
		query := "?limit=60"
		if cursor != "" {
			query += "&after=" + cursor
		}
		got := fetch(query)
		if len(got) == 0 {
			break
		}
		for _, item := range got {
			if seen[item.ID] {
				t.Fatalf("project repeated across pages: %s", item.ID)
			}
			seen[item.ID] = true
		}
		cursor = got[len(got)-1].ID
	}
	if len(seen) != 205 {
		t.Fatalf("pagination did not walk all projects: %d", len(seen))
	}
	for _, query := range []string{"?limit=0", "?limit=-5", "?limit=abc", "?limit=1.5"} {
		expect(t, k.client.Do("GET", k.base+"/projects"+query, nil), 400, "LIMIT_INVALID", "invalid limit "+query)
	}
	expect(t, k.client.Do("GET", k.base+"/projects?after=invalid", nil), 400, "CURSOR_INVALID", "invalid cursor")
	if got := fetch("?after=00000000-0000-4000-8000-000000000000"); len(got) != 0 {
		t.Fatalf("unknown cursor returned rows: %d", len(got))
	}
}

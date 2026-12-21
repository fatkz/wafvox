package fleet_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/fleet"
	"wafcore/internal/enroll"
)

type joinTokenView struct {
	ID            string  `json:"id"`
	SiteID        string  `json:"site_id"`
	Label         string  `json:"label"`
	Status        string  `json:"status"`
	CreatedAt     string  `json:"created_at"`
	CreatedBy     string  `json:"created_by"`
	ExpiresAt     string  `json:"expires_at"`
	MaxUses       *int    `json:"max_uses"`
	Uses          int     `json:"uses"`
	LastUsedAt    *string `json:"last_used_at"`
	Refused       int64   `json:"refused_attempts"`
	LastRefusedAt *string `json:"last_refused_at"`
	RevokedAt     *string `json:"revoked_at"`
	Token         string  `json:"token"`
}

var joinShape = regexp.MustCompile(`^wafj_[0-9a-f]{16}_[0-9a-f]{64}$`)

var requestID = regexp.MustCompile(`"request_id":"[^"]*"`)

func joinTokenBody(label string, hours int, limit int) map[string]any {
	body := map[string]any{"label": label, "expires_in_hours": hours}
	if limit > 0 {
		body["max_uses"] = limit
	}
	return body
}

func (k *kit) joinPath(site string) string {
	return k.base + "/sites/" + site + "/join-tokens"
}

func (k *kit) joinToken(site, label string, hours, limit int) joinTokenView {
	k.h.t.Helper()
	var out joinTokenView
	expect(k.h.t, k.client.Do("POST", k.joinPath(site), joinTokenBody(label, hours, limit)), 201, "", "join token creation").JSON(k.h.t, &out)
	if !joinShape.MatchString(out.Token) || !core.UUID.MatchString(out.ID) {
		k.h.t.Fatalf("join token response is incomplete: id %q, value length %d", out.ID, len(out.Token))
	}
	return out
}

func (k *kit) joinTokens(site string) []joinTokenView {
	k.h.t.Helper()
	var out []joinTokenView
	expect(k.h.t, k.client.Do("GET", k.joinPath(site), nil), 200, "", "join token list").JSON(k.h.t, &out)
	return out
}

func (k *kit) relogin() {
	k.client = coretest.Login(k.h.t, k.h.app, k.h.handler, k.tenant.UserID)
}

func joinBody(presented, name, request string) map[string]string {
	return map[string]string{"token": presented, "csr": request, "name": name, "version": "1.4.0"}
}

func (h *harness) elsewhere() *coretest.Client {
	return &coretest.Client{T: h.t, Handler: h.handler, Remote: address(h.t)}
}

func (h *harness) join(presented, name string) enrolled {
	h.t.Helper()
	got := expect(h.t, h.elsewhere().Do("POST", "/agent/v1/join", joinBody(presented, name, csr(h.t))), 201, "", "agent join")
	return h.credential(got)
}

func (h *harness) refused(presented, what string) coretest.Result {
	h.t.Helper()
	return expect(h.t, h.elsewhere().Do("POST", "/agent/v1/join", joinBody(presented, "edge", csr(h.t))), 403, "ENROLLMENT_REJECTED", what)
}

func TestJoinTokenLifecycleEndToEnd(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	issued := k.joinToken(created.ID, "autoscaled pool", 48, 2)
	if issued.SiteID != created.ID || issued.Label != "autoscaled pool" || issued.Status != "active" || issued.Uses != 0 || issued.MaxUses == nil || *issued.MaxUses != 2 || issued.CreatedBy != k.tenant.UserID {
		t.Fatalf("join token response: %+v", issued)
	}
	if issued.CreatedAt != h.clock.Now().Format(time.RFC3339) || issued.ExpiresAt != h.clock.Now().Add(48*time.Hour).Format(time.RFC3339) {
		t.Fatalf("join token times: %s %s", issued.CreatedAt, issued.ExpiresAt)
	}
	listed := k.joinTokens(created.ID)
	if len(listed) != 1 || listed[0].ID != issued.ID || listed[0].Token != "" || listed[0].Status != "active" || listed[0].LastUsedAt != nil || listed[0].Refused != 0 {
		t.Fatalf("join token list after creation: %+v", listed)
	}
	h.clock.Advance(time.Minute)
	first := h.join(issued.Token, "pod-a")
	if first.OrganizationID != k.tenant.OrgID || first.SiteID != created.ID || first.Hostname != "shop.example.com" {
		t.Fatalf("join response: %+v", first.credentialView)
	}
	if !first.Cert.NotAfter.Equal(h.clock.Now().Add(30*24*time.Hour)) || !first.Cert.NotBefore.Equal(h.clock.Now().Add(-time.Minute)) {
		t.Fatalf("a joined agent must get the ordinary certificate range: %s – %s", first.Cert.NotBefore, first.Cert.NotAfter)
	}
	coded := h.enroll(k.code(created.ID), "edge-coded")
	h.clock.Advance(time.Minute)
	second := h.join("  "+issued.Token+"\n", "pod-b")
	agents := k.agents("")
	if len(agents) != 3 {
		t.Fatalf("agent list: %+v", agents)
	}
	for _, item := range agents {
		joined := item.ID == first.AgentID || item.ID == second.AgentID
		if item.Status != "active" || item.Inactive || item.Certificate == nil || item.Version != "1.4.0" {
			t.Fatalf("listed agent: %+v", item)
		}
		if joined && (item.Origin.Kind != "join_token" || item.Origin.TokenID == nil || *item.Origin.TokenID != issued.ID || item.Origin.Label == nil || *item.Origin.Label != "autoscaled pool") {
			t.Fatalf("origin of a joined agent: %+v", item.Origin)
		}
		if item.ID == coded.AgentID && (item.Origin.Kind != "enrollment" || item.Origin.TokenID != nil || item.Origin.Label != nil) {
			t.Fatalf("origin of an agent enrolled with a code: %+v", item.Origin)
		}
	}
	expect(t, h.withCertificate(first.Serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "heartbeat of a joined agent")
	renewed := h.credential(expect(t, h.withCertificate(first.Serial).Do("POST", "/agent/v1/renew", map[string]string{"csr": csr(t)}), 201, "", "renewal of a joined agent"))
	if renewed.AgentID != first.AgentID || renewed.Serial == first.Serial {
		t.Fatalf("renewal of a joined agent: %+v", renewed.credentialView)
	}
	h.clock.Advance(time.Minute)
	h.refused(issued.Token, "third use of a token limited to two")
	listed = k.joinTokens(created.ID)
	if len(listed) != 1 || listed[0].Status != "exhausted" || listed[0].Uses != 2 || listed[0].Refused != 1 || listed[0].LastRefusedAt == nil || *listed[0].LastRefusedAt != h.clock.Now().Format(time.RFC3339) || listed[0].LastUsedAt == nil || *listed[0].LastUsedAt != h.clock.Now().Add(-time.Minute).Format(time.RFC3339) {
		t.Fatalf("list of an exhausted token: %+v", listed)
	}
	var revoked struct {
		ID        string  `json:"id"`
		Status    string  `json:"status"`
		RevokedAt *string `json:"revoked_at"`
		Already   bool    `json:"already_revoked"`
	}
	path := k.joinPath(created.ID) + "/" + issued.ID + "/revoke"
	expect(t, k.client.Do("POST", path, map[string]string{"reason": "Pool was resized"}), 200, "", "revocation").JSON(t, &revoked)
	if revoked.ID != issued.ID || revoked.Status != "revoked" || revoked.Already || revoked.RevokedAt == nil || *revoked.RevokedAt != h.clock.Now().Format(time.RFC3339) {
		t.Fatalf("revocation response: %+v", revoked)
	}
	expect(t, k.client.Do("POST", path, nil), 200, "", "repeated revocation").JSON(t, &revoked)
	if !revoked.Already {
		t.Fatalf("repeated revocation: %+v", revoked)
	}
	if listed = k.joinTokens(created.ID); listed[0].Status != "revoked" || listed[0].RevokedAt == nil {
		t.Fatalf("list of a revoked token: %+v", listed)
	}
	expect(t, h.withCertificate(renewed.Serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "heartbeat after the token was revoked")
	expect(t, k.client.Do("POST", k.base+"/agents/"+second.AgentID+"/revoke", map[string]string{"reason": "Joined agent is revoked like any other"}), 200, "", "revocation of a joined agent")
	expect(t, h.withCertificate(second.Serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 403, "AGENT_CERTIFICATE_REJECTED", "heartbeat of a revoked joined agent")
	rows := h.audit(k.tenant)
	if made := actions(rows, "join_token.create"); len(made) != 1 || made[0].ActorType != "user" || made[0].ActorID != k.tenant.UserID || made[0].TargetID != issued.ID || !strings.Contains(made[0].Summary, "autoscaled pool") {
		t.Fatalf("creation audit record: %+v", made)
	}
	uses := actions(rows, "join_token.use")
	if len(uses) != 2 || uses[0].ActorType != "agent" || uses[0].ActorID != first.AgentID || uses[0].TargetID != issued.ID || uses[1].ActorID != second.AgentID {
		t.Fatalf("use audit records: %+v", uses)
	}
	enrolments := actions(rows, "agent.enroll")
	if len(enrolments) != 3 || !strings.Contains(enrolments[0].Summary, issued.ID) || strings.Contains(enrolments[1].Summary, issued.ID) {
		t.Fatalf("enrolment audit records: %+v", enrolments)
	}
	if gone := actions(rows, "join_token.revoke"); len(gone) != 1 || gone[0].TargetID != issued.ID || gone[0].Reason != "Pool was resized" || gone[0].ActorID != k.tenant.UserID {
		t.Fatalf("revocation audit record: %+v", gone)
	}
	_, hash, _ := enroll.ParseJoinToken(issued.Token)
	digest := fmt.Sprintf("%x", hash)
	for _, row := range rows {
		text := row.Summary + row.Reason + row.TargetID + row.ActorID
		if strings.Contains(text, issued.Token) || strings.Contains(text, issued.Token[5:21]) || strings.Contains(text, issued.Token[22:]) || strings.Contains(text, digest) {
			t.Fatalf("audit record contains token material: %+v", row)
		}
	}
}

func TestUnusableJoinTokensAreRefusedUniformly(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	short := k.joinToken(created.ID, "short", 1, 0)
	gone := k.joinToken(created.ID, "revoked", 24, 0)
	spent := k.joinToken(created.ID, "spent", 24, 1)
	live := k.joinToken(created.ID, "live", 24, 0)
	stranger, err := enroll.NewJoinToken()
	if err != nil {
		t.Fatal(err)
	}
	expect(t, k.client.Do("POST", k.joinPath(created.ID)+"/"+gone.ID+"/revoke", nil), 200, "", "revocation")
	h.join(spent.Token, "pod-spent")
	h.clock.Advance(time.Hour - time.Second)
	h.join(short.Token, "pod-last-second")
	h.clock.Advance(time.Second)
	cases := map[string]string{
		"unknown":                 stranger.Text,
		"known selector, forged":  live.Token[:22] + strings.Repeat("0", 64),
		"at the expiry instant":   short.Token,
		"revoked":                 gone.Token,
		"exhausted":               spent.Token,
		"selector of another one": live.Token[:22] + spent.Token[22:],
	}
	shape := ""
	for name, presented := range cases {
		got := h.refused(presented, name)
		body := requestID.ReplaceAllString(string(got.Body), "")
		if strings.Contains(body, presented[5:21]) {
			t.Fatalf("%s: the refusal repeats the selector", name)
		}
		if shape == "" {
			shape = body
		} else if body != shape {
			t.Fatalf("%s can be told apart: %s / %s", name, body, shape)
		}
	}
	k.relogin()
	if agents := k.agents(""); len(agents) != 2 {
		t.Fatalf("refused joins created agents: %+v", agents)
	}
	status := map[string]joinTokenView{}
	for _, item := range k.joinTokens(created.ID) {
		status[item.Label] = item
	}
	if status["short"].Status != "expired" || status["revoked"].Status != "revoked" || status["spent"].Status != "exhausted" || status["live"].Status != "active" {
		t.Fatalf("token states: %+v", status)
	}
	if status["short"].Refused != 1 || status["revoked"].Refused != 1 || status["spent"].Refused != 1 || status["live"].Refused != 0 || status["live"].Uses != 0 {
		t.Fatalf("refusal counters: %+v", status)
	}
	h.join(live.Token, "pod-live")
	h.clock.Advance(24 * time.Hour)
	h.refused(live.Token, "expired after a successful use")
}

func TestJoinTokenManagementPermissionsAndValidation(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	path := k.joinPath(created.ID)
	body := joinTokenBody("pool", 24, 0)
	issued := k.joinToken(created.ID, "pool", 24, 0)
	revoke := path + "/" + issued.ID + "/revoke"
	for _, role := range []string{core.RoleDeveloper, core.RoleAnalyst, core.RolePublisher, core.RoleReadOnly} {
		member := k.member(role)
		expect(t, member.Do("POST", path, body), 403, "PERMISSION_DENIED", role+" creates a join token")
		expect(t, member.Do("POST", revoke, nil), 403, "PERMISSION_DENIED", role+" revokes a join token")
		var seen []joinTokenView
		expect(t, member.Do("GET", path, nil), 200, "", role+" lists join tokens").JSON(t, &seen)
		if len(seen) != 1 || seen[0].Token != "" {
			t.Fatalf("%s list: %+v", role, seen)
		}
	}
	admin := k.member(core.RoleAdmin)
	var second joinTokenView
	expect(t, admin.Do("POST", path, joinTokenBody("admin pool", 2160, 10000)), 201, "", "admin creates a join token").JSON(t, &second)
	expect(t, admin.Do("POST", path+"/"+second.ID+"/revoke", map[string]string{"reason": "Not needed"}), 200, "", "admin revokes a join token")
	key := &coretest.Client{T: t, Handler: h.handler, Bearer: h.apiKey(k.tenant, "", core.AgentRead, core.ProjectRead)}
	expect(t, key.Do("GET", path, nil), 200, "", "API key lists join tokens")
	expect(t, key.Do("POST", path, body), 403, "PERMISSION_DENIED", "API key creates a join token")
	expect(t, key.Do("POST", revoke, nil), 403, "PERMISSION_DENIED", "API key revokes a join token")
	expect(t, h.anonymous().Do("GET", path, nil), 401, "", "list without a session")
	cases := map[string]struct {
		body any
		code string
	}{
		"missing label":    {map[string]any{"expires_in_hours": 24}, "LABEL_INVALID"},
		"blank label":      {map[string]any{"label": "  ", "expires_in_hours": 24}, "LABEL_INVALID"},
		"long label":       {map[string]any{"label": strings.Repeat("a", 81), "expires_in_hours": 24}, "LABEL_INVALID"},
		"control in label": {map[string]any{"label": "pool\n1", "expires_in_hours": 24}, "LABEL_INVALID"},
		"missing expiry":   {map[string]any{"label": "pool"}, "EXPIRY_INVALID"},
		"zero hours":       {map[string]any{"label": "pool", "expires_in_hours": 0}, "EXPIRY_INVALID"},
		"ninety-one days":  {map[string]any{"label": "pool", "expires_in_hours": 2161}, "EXPIRY_INVALID"},
		"zero uses":        {map[string]any{"label": "pool", "expires_in_hours": 24, "max_uses": 0}, "MAX_USES_INVALID"},
		"too many uses":    {map[string]any{"label": "pool", "expires_in_hours": 24, "max_uses": 10001}, "MAX_USES_INVALID"},
		"fractional hours": {map[string]any{"label": "pool", "expires_in_hours": 1.5}, "JSON_INVALID"},
		"site in body":     {map[string]any{"label": "pool", "expires_in_hours": 24, "site_id": created.ID}, "JSON_INVALID"},
		"value in body":    {map[string]any{"label": "pool", "expires_in_hours": 24, "token": "chosen"}, "JSON_INVALID"},
	}
	for name, tc := range cases {
		expect(t, k.client.Do("POST", path, tc.body), 400, tc.code, name)
	}
	expect(t, k.client.Do("POST", revoke, map[string]string{"reason": "no"}), 400, "REASON_INVALID", "short reason")
	expect(t, k.client.Do("POST", path+"/00000000-0000-4000-8000-000000000000/revoke", nil), 404, "JOIN_TOKEN_UNKNOWN", "unknown token")
	expect(t, k.client.Do("POST", path+"/not-an-id/revoke", nil), 404, "JOIN_TOKEN_UNKNOWN", "malformed token id")
	expect(t, k.client.Do("GET", k.joinPath("00000000-0000-4000-8000-000000000000"), nil), 404, "SITE_UNKNOWN", "unknown site")
	other := k.site(created.EnvironmentID, "blog", "blog.example.com")
	expect(t, k.client.Do("POST", k.joinPath(other.ID), body), 409, "SITE_NOT_VERIFIED", "token for an unverified site")
	expect(t, k.client.Do("POST", k.joinPath(other.ID)+"/"+issued.ID+"/revoke", nil), 404, "JOIN_TOKEN_UNKNOWN", "token addressed through another site")
	for range 19 {
		k.joinToken(created.ID, "filler", 24, 0)
	}
	expect(t, k.client.Do("POST", path, body), 409, "TOO_MANY_JOIN_TOKENS", "twenty-first usable token")
	expect(t, k.client.Do("POST", revoke, nil), 200, "", "revocation frees a slot")
	k.joinToken(created.ID, "replacement", 24, 0)
	if rows := actions(h.audit(k.tenant), "join_token.create"); len(rows) != 22 {
		t.Fatalf("creation audit records: %d", len(rows))
	}
	h.clock.Advance(11 * time.Minute)
	expect(t, k.client.Do("POST", k.joinPath(created.ID), body), 403, "REAUTH_REQUIRED", "creation with a session that was not confirmed recently")
}

func TestJoinTokenStaysInsideItsOrganisation(t *testing.T) {
	h := setup(t)
	a, b := h.tenant(), h.tenant()
	siteA, siteB := a.verifiedSite("shop.example.com"), b.verifiedSite("shop.example.com")
	tokenA := a.joinToken(siteA.ID, "pool a", 24, 0)
	tokenB := b.joinToken(siteB.ID, "pool b", 24, 0)
	agent := h.join(tokenA.Token, "pod-a")
	if agent.OrganizationID != a.tenant.OrgID || agent.SiteID != siteA.ID {
		t.Fatalf("token A joined another organisation: %+v", agent.credentialView)
	}
	if listed := b.agents(""); len(listed) != 0 {
		t.Fatalf("token A created an agent in organisation B: %+v", listed)
	}
	if rows := h.audit(b.tenant); len(actions(rows, "join_token.use")) != 0 || len(actions(rows, "agent.enroll")) != 0 {
		t.Fatalf("use of token A is in the audit log of B: %+v", rows)
	}
	expect(t, b.client.Do("GET", b.joinPath(siteA.ID), nil), 404, "SITE_UNKNOWN", "B lists tokens of a site of A")
	expect(t, b.client.Do("POST", b.joinPath(siteA.ID), joinTokenBody("intrusion", 24, 0)), 404, "SITE_UNKNOWN", "B creates a token for a site of A")
	expect(t, b.client.Do("POST", b.joinPath(siteA.ID)+"/"+tokenA.ID+"/revoke", nil), 404, "JOIN_TOKEN_UNKNOWN", "B revokes a token of A through the site of A")
	expect(t, b.client.Do("POST", b.joinPath(siteB.ID)+"/"+tokenA.ID+"/revoke", nil), 404, "JOIN_TOKEN_UNKNOWN", "B revokes a token of A through its own site")
	expect(t, b.client.Do("POST", "/api/v1/orgs/"+a.tenant.OrgID+"/sites/"+siteA.ID+"/join-tokens", joinTokenBody("intrusion", 24, 0)), 404, "ORGANIZATION_UNKNOWN", "B addresses organisation A")
	if listed := b.joinTokens(siteB.ID); len(listed) != 1 || listed[0].ID != tokenB.ID {
		t.Fatalf("token list of B: %+v", listed)
	}
	ctx := context.Background()
	err := h.app.Tx(ctx, b.tenant.OrgID, b.tenant.UserID, func(tx pgx.Tx) error {
		visible, foreign := 0, 0
		if err := tx.QueryRow(ctx, "SELECT count(*), count(*) FILTER (WHERE org_id <> $1) FROM waf.join_tokens", b.tenant.OrgID).Scan(&visible, &foreign); err != nil {
			return err
		}
		if visible != 1 || foreign != 0 {
			return fmt.Errorf("row-level security shows %d rows, %d of another organisation", visible, foreign)
		}
		tag, err := tx.Exec(ctx, "UPDATE waf.join_tokens SET revoked_at = now() WHERE id = $1", tokenA.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 0 {
			return fmt.Errorf("organisation B revoked a token of A in SQL")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	denied := map[string]string{
		"read the stored digest": "SELECT secret_hash FROM waf.join_tokens",
		"read the selector":      "SELECT selector FROM waf.join_tokens",
		"raise the use limit":    "UPDATE waf.join_tokens SET max_uses = 10000",
		"reset the use counter":  "UPDATE waf.join_tokens SET uses = 0",
		"extend the lifetime":    "UPDATE waf.join_tokens SET expires_at = expires_at + interval '1 day'",
		"delete a token":         "DELETE FROM waf.join_tokens",
	}
	for name, statement := range denied {
		err := h.app.Tx(ctx, b.tenant.OrgID, b.tenant.UserID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, statement)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("the application role may %s: %v", name, err)
		}
	}
	selector := strings.Split(tokenA.Token, "_")[1]
	digest := func(org, account string) []byte {
		t.Helper()
		var stored []byte
		read := func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT waf.join_token_secret($1)", selector).Scan(&stored)
		}
		var err error
		if org == "" {
			err = h.app.System(ctx, read)
		} else {
			err = h.app.Tx(ctx, org, account, read)
		}
		if err != nil {
			t.Fatalf("could not ask for the stored digest: %v", err)
		}
		return stored
	}
	if len(digest("", "")) != 32 {
		t.Fatal("the join endpoint itself must be able to read the stored digest")
	}
	if got := digest(b.tenant.OrgID, b.tenant.UserID); got != nil {
		t.Fatal("a session of organisation B read the stored digest of a token of A")
	}
	if got := digest(a.tenant.OrgID, a.tenant.UserID); got != nil {
		t.Fatal("a tenant session read the stored digest of its own token")
	}
	err = h.app.Tx(ctx, a.tenant.OrgID, a.tenant.UserID, func(tx pgx.Tx) error {
		var revoked *int
		return tx.QueryRow(ctx, "SELECT waf.org_offboard($1)", h.app.Now()).Scan(&revoked)
	})
	if err != nil {
		t.Fatalf("could not delete organisation A: %v", err)
	}
	h.refused(tokenA.Token, "token of a deleted organisation")
	h.join(tokenB.Token, "pod-b")
}

func TestConcurrentJoinsRespectTheUseLimit(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	issued := k.joinToken(created.ID, "burst", 24, 3)
	requests := make([]string, 8)
	clients := make([]*coretest.Client, len(requests))
	for i := range requests {
		requests[i], clients[i] = csr(t), h.elsewhere()
	}
	statuses := make([]int, len(requests))
	var wg sync.WaitGroup
	for i := range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses[i] = clients[i].Do("POST", "/agent/v1/join", joinBody(issued.Token, fmt.Sprintf("pod-%d", i), requests[i])).Status
		}()
	}
	wg.Wait()
	joined := 0
	for _, status := range statuses {
		switch status {
		case 201:
			joined++
		case 403:
		default:
			t.Fatalf("unexpected state: %v", statuses)
		}
	}
	if joined != 3 {
		t.Fatalf("a token limited to three uses produced %d agents: %v", joined, statuses)
	}
	listed := k.joinTokens(created.ID)
	if agents := k.agents(""); len(agents) != 3 || listed[0].Uses != 3 || listed[0].Refused != 5 || listed[0].Status != "exhausted" {
		t.Fatalf("after the burst: %d agents, token %+v", len(agents), listed[0])
	}
}

func TestInvalidRequestDoesNotSpendAJoinUse(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	issued := k.joinToken(created.ID, "single", 24, 1)
	for name, request := range map[string]string{"not PEM": "not a certificate request", "two requests": csr(t) + csr(t), "wrong type": strings.ReplaceAll(csr(t), "CERTIFICATE REQUEST", "CERTIFICATE")} {
		expect(t, h.elsewhere().Do("POST", "/agent/v1/join", joinBody(issued.Token, "pod", request)), 400, "CSR_INVALID", name)
	}
	expect(t, h.elsewhere().Do("POST", "/agent/v1/join", joinBody("ABCDE-FGHJK-MNPQR-STVWX", "pod", csr(t))), 400, "TOKEN_INVALID", "enrollment code on the join route")
	expect(t, h.elsewhere().Do("POST", "/agent/v1/enroll", enrollBody(issued.Token, "pod", csr(t))), 400, "CODE_INVALID", "join token on the enrollment route")
	if listed := k.joinTokens(created.ID); listed[0].Uses != 0 || listed[0].Refused != 0 || len(k.agents("")) != 0 || len(actions(h.audit(k.tenant), "join_token.use")) != 0 {
		t.Fatalf("an invalid request left a trace: %+v", listed[0])
	}
	h.join(issued.Token, "pod")
	h.refused(issued.Token, "second use of a single-use token")
}

func TestJoinRateLimitsInTheDatabase(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	live := k.joinToken(created.ID, "live", 24, 0)
	stranger, err := enroll.NewJoinToken()
	if err != nil {
		t.Fatal(err)
	}
	client := h.elsewhere()
	body := joinBody(stranger.Text, "edge", "invalid")
	for i := range 30 {
		if got := client.Do("POST", "/agent/v1/join", body); got.Status != 403 || got.Code() != "ENROLLMENT_REJECTED" {
			t.Fatalf("attempt %d: %d %s", i+1, got.Status, got.Body)
		}
	}
	limited := expect(t, client.Do("POST", "/agent/v1/join", joinBody(live.Token, "edge", csr(t))), 429, "ENROLL_RATE_LIMITED", "thirty-first attempt from one address, with a usable token")
	if limited.Header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After in the rate limit response")
	}
	neighbour := &coretest.Client{T: t, Handler: h.handler, Remote: strings.Replace(client.Remote, "::1]", "::2]", 1)}
	expect(t, neighbour.Do("POST", "/agent/v1/join", body), 429, "ENROLL_RATE_LIMITED", "attempt from within the same /64")
	h.join(live.Token, "pod-elsewhere")
	forged := live.Token[:22] + strings.Repeat("0", 64)
	for i := range 119 {
		if got := h.elsewhere().Do("POST", "/agent/v1/join", joinBody(forged, "edge", csr(t))); got.Status != 403 {
			t.Fatalf("guess %d against one selector: %d %s", i+1, got.Status, got.Body)
		}
	}
	expect(t, h.elsewhere().Do("POST", "/agent/v1/join", joinBody(live.Token, "edge", csr(t))), 429, "ENROLL_RATE_LIMITED", "the selector is limited after 120 attempts, from a fresh address")
	if listed := k.joinTokens(created.ID); listed[0].Uses != 1 || listed[0].Refused != 0 {
		t.Fatalf("forged secrets must not reach the claim step: %+v", listed[0])
	}
	h.clock.Advance(15*time.Minute + time.Second)
	h.join(live.Token, "pod-after-the-window")
	expect(t, client.Do("POST", "/agent/v1/join", body), 403, "ENROLLMENT_REJECTED", "attempt after the window")
}

func (h *harness) stream(tenant coretest.Tenant, site, agent string) {
	h.t.Helper()
	raw := make([]byte, 26)
	if _, err := rand.Read(raw); err != nil {
		h.t.Fatal(err)
	}
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	epoch := "ep_"
	for _, value := range raw {
		epoch += string(alphabet[int(value)%len(alphabet)])
	}
	ctx := context.Background()
	minute := h.app.Now().Truncate(time.Minute)
	err := h.app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO waf.usage_streams (org_id, agent_id, epoch, site_id, first_seen, last_seen, first_minute, last_minute, head_minute) VALUES ($1, $2, $3, $4, $5, $5, $6, $6, $6)",
			tenant.OrgID, agent, epoch, site, h.app.Now(), minute)
		return err
	})
	if err != nil {
		h.t.Fatalf("could not create a usage stream: %v", err)
	}
}

func (k *kit) byName() map[string]agentView {
	out := map[string]agentView{}
	for _, item := range k.agents("") {
		out[item.Name] = item
	}
	return out
}

func TestExpiredIdentitiesAreListedInactiveAndCleanedUp(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	created := k.verifiedSite("shop.example.com")
	issued := k.joinToken(created.ID, "pool", 24, 0)
	gone := h.join(issued.Token, "pod-gone")
	metered := h.join(issued.Token, "pod-metered")
	alive := h.join(issued.Token, "pod-alive")
	withdrawn := h.enroll(k.code(created.ID), "edge-withdrawn")
	h.stream(k.tenant, created.ID, metered.AgentID)
	expect(t, k.client.Do("POST", k.base+"/agents/"+withdrawn.AgentID+"/revoke", map[string]string{"reason": "Machine was returned"}), 200, "", "operator revocation")
	for _, serial := range []string{gone.Serial, metered.Serial, alive.Serial} {
		expect(t, h.withCertificate(serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "first heartbeat")
	}
	h.clock.Advance(25 * 24 * time.Hour)
	renewed := h.credential(expect(t, h.withCertificate(alive.Serial).Do("POST", "/agent/v1/renew", map[string]string{"csr": csr(t)}), 201, "", "renewal on day 25"))
	expect(t, h.withCertificate(renewed.Serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "heartbeat on day 25")
	h.clock.Advance(5*24*time.Hour - time.Second)
	k.relogin()
	for name, item := range k.byName() {
		if item.Inactive {
			t.Fatalf("%s is inactive one second before its certificate expires: %+v", name, item)
		}
	}
	h.clock.Advance(time.Second)
	listed := k.byName()
	if !listed["pod-gone"].Inactive || !listed["pod-metered"].Inactive || listed["pod-alive"].Inactive || listed["edge-withdrawn"].Inactive || listed["edge-withdrawn"].Status != "revoked" || listed["pod-gone"].Status != "active" || listed["pod-gone"].Connected {
		t.Fatalf("list at the expiry instant: %+v", listed)
	}
	if _, err := fleet.Cleanup(context.Background(), h.app, k.tenant.OrgID, time.Hour); err == nil {
		t.Fatal("a retention below one day was accepted")
	}
	h.clock.Advance(12 * time.Hour)
	direct, unscoped := -1, -1
	err := h.app.Tx(context.Background(), k.tenant.OrgID, "", func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), "SELECT waf.agents_retire($1, interval '1 second', 100)", h.app.Now()).Scan(&direct)
	})
	if err != nil || direct != 0 {
		t.Fatalf("the function must not accept a period below one day: removed %d, %v", direct, err)
	}
	err = h.app.System(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), "SELECT waf.agents_retire($1, interval '1 day', 1000)", h.app.Now().Add(365*24*time.Hour)).Scan(&unscoped)
	})
	if err != nil || unscoped != 0 {
		t.Fatalf("the function must do nothing without an organisation: removed %d, %v", unscoped, err)
	}
	if _, err := fleet.Cleanup(context.Background(), h.app, "", 7*24*time.Hour); err == nil {
		t.Fatal("cleanup without an organisation was accepted")
	}
	h.clock.Advance(7*24*time.Hour - 12*time.Hour)
	if removed, err := fleet.Cleanup(context.Background(), h.app, k.tenant.OrgID, 7*24*time.Hour); err != nil || removed != 0 {
		t.Fatalf("cleanup exactly seven days after expiry: %d %v", removed, err)
	}
	k.relogin()
	if len(k.byName()) != 4 {
		t.Fatal("an agent was removed inside the retention period")
	}
	h.clock.Advance(time.Second)
	removed, err := fleet.Cleanup(context.Background(), h.app, k.tenant.OrgID, 7*24*time.Hour)
	if err != nil || removed != 1 {
		t.Fatalf("cleanup after the retention period: %d %v", removed, err)
	}
	k.relogin()
	listed = k.byName()
	if _, found := listed["pod-gone"]; found || len(listed) != 3 {
		t.Fatalf("list after cleanup: %+v", listed)
	}
	if !listed["pod-metered"].Inactive || listed["pod-alive"].Inactive || listed["pod-alive"].Connected || listed["edge-withdrawn"].Status != "revoked" {
		t.Fatalf("cleanup touched an agent it must keep: %+v", listed)
	}
	expired := actions(h.audit(k.tenant), "agent.expire")
	if len(expired) != 1 || expired[0].ActorType != "system" || expired[0].TargetID != gone.AgentID || !strings.Contains(expired[0].Summary, "pod-gone") || !strings.Contains(expired[0].Summary, issued.ID) {
		t.Fatalf("cleanup audit record: %+v", expired)
	}
	if again, err := fleet.Cleanup(context.Background(), h.app, k.tenant.OrgID, 7*24*time.Hour); err != nil || again != 0 {
		t.Fatalf("second cleanup: %d %v", again, err)
	}
	expect(t, h.withCertificate(gone.Serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 403, "AGENT_CERTIFICATE_REJECTED", "heartbeat of a removed agent")
	if tokens := k.joinTokens(created.ID); len(tokens) != 1 || tokens[0].Uses != 3 {
		t.Fatalf("cleanup changed the token: %+v", tokens)
	}
}

func TestCleanupRunsPerOrganisationWhenARetentionIsConfigured(t *testing.T) {
	h := setup(t, func(_ *core.App, deps *fleet.Deps) { deps.Retention = 7 * 24 * time.Hour })
	a, b := h.tenant(), h.tenant()
	siteA, siteB := a.verifiedSite("shop.example.com"), b.verifiedSite("shop.example.com")
	h.join(a.joinToken(siteA.ID, "pool", 24, 0).Token, "pod-a")
	h.join(b.joinToken(siteB.ID, "pool", 24, 0).Token, "pod-b")
	if listed := a.agents(""); len(listed) != 1 || listed[0].Inactive {
		t.Fatalf("list before expiry: %+v", listed)
	}
	h.clock.Advance(37*24*time.Hour + time.Second)
	a.relogin()
	if listed := a.agents(""); len(listed) != 0 {
		t.Fatalf("an identity expired for more than seven days is still listed: %+v", listed)
	}
	if rows := actions(h.audit(a.tenant), "agent.expire"); len(rows) != 1 || rows[0].ActorType != "system" {
		t.Fatalf("cleanup audit records of A: %+v", rows)
	}
	remaining := 0
	ctx := context.Background()
	err := h.app.Tx(ctx, b.tenant.OrgID, b.tenant.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM waf.agents").Scan(&remaining)
	})
	if err != nil || remaining != 1 || len(actions(h.audit(b.tenant), "agent.expire")) != 0 {
		t.Fatalf("the cleanup of A reached organisation B: %d agents, %v", remaining, err)
	}
	b.relogin()
	fresh := h.enroll(b.code(siteB.ID), "edge-b")
	if listed := b.agents(""); len(listed) != 1 || listed[0].ID != fresh.AgentID {
		t.Fatalf("B keeps its expired identity or lost its new agent: %+v", listed)
	}
	if rows := actions(h.audit(b.tenant), "agent.expire"); len(rows) != 1 {
		t.Fatalf("cleanup audit records of B: %+v", rows)
	}
}

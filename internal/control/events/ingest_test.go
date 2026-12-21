package events

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/coretest"
)

func TestIngestDeduplicatesAndRejectsInvalidBatches(t *testing.T) {
	app, _, h := setup(t, 0)
	tenant := coretest.NewTenant(t, app)
	site := coretest.NewSite(t, app, tenant, coretest.Unique("ingest")+".example")
	agent := coretest.NewAgent(t, app, tenant, site)
	owner := coretest.Login(t, app, h, tenant.UserID)
	now := app.Now()
	count := func() int {
		t.Helper()
		return len(list(t, owner, tenant.OrgID, "limit=200").Items)
	}
	batch := []map[string]any{sample(requestID(1), now), sample(requestID(2), now), with(sample(requestID(3), now), "client_address", "", "session_ref", "", "subject_ref", "")}
	var body struct {
		Accepted   int `json:"accepted"`
		Duplicates int `json:"duplicates"`
	}
	got := ingest(t, h, agent, batch...)
	got.JSON(t, &body)
	if got.Status != 202 || body.Accepted != 3 || body.Duplicates != 0 {
		t.Fatalf("first batch: %d %s", got.Status, got.Body)
	}
	got = ingest(t, h, agent, batch...)
	got.JSON(t, &body)
	if got.Status != 202 || body.Accepted != 0 || body.Duplicates != 3 || count() != 3 {
		t.Fatalf("duplicated batch: %d %s rows=%d", got.Status, got.Body, count())
	}
	got = ingest(t, h, agent, sample(requestID(3), now), sample(requestID(4), now), sample(requestID(4), now))
	got.JSON(t, &body)
	if got.Status != 202 || body.Accepted != 1 || body.Duplicates != 2 || count() != 4 {
		t.Fatalf("partially duplicated batch: %d %s", got.Status, got.Body)
	}
	stored := list(t, owner, tenant.OrgID, "limit=200").Items
	for _, item := range stored {
		if item.AgentID != agent.AgentID || item.SiteID != site.SiteID || item.EnvironmentID != site.EnvironmentID {
			t.Fatalf("identity did not come from the certificate: %+v", item)
		}
	}

	invalid := map[string]map[string]any{
		"short request ID":             with(sample(requestID(50), now), "request_id", "tiny"),
		"invalid decision ID":          with(sample(requestID(50), now), "decision_id", "decision ID with spaces"),
		"empty route":                  with(sample(requestID(50), now), "route_id", ""),
		"long route":                   with(sample(requestID(50), now), "route_id", strings.Repeat("r", 101)),
		"route with control character": with(sample(requestID(50), now), "route_id", "a\tb"),
		"invalid mode":                 with(sample(requestID(50), now), "mode", "shadow"),
		"invalid action":               with(sample(requestID(50), now), "action", "drop"),
		"invalid would-be action":      with(sample(requestID(50), now), "would_action", "drop"),
		"invalid origin":               with(sample(requestID(50), now), "origin", "Policy Engine"),
		"invalid severity":             with(sample(requestID(50), now), "severity", "urgent"),
		"invalid reason":               with(sample(requestID(50), now), "reason_code", "policy ok"),
		"low status code":              with(sample(requestID(50), now), "http_status", 99),
		"high status code":             with(sample(requestID(50), now), "http_status", 600),
		"invalid address":              with(sample(requestID(50), now), "client_address", "203.0.113.999"),
		"address with netmask":         with(sample(requestID(50), now), "client_address", "203.0.113.0/24"),
		"uppercase reference":          with(sample(requestID(50), now), "subject_ref", strings.Repeat("A", 64)),
		"short session reference":      with(sample(requestID(50), now), "session_ref", strings.Repeat("a", 63)),
		"malformed time":               with(sample(requestID(50), now), "at", "yesterday"),
		"future time":                  with(sample(requestID(50), now.Add(5*time.Minute+time.Second)), "route_id", sharedRoute),
		"time too old":                 with(sample(requestID(50), now.Add(-7*24*time.Hour-time.Second)), "route_id", sharedRoute),
		"long rule ID":                 with(sample(requestID(50), now), "rule_id", strings.Repeat("k", 201)),
	}
	for name, bad := range invalid {
		got := ingest(t, h, agent, sample(requestID(51), now), bad, sample(requestID(52), now))
		if got.Status != 400 || got.Code() != "EVENT_INVALID" {
			t.Fatalf("%s was accepted: %d %s", name, got.Status, got.Body)
		}
	}
	if count() != 4 {
		t.Fatalf("rows were stored from an invalid batch: %d", count())
	}
	mustIngest(t, h, agent, sample(requestID(60), now.Add(5*time.Minute)), sample(requestID(61), now.Add(-7*24*time.Hour)),
		with(sample(requestID(62), now), "client_address", "2001:db8::1", "rule_id", "crs-949110", "field", "body.card"))
	if count() != 7 {
		t.Fatalf("times at the boundary were not stored: %d", count())
	}
}

func TestIngestIdentityComesOnlyFromCertificate(t *testing.T) {
	app, _, h := setup(t, 0)
	tenant := coretest.NewTenant(t, app)
	site := coretest.NewSite(t, app, tenant, coretest.Unique("identifier")+".example")
	agent := coretest.NewAgent(t, app, tenant, site)
	victim := coretest.NewTenant(t, app)
	victimSite := coretest.NewSite(t, app, victim, coretest.Unique("victim")+".example")
	victimAgent := coretest.NewAgent(t, app, victim, victimSite)
	owner := coretest.Login(t, app, h, tenant.UserID)
	victimOwner := coretest.Login(t, app, h, victim.UserID)
	now := app.Now()
	client := &coretest.Client{T: t, Handler: h, Serial: agent.Serial}
	for field, value := range map[string]string{"org_id": victim.OrgID, "organization_id": victim.OrgID, "site_id": victimSite.SiteID, "agent_id": victimAgent.AgentID, "environment_id": victimSite.EnvironmentID} {
		inside := client.Do("POST", "/agent/v1/events", map[string]any{"events": []map[string]any{with(sample(requestID(1), now), field, value)}})
		outside := client.Do("POST", "/agent/v1/events", map[string]any{field: value, "events": []map[string]any{sample(requestID(1), now)}})
		if inside.Status != 400 || inside.Code() != "JSON_INVALID" || outside.Status != 400 || outside.Code() != "JSON_INVALID" {
			t.Fatalf("field %s was accepted in the body: %d %d", field, inside.Status, outside.Status)
		}
	}
	if n := len(list(t, owner, tenant.OrgID, "").Items) + len(list(t, victimOwner, victim.OrgID, "").Items); n != 0 {
		t.Fatalf("%d rows were stored from a rejected body", n)
	}

	anonymous := &coretest.Client{T: t, Handler: h}
	if got := anonymous.Do("POST", "/agent/v1/events", map[string]any{"events": []map[string]any{sample(requestID(1), now)}}); got.Status != 401 || got.Code() != "AGENT_CERTIFICATE_REQUIRED" {
		t.Fatalf("ingest without certificate: %d %s", got.Status, got.Body)
	}
	unknown := &coretest.Client{T: t, Handler: h, Serial: strings.Repeat("0", 31) + "7"}
	if got := unknown.Do("POST", "/agent/v1/events", map[string]any{"events": []map[string]any{sample(requestID(1), now)}}); got.Status != 403 || got.Code() != "AGENT_CERTIFICATE_REJECTED" {
		t.Fatalf("unknown serial: %d %s", got.Status, got.Body)
	}

	empty := client.Do("POST", "/agent/v1/events", map[string]any{"events": []map[string]any{}})
	if empty.Status != 400 || empty.Code() != "EVENT_COUNT_INVALID" {
		t.Fatalf("empty batch: %d %s", empty.Status, empty.Body)
	}
	many := make([]map[string]any, 0, 501)
	for i := range 501 {
		many = append(many, sample(requestID(1000+i), now))
	}
	if got := ingest(t, h, agent, many...); got.Status != 400 || got.Code() != "EVENT_COUNT_INVALID" {
		t.Fatalf("501 events: %d %s", got.Status, got.Body)
	}
	if n := len(list(t, owner, tenant.OrgID, "").Items); n != 0 {
		t.Fatalf("%d rows were stored from a batch of 501 events", n)
	}
	mustIngest(t, h, agent, many[:500]...)
	if p := list(t, owner, tenant.OrgID, "limit=1000"); len(p.Items) != 200 || p.NextBefore == nil {
		t.Fatalf("limit was not capped at 200: %d", len(p.Items))
	}
	if n := len(list(t, victimOwner, victim.OrgID, "").Items); n != 0 {
		t.Fatalf("%d rows were written to another tenant", n)
	}

	ctx := context.Background()
	err := app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE waf.agent_certificates SET revoked_at = $1, revoke_reason = 'test' WHERE serial = $2", app.Now(), agent.Serial)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := ingest(t, h, agent, sample(requestID(9000), now)); got.Status != 403 || got.Code() != "AGENT_CERTIFICATE_REJECTED" {
		t.Fatalf("revoked certificate: %d %s", got.Status, got.Body)
	}
	if n := len(list(t, owner, tenant.OrgID, "from="+now.Add(-time.Minute).Format(time.RFC3339)+"&limit=200").Items); n != 200 {
		t.Fatalf("row count changed after revocation: %d", n)
	}
}

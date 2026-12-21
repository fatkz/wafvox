package alerts

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"wafcore/internal/control/coretest"
)

const insufficientPrivilege = "42501"

func (f *fixture) rows(org, table string) int {
	f.t.Helper()
	total := 0
	ctx := context.Background()
	err := f.app.Tx(ctx, org, "", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM waf."+table).Scan(&total)
	})
	if err != nil {
		f.t.Fatalf("count of %s failed: %v", table, err)
	}
	return total
}

func (f *fixture) exec(org, query string, args ...any) (int64, string) {
	f.t.Helper()
	var affected int64
	ctx := context.Background()
	err := f.app.Tx(ctx, org, "", func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, query, args...)
		affected = tag.RowsAffected()
		return err
	})
	var failure *pgconn.PgError
	if errors.As(err, &failure) {
		return affected, failure.Code
	}
	if err != nil {
		f.t.Fatalf("statement failed outside the database: %v", err)
	}
	return affected, ""
}

func TestPostgresRowLevelSecurityKeepsOrganisationsApart(t *testing.T) {
	f := postgresFixture(t)
	hook := f.hook(f.orgA, "https://hooks.example.com/one", true)
	alerts, _ := f.raise(f.orgA, f.base, []string{ChannelWebhook, ChannelEmail}, "refusal_series:checkout")
	rule := f.ruleOf(f.orgA, KindRefusalSeries)
	for _, table := range alertTables {
		if own := f.rows(f.orgA, table); own < 1 {
			t.Fatalf("%s: the owning organisation sees %d rows", table, own)
		}
		if foreign := f.rows(f.orgB, table); foreign != 0 {
			t.Fatalf("%s: another organisation sees %d rows", table, foreign)
		}
		if anonymous := f.rows("", table); anonymous != 0 {
			t.Fatalf("%s: a connection without an organisation sees %d rows", table, anonymous)
		}
	}
	writes := map[string][]any{
		"UPDATE waf.alert_state SET last_slot = 0 WHERE org_id = $1":                        {f.orgA},
		"UPDATE waf.alert_rules SET enabled = false WHERE id = $1":                          {rule.ID},
		"DELETE FROM waf.alert_rules WHERE org_id = $1":                                     {f.orgA},
		"UPDATE waf.alerts SET muted_until = now() + interval '1 day' WHERE id = $1":        {alerts[0].ID},
		"DELETE FROM waf.alerts":                                                            {},
		"UPDATE waf.alert_endpoints SET target = 'collector.example.net:443' WHERE id = $1": {hook.ID},
		"DELETE FROM waf.alert_endpoints WHERE id = $1":                                     {hook.ID},
		"UPDATE waf.alert_deliveries SET state = 'queued', next_attempt_at = now()":         {},
		"DELETE FROM waf.alert_deliveries":                                                  {},
		"UPDATE waf.alerts SET org_id = $1 WHERE org_id = $2":                               {f.orgB, f.orgA},
	}
	for query, args := range writes {
		for _, org := range []string{f.orgB, ""} {
			if affected, code := f.exec(org, query, args...); affected != 0 || code != "" {
				t.Fatalf("%q as %q changed %d rows (state %s)", query, org, affected, code)
			}
		}
	}
	inserts := map[string][]any{
		"INSERT INTO waf.alert_state (org_id) VALUES ($1)": {f.orgA},
		`INSERT INTO waf.alert_rules (id, org_id, kind, severity, cooldown_seconds, resolve_after, channels, created_at, updated_at)
			VALUES ('rul_0000000000000000000000000Z', $1, 'usage_gap', 'info', 600, 2, ARRAY['in_app'], now(), now())`: {f.orgA},
		`INSERT INTO waf.alert_endpoints (id, org_id, target, sealed_url, url_digest, sealed_secret, created_at, updated_at)
			VALUES ('whk_0000000000000000000000000Z', $1, 'collector.example.net:443', decode(repeat('cd', 40), 'hex'), decode(repeat('ef', 32), 'hex'), decode(repeat('ab', 40), 'hex'), now(), now())`: {f.orgA},
		`INSERT INTO waf.alerts (id, org_id, rule_id, kind, severity, finding_key, first_seen, last_seen, opened_at)
			VALUES ('alt_0000000000000000000000000Z', $1, $2, 'refusal_series', 'info', 'refusal_series:forged', now(), now(), now())`: {f.orgA, rule.ID},
		`INSERT INTO waf.alert_deliveries (id, org_id, endpoint_id, channel, event, state, created_at, next_attempt_at, expires_at)
			VALUES ('dlv_0000000000000000000000000Z', $1, $2, 'webhook', 'test', 'queued', now(), now(), now() + interval '1 hour')`: {f.orgA, hook.ID},
	}
	for query, args := range inserts {
		if _, code := f.exec(f.orgB, query, args...); code != insufficientPrivilege {
			t.Fatalf("%q as another organisation ended with state %q, expected a refusal by row-level security", query, code)
		}
	}
	if _, code := f.exec(f.orgB, `INSERT INTO waf.alerts (id, org_id, rule_id, kind, severity, finding_key, first_seen, last_seen, opened_at)
		VALUES ('alt_0000000000000000000000000Y', $1, $2, 'refusal_series', 'info', 'refusal_series:forged', now(), now(), now())`, f.orgB, rule.ID); code == "" {
		t.Fatal("an alert must not be attached to the rule of another organisation")
	}
	if _, code := f.exec(f.orgA, `INSERT INTO waf.alerts (id, org_id, rule_id, kind, severity, finding_key, first_seen, last_seen, opened_at)
		VALUES ('alt_0000000000000000000000000X', $1, $2, 'refusal_series', 'info', 'refusal_series:checkout', now(), now(), now())`, f.orgA, rule.ID); code == "" {
		t.Fatal("the database itself must refuse a second firing alert for one rule and key")
	}
	if left := f.log(f.orgA, DeliveryFilter{State: DeliveryQueued}); len(left) != 1 {
		t.Fatalf("the refused statements must leave the queued delivery alone, got %d", len(left))
	}
}

func TestPostgresFunctionsWorkWithoutAnOrganisationOnly(t *testing.T) {
	f := postgresFixture(t)
	f.hook(f.orgA, "https://hooks.example.com/one", true)
	f.raise(f.orgA, f.base, []string{ChannelWebhook}, "refusal_series:checkout")
	ctx := context.Background()
	listed := func(org string) int {
		total := 0
		err := f.app.Tx(ctx, org, "", func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT count(*) FROM waf.alert_organizations(true)").Scan(&total)
		})
		if err != nil {
			t.Fatalf("organisation list failed: %v", err)
		}
		return total
	}
	if listed("") < 2 {
		t.Fatalf("the evaluator should see the active organisations, got %d", listed(""))
	}
	if got := listed(f.orgB); got != 0 {
		t.Fatalf("a request scoped to an organisation must not list organisations, got %d", got)
	}
	claimed := 0
	err := f.app.Tx(ctx, f.orgB, "", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM waf.alert_claim($1, '1 minute', 10, 10, 10, 5)", f.base).Scan(&claimed)
	})
	if err != nil || claimed != 0 {
		t.Fatalf("a request scoped to an organisation must not claim deliveries: %d %v", claimed, err)
	}
	var removed int64
	err = f.app.Tx(ctx, f.orgB, "", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.alert_cleanup($1, '0 seconds') + waf.alert_purge_deleted()", f.base.Add(100*24*time.Hour)).Scan(&removed)
	})
	if err != nil || removed != 0 {
		t.Fatalf("a request scoped to an organisation must not sweep: %d %v", removed, err)
	}
	if job := f.claim(f.base, wide); job == nil || job.Delivery.Org != f.orgA {
		t.Fatalf("the delivery should still be claimable by the dispatcher: %+v", job)
	}
	capped := f.vacant()
	if f.organisations(false)[capped] {
		t.Fatal("an organisation without a site, a firing alert or a spending cap belongs to no ordinary round")
	}
	if _, code := f.exec(capped, "INSERT INTO waf.ai_settings (org_id, limits, monthly_cap_nano) VALUES ($1, '{}'::jsonb, 0)", capped); code != "" {
		t.Fatalf("settings row could not be written: %s", code)
	}
	if f.organisations(false)[capped] {
		t.Fatal("a spending cap of zero is no cap")
	}
	if _, code := f.exec(capped, "UPDATE waf.ai_settings SET monthly_cap_nano = 5000000000 WHERE org_id = $1", capped); code != "" {
		t.Fatalf("settings row could not be changed: %s", code)
	}
	if !f.organisations(false)[capped] || !f.organisations(true)[capped] {
		t.Fatal("an organisation with a spending cap must stay in the ordinary rounds")
	}
}

func TestPostgresFleetReadsAgentsOfOneOrganisation(t *testing.T) {
	f := postgresFixture(t)
	ctx := context.Background()
	one := coretest.Tenant{OrgID: f.orgA, UserID: f.actorA.UserID}
	two := coretest.Tenant{OrgID: f.orgB, UserID: f.actorB.UserID}
	placeA, placeB := coretest.NewSite(t, f.app, one, "shop.example.com"), coretest.NewSite(t, f.app, two, "shop.example.com")
	active, revoked, foreign := coretest.NewAgent(t, f.app, one, placeA), coretest.NewAgent(t, f.app, one, placeA), coretest.NewAgent(t, f.app, two, placeB)
	seen := f.app.Now().Add(-25 * time.Minute)
	err := f.app.Tx(ctx, f.orgA, "", func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE waf.agents SET last_seen_at = $2 WHERE id = $1", active.AgentID, seen); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE waf.agents SET status = 'revoked', revoked_at = now() WHERE id = $1", revoked.AgentID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	fleet := NewPostgresFleet(f.app)
	found, err := fleet.Agents(ctx, f.orgA)
	if err != nil || len(found) != 1 {
		t.Fatalf("only the active agent of the organisation should be read: %+v %v", found, err)
	}
	record := found[0]
	if record.AgentID != active.AgentID || record.SiteID != placeA.SiteID || !record.LastSeen.Equal(seen) || record.EnrolledAt.IsZero() || !record.CertificateNotAfter.Equal(active.NotAfter) {
		t.Fatalf("the agent should be read with its heartbeat and the end of its certificate: %+v", record)
	}
	others, err := fleet.Agents(ctx, f.orgB)
	if err != nil || len(others) != 1 || others[0].AgentID != foreign.AgentID || !others[0].LastSeen.IsZero() {
		t.Fatalf("the other organisation should read its own agent, which never reported: %+v %v", others, err)
	}
	silent, ok := findingFor(t, AgentSilent(fleet), f.orgA, "agent_silent:"+active.AgentID, f.app.Now())
	if !ok || silent.Numbers["silent_minutes"] != 25 {
		t.Fatalf("the source should report the silent agent from the tables: %+v", silent)
	}
	expiring, ok := findingFor(t, CertificateExpiry(fleet), f.orgA, "agent_certificate:"+active.AgentID, f.app.Now())
	if !ok || expiring.Numbers["days_left"] != 1 {
		t.Fatalf("the source should report the certificate that ends in a day: %+v", expiring)
	}
}

func (f *fixture) dump(org string) string {
	f.t.Helper()
	ctx := context.Background()
	out := ""
	err := f.app.Tx(ctx, org, "", func(tx pgx.Tx) error {
		for _, table := range append([]string{"audit_log"}, alertTables...) {
			text := ""
			if err := tx.QueryRow(ctx, "SELECT coalesce(jsonb_agg(to_jsonb(t))::text, '[]') FROM waf."+table+" t").Scan(&text); err != nil {
				return err
			}
			out += table + " " + text + "\n"
		}
		return nil
	})
	if err != nil {
		f.t.Fatalf("rows could not be dumped: %v", err)
	}
	return out
}

func TestPostgresRowsNeverHoldTheAddressInClear(t *testing.T) {
	f := postgresFixture(t)
	ctx := context.Background()
	clock := &fakeClock{now: f.base}
	feed := &feedFake{items: map[string][]Finding{}, errs: map[string]error{}}
	resolver := &fakeResolver{hosts: map[string][]netip.Addr{}, script: map[string][][]netip.Addr{}, calls: map[string]int{}}
	resolver.point("hooks.example.com", "93.184.216.34")
	dials := &dialLog{refuse: true}
	svc, err := New(Deps{
		Store: f.store, Clock: clock, Feeds: []Feed{{Name: "signals", Kinds: []string{KindRefusalSeries}, Source: feed}},
		SecretKey: keyMaterial(), Resolver: resolver, Dial: dials.dial, Interval: interval,
	})
	if err != nil {
		t.Fatal(err)
	}
	pathMark, queryMark := marks()
	address := "https://hooks.example.com/in/" + pathMark + "?key=" + queryMark
	created, err := svc.CreateEndpoint(ctx, f.actorA, EndpointInput{URL: address})
	if err != nil || created.Target != "hooks.example.com:443" || created.URL != "https://hooks.example.com/***" {
		t.Fatalf("endpoint should be created with a clear target only: %+v %v", created.EndpointView, err)
	}
	_, err = svc.CreateEndpoint(ctx, f.actorA, EndpointInput{URL: "https://HOOKS.example.com:443/in/" + pathMark + "?key=" + queryMark})
	wantCode(t, err, "WEBHOOK_DUPLICATE")
	if _, err := svc.CreateEndpoint(ctx, f.actorB, EndpointInput{URL: address}); err != nil {
		t.Fatalf("the same address in another organisation should be accepted: %v", err)
	}
	second, err := svc.CreateEndpoint(ctx, f.actorA, EndpointInput{URL: address + "-second"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.UpdateEndpoint(ctx, f.actorA, second.ID, EndpointPatch{URL: ptr(address)})
	wantCode(t, err, "WEBHOOK_DUPLICATE")
	feed.set(f.orgA, Finding{Key: "refusal_series:checkout", Kind: KindRefusalSeries, Numbers: map[string]float64{"blocked_security": 60}})
	if outcome, err := svc.EvaluateOrg(ctx, f.orgA); err != nil || !outcome.Applied || outcome.Queued != 2 {
		t.Fatalf("evaluation should queue one delivery per endpoint: %+v %v", outcome, err)
	}
	if found, err := svc.DeliverNext(ctx); err != nil || !found {
		t.Fatalf("a delivery should be attempted: %v %v", found, err)
	}
	if seen := dials.seen(); len(seen) != 1 || seen[0] != "93.184.216.34:443" {
		t.Fatalf("the sender should open the sealed address from the row and connect to its checked address: %v", seen)
	}
	if result, err := svc.TestEndpoint(ctx, f.actorA, created.ID); err != nil || result.State != DeliveryFailed || result.ErrorClass != ErrorConnection {
		t.Fatalf("a test delivery should reach the dial step: %+v %v", result, err)
	}
	if _, err := svc.UpdateEndpoint(ctx, f.actorA, created.ID, EndpointPatch{URL: ptr("https://hooks.example.com:8443/in/" + pathMark + "-moved?key=" + queryMark)}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RotateSecret(ctx, f.actorA, created.ID); err != nil {
		t.Fatal(err)
	}
	dump := f.dump(f.orgA)
	for _, expected := range []string{created.ID, "hooks.example.com:8443", "alert.webhook_create", "alert.webhook_update", "alert.webhook_test", "connection_failed", "sealed_url", "url_digest"} {
		if !strings.Contains(dump, expected) {
			t.Fatalf("the dump should contain %q to be a meaningful dump of the rows: %s", expected, dump)
		}
	}
	for _, piece := range []string{pathMark, queryMark, "key=", "/in/", "moved", "https://"} {
		if strings.Contains(dump, piece) || strings.Contains(dump, hex.EncodeToString([]byte(piece))) {
			t.Fatalf("no row may contain %q, a part of the address, in clear or as bytes", piece)
		}
	}
	if _, code := f.exec(f.orgA, `INSERT INTO waf.alert_endpoints (id, org_id, target, sealed_url, url_digest, sealed_secret, created_at, updated_at)
		SELECT 'whk_0000000000000000000000000Z', e.org_id, e.target, e.sealed_url, e.url_digest, e.sealed_secret, now(), now() FROM waf.alert_endpoints e WHERE e.id = $1`, created.ID); code != "23505" {
		t.Fatalf("the database itself must refuse a second row with the digest of an existing address, got state %q", code)
	}
	if _, code := f.exec(f.orgA, "UPDATE waf.alert_endpoints SET target = 'Hooks.Example.com:443/in' WHERE id = $1", created.ID); code == "" {
		t.Fatal("the database itself must refuse a target that is more than host and port")
	}
}

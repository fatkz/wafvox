package fleet_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/agentcmd/probe"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/fleet"
	"wafcore/internal/control/manage"
)

type connectionHarness struct {
	*harness
	public ed25519.PublicKey
}

func connectionSetup(t *testing.T) *connectionHarness {
	t.Helper()
	h := setup(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := h.handler.(*http.ServeMux)
	fleet.RegisterConnection(mux, mux, h.app, fleet.ConnectionDeps{Signer: private, Settle: time.Second})
	manage.Register(nil, mux, h.app, manage.Deps{Wait: time.Second, Poll: 20 * time.Millisecond})
	return &connectionHarness{harness: h, public: public}
}

type connectionAgent struct {
	client *coretest.Client
	id     string
}

func (h *connectionHarness) connectionAgent(k *kit, site string) connectionAgent {
	h.t.Helper()
	agent := h.enroll(k.code(site), "edge-1")
	client := h.withCertificate(agent.Serial)
	expect(h.t, client.Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "heartbeat")
	return connectionAgent{client: client, id: agent.AgentID}
}

type connectionTestView struct {
	ID          string `json:"id"`
	State       string `json:"state"`
	FailureCode string `json:"failure_code"`
	Counter     bool   `json:"counter"`
	Result      *struct {
		Requests []struct {
			Kind    string `json:"kind"`
			Arrived bool   `json:"arrived"`
			Passed  bool   `json:"passed"`
			Origin  struct {
				Kind  string `json:"kind"`
				Delta *int64 `json:"delta"`
			} `json:"origin"`
		} `json:"requests"`
	} `json:"result"`
}

type connectionCommand struct {
	ID      string          `json:"id"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
}

func (h *connectionHarness) connectionPull(agent connectionAgent) (connectionCommand, probe.Order) {
	h.t.Helper()
	var batch struct {
		Commands []connectionCommand `json:"commands"`
	}
	expect(h.t, agent.client.Do("POST", "/agent/v1/commands/sync", map[string]any{"results": []any{}, "wait_seconds": 0}), 200, "", "command sync").JSON(h.t, &batch)
	if len(batch.Commands) != 1 || batch.Commands[0].Kind != probe.CommandKind {
		h.t.Fatalf("expected one connection probe command: %+v", batch.Commands)
	}
	var order probe.Order
	if err := json.Unmarshal(batch.Commands[0].Payload, &order); err != nil {
		h.t.Fatal(err)
	}
	return batch.Commands[0], order
}

func (h *connectionHarness) connectionAnswer(agent connectionAgent, command connectionCommand, report probe.Report) {
	h.t.Helper()
	result := map[string]any{"id": command.ID, "ok": true, "result": report}
	expect(h.t, agent.client.Do("POST", "/agent/v1/commands/sync", map[string]any{"results": []any{result}, "wait_seconds": 0}), 200, "", "command result")
}

func connectionArrival(token, kind string) probe.Arrival {
	if kind == probe.KindAllow {
		return probe.Arrival{Token: token, Entry: probe.EntryNginx, BodyIntact: true, Applied: "allow", Action: "allow", WouldAction: "allow", Status: 201, Forwarded: true, Markers: []string{}}
	}
	return probe.Arrival{Token: token, Entry: probe.EntryNginx, BodyIntact: true, Applied: "block", Action: "block", WouldAction: "block", ReasonCode: probe.ReasonRefused, Status: 403, Markers: []string{}}
}

func connectionReport(allowDelta int64) probe.Report {
	before := int64(10)
	return probe.Report{Entry: "x:443", Dialed: "resolved", Counter: "read",
		Allow:  probe.Seen{Status: 201, CounterBefore: new(before), CounterAfter: new(before + allowDelta), Markers: []string{}},
		Refuse: probe.Seen{Status: 403, Code: probe.ReasonRefused, CounterBefore: new(before + allowDelta), CounterAfter: new(before + allowDelta), Markers: []string{}}}
}

func connectionReady(k *kit, site string) bool {
	k.h.t.Helper()
	var out struct {
		EnforcementReady bool `json:"enforcement_ready"`
	}
	expect(k.h.t, k.client.Do("GET", k.base+"/sites/"+site, nil), 200, "", "site read").JSON(k.h.t, &out)
	return out.EnforcementReady
}

func connectionConnector(k *kit, site string, report string) {
	k.h.t.Helper()
	ctx := context.Background()
	err := k.h.app.Tx(ctx, k.tenant.OrgID, k.tenant.UserID, func(tx pgx.Tx) error {
		now := k.h.app.Now()
		id := ""
		err := tx.QueryRow(ctx, `INSERT INTO waf.connectors (org_id, site_id, slug, provider, name, created_by, created_at, updated_at)
			VALUES ($1, $2, 'edge-firewall', 'cloudflare', 'Edge firewall', $3, $4, $4)
			ON CONFLICT (site_id, slug) DO UPDATE SET updated_at = EXCLUDED.updated_at RETURNING id::text`, k.tenant.OrgID, site, k.tenant.UserID, now).Scan(&id)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO waf.connector_versions (connector_id, org_id, version, mode, scope, settings, report, tested_at, created_by, created_at)
			VALUES ($1, $2, 1, 'dry_run', '{}', '{}', $3::jsonb, $4, $5, $4)
			ON CONFLICT (connector_id, version) DO UPDATE SET report = EXCLUDED.report, tested_at = EXCLUDED.tested_at`, id, k.tenant.OrgID, report, now, k.tenant.UserID)
		return err
	})
	if err != nil {
		k.h.t.Fatalf("could not store the connector test: %v", err)
	}
}

func connectionConfigure(k *kit, site string) {
	k.h.t.Helper()
	expect(k.h.t, k.client.Do("PUT", k.base+"/sites/"+site+"/connection", map[string]any{
		"probe_path": "/orders", "probe_body": `{"sku":"p-7","quantity":1}`, "counter_url": "https://origin.internal:9443/__test/counter", "declared": []string{"cdn"},
	}), 200, "", "connection settings")
}

func TestConnectionTestProvesRoutingAndMarksTheSiteReady(t *testing.T) {
	h := connectionSetup(t)
	k := h.tenant()
	site := k.verifiedSite(coretest.Unique("shop") + ".example.com")
	agent := h.connectionAgent(k, site.ID)
	path := k.base + "/sites/" + site.ID
	expect(t, k.client.Do("POST", path+"/connection-tests", nil), 409, "PROBE_NOT_CONFIGURED", "test without a probe request")
	expect(t, k.client.Do("PUT", path+"/connection", map[string]any{"counter_url": "https://elsewhere.example/count"}), 400, "COUNTER_URL_INVALID", "counter outside the origin")
	expect(t, k.client.Do("PUT", path+"/connection", map[string]any{"probe_path": "https://elsewhere.example/x"}), 400, "PROBE_PATH_INVALID", "absolute probe path")
	expect(t, k.client.Do("PUT", path+"/connection", map[string]any{"listener_port": 22}), 400, "LISTENER_INVALID", "privileged listener")
	connectionConfigure(k, site.ID)
	var started connectionTestView
	expect(t, k.client.Do("POST", path+"/connection-tests", nil), 202, "", "test start").JSON(t, &started)
	if started.State != "running" || !started.Counter {
		t.Fatalf("started test: %+v", started)
	}
	expect(t, k.client.Do("POST", path+"/connection-tests", nil), 409, "CONNECTION_TEST_RUNNING", "second concurrent test")
	command, order := h.connectionPull(agent)
	if order.Path != "/orders" || order.Port != 443 || order.CounterURL == "" {
		t.Fatalf("order: %+v", order)
	}
	for _, shot := range []probe.Shot{order.Allow, order.Refuse} {
		if _, err := probe.Verify(h.public, shot.Token, site.ID, h.clock.Now()); err != nil {
			t.Fatalf("the probe token is not signed for this site: %v", err)
		}
	}
	other := h.tenant()
	foreignSite := other.verifiedSite(coretest.Unique("shop") + ".example.com")
	foreign := h.connectionAgent(other, foreignSite.ID)
	expect(t, foreign.client.Do("POST", "/agent/v1/connection/arrivals", connectionArrival(order.Allow.Token, probe.KindAllow)), 404, "PROBE_UNKNOWN", "arrival at an agent of another tenant")
	expect(t, agent.client.Do("POST", "/agent/v1/connection/arrivals", connectionArrival(order.Allow.Token, probe.KindAllow)), 200, "", "allowed arrival")
	expect(t, agent.client.Do("POST", "/agent/v1/connection/arrivals", connectionArrival(order.Allow.Token, probe.KindAllow)), 409, "PROBE_USED", "replayed token")
	expect(t, agent.client.Do("POST", "/agent/v1/connection/arrivals", connectionArrival(order.Refuse.Token, probe.KindRefuse)), 200, "", "refused arrival")
	h.connectionAnswer(agent, command, connectionReport(1))
	var done connectionTestView
	expect(t, k.client.Do("GET", path+"/connection-tests/"+started.ID, nil), 200, "", "test read").JSON(t, &done)
	if done.State != "passed" || done.Result == nil || len(done.Result.Requests) != 2 || !done.Result.Requests[0].Arrived || *done.Result.Requests[0].Origin.Delta != 1 || done.Result.Requests[0].Origin.Kind != "counter" {
		t.Fatalf("finished test: %+v", done)
	}
	if !connectionReady(k, site.ID) {
		t.Fatal("a green connection test did not mark the site ready")
	}
	connectionConnector(k, site.ID, `{"reachable": true, "authorized": true, "missing": ["zone.write"], "scope_ok": true}`)
	var view struct {
		Readiness struct {
			Ready      bool `json:"ready"`
			Connection bool `json:"connection"`
			Connectors bool `json:"connectors"`
		} `json:"readiness"`
	}
	expect(t, k.client.Do("GET", path+"/connection", nil), 200, "", "connection read").JSON(t, &view)
	if connectionReady(k, site.ID) || view.Readiness.Ready || view.Readiness.Connectors || !view.Readiness.Connection {
		t.Fatalf("a failing read-only connector test must clear readiness live: %+v", view)
	}
	h.clock.Advance(time.Second)
	connectionConnector(k, site.ID, `{"reachable": true, "authorized": true, "missing": [], "scope_ok": true}`)
	if !connectionReady(k, site.ID) {
		t.Fatal("a green read-only connector test must restore readiness")
	}
	expect(t, other.client.Do("GET", other.base+"/sites/"+site.ID+"/connection", nil), 404, "SITE_UNKNOWN", "another tenant reads the connection")
	expect(t, other.client.Do("GET", other.base+"/sites/"+site.ID+"/connection-tests/"+started.ID, nil), 404, "SITE_UNKNOWN", "another tenant reads the test")
	expect(t, other.client.Do("GET", other.base+"/sites/"+site.ID+"/coverage", nil), 404, "SITE_UNKNOWN", "another tenant reads the coverage")
	seen := map[string]bool{}
	for _, row := range h.audit(k.tenant) {
		seen[row.Action] = true
	}
	for _, action := range []string{"site.connection_update", "site.connection_test", "site.connection_result"} {
		if !seen[action] {
			t.Errorf("audit record %s is missing", action)
		}
	}

	h.clock.Advance(time.Second)
	var second connectionTestView
	expect(t, k.client.Do("POST", path+"/connection-tests", nil), 202, "", "second test").JSON(t, &second)
	command, order = h.connectionPull(agent)
	expect(t, agent.client.Do("POST", "/agent/v1/connection/arrivals", connectionArrival(order.Allow.Token, probe.KindAllow)), 200, "", "allowed arrival")
	expect(t, agent.client.Do("POST", "/agent/v1/connection/arrivals", connectionArrival(order.Refuse.Token, probe.KindRefuse)), 200, "", "refused arrival")
	h.connectionAnswer(agent, command, connectionReport(0))
	expect(t, k.client.Do("GET", path+"/connection-tests/"+second.ID, nil), 200, "", "test read").JSON(t, &second)
	if second.State != "failed" || second.FailureCode != "ORIGIN_COUNTER_UNCHANGED" {
		t.Fatalf("an unchanged origin counter must fail the test: %+v", second)
	}
	if connectionReady(k, site.ID) {
		t.Fatal("a failed connection test left the site ready")
	}
}

func TestConnectionTestWithoutArrivalNeverMakesTheSiteReady(t *testing.T) {
	h := connectionSetup(t)
	k := h.tenant()
	site := k.verifiedSite(coretest.Unique("shop") + ".example.com")
	agent := h.connectionAgent(k, site.ID)
	connectionConfigure(k, site.ID)
	var started connectionTestView
	expect(t, k.client.Do("POST", k.base+"/sites/"+site.ID+"/connection-tests", nil), 202, "", "test start").JSON(t, &started)
	command, _ := h.connectionPull(agent)
	h.connectionAnswer(agent, command, connectionReport(1))
	h.clock.Advance(2 * time.Second)
	var done connectionTestView
	expect(t, k.client.Do("GET", k.base+"/sites/"+site.ID+"/connection-tests/"+started.ID, nil), 200, "", "test read").JSON(t, &done)
	if done.State != "failed" || done.FailureCode != "NOT_ARRIVED" {
		t.Fatalf("an agent heartbeat without arrival is not a proof: %+v", done)
	}
	if connectionReady(k, site.ID) {
		t.Fatal("the site became ready without arrival evidence")
	}
}

func TestConnectionTestNeedsVerificationPermissionAndAnAgent(t *testing.T) {
	h := connectionSetup(t)
	k := h.tenant()
	site := k.verifiedSite(coretest.Unique("shop") + ".example.com")
	connectionConfigure(k, site.ID)
	path := k.base + "/sites/" + site.ID + "/connection-tests"
	expect(t, k.client.Do("POST", path, nil), 503, "AGENT_UNAVAILABLE", "no connected agent")
	viewer := k.member("read_only")
	expect(t, viewer.Do("POST", path, nil), 403, "", "read-only member starts a test")
	expect(t, viewer.Do("GET", k.base+"/sites/"+site.ID+"/connection", nil), 200, "", "read-only member reads the settings")
}

func TestCoverageSeparatesSourcesRoutesAndUnseenReasons(t *testing.T) {
	h := connectionSetup(t)
	k := h.tenant()
	site := k.verifiedSite(coretest.Unique("shop") + ".example.com")
	agent := h.connectionAgent(k, site.ID)
	connectionConfigure(k, site.ID)
	expect(t, agent.client.Do("POST", "/agent/v1/connection/traffic", map[string]any{"epoch": "ep_one", "counts": map[string]int{"nginx": 5, "adapter": 2}}), 200, "", "traffic report")
	expect(t, agent.client.Do("POST", "/agent/v1/connection/traffic", map[string]any{"epoch": "ep_one", "counts": map[string]int{"nginx": 8, "adapter": 2}}), 200, "", "traffic report")
	expect(t, agent.client.Do("POST", "/agent/v1/connection/traffic", map[string]any{"epoch": "ep_one", "counts": map[string]int{"bogus": 1}}), 400, "TRAFFIC_INVALID", "unknown entry")
	var out struct {
		Sources []struct {
			Entry    string `json:"entry"`
			AgentID  string `json:"agent_id"`
			Requests int64  `json:"requests"`
		} `json:"sources"`
		Entries map[string]int64 `json:"entries"`
		Routes  struct {
			Defined int `json:"defined"`
		} `json:"routes"`
		Unseen []struct {
			Reason   string `json:"reason"`
			Declared bool   `json:"declared"`
			Source   string `json:"source"`
		} `json:"unseen"`
	}
	expect(t, k.client.Do("GET", k.base+"/sites/"+site.ID+"/coverage", nil), 200, "", "coverage").JSON(t, &out)
	if out.Entries["nginx"] != 8 || out.Entries["adapter"] != 2 || len(out.Sources) != 2 || out.Sources[0].AgentID != agent.id {
		t.Fatalf("sources: %+v", out)
	}
	if out.Routes.Defined != 0 || len(out.Unseen) != 4 {
		t.Fatalf("routes and reasons: %+v", out)
	}
	for _, item := range out.Unseen {
		if item.Declared != (item.Reason == "cdn") || item.Declared && item.Source != "declared" {
			t.Errorf("reason %+v", item)
		}
	}
}

package stage17

import (
	"net/http"
	"testing"
	"time"

	"wafcore/tests/kit"
)

const (
	connectionHost    = "shop.example.com"
	connectionCounter = "https://shop:9443/__test/counter"
	connectionBody    = `{"sku":"ABC-1234","quantity":1}`
)

type connectionStackTest struct {
	ID          string `json:"id"`
	State       string `json:"state"`
	FailureCode string `json:"failure_code"`
	Result      *struct {
		Entry    string `json:"entry"`
		Dialed   string `json:"dialed"`
		Counter  string `json:"counter"`
		Requests []struct {
			Kind         string   `json:"kind"`
			Sent         bool     `json:"sent"`
			Arrived      bool     `json:"arrived"`
			BodyIntact   bool     `json:"body_intact"`
			Applied      string   `json:"applied"`
			ReasonCode   string   `json:"reason_code"`
			AgentStatus  int      `json:"agent_status"`
			ClientStatus int      `json:"client_status"`
			Problems     []string `json:"problems"`
			Passed       bool     `json:"passed"`
			Origin       struct {
				Kind  string `json:"kind"`
				Delta *int64 `json:"delta"`
			} `json:"origin"`
		} `json:"requests"`
	} `json:"result"`
}

func connectionStackCreated(t *testing.T, reply kit.Reply) string {
	t.Helper()
	if reply.Status != http.StatusCreated {
		t.Fatalf("creation: %d %s", reply.Status, reply.Body)
	}
	var out struct {
		ID   string `json:"id"`
		Code string `json:"code"`
	}
	kit.JSON(t, reply, &out)
	if out.ID != "" {
		return out.ID
	}
	return out.Code
}

func connectionStackSite(t *testing.T) *kit.Lab {
	t.Helper()
	lab := kit.NewLab(t, "test")
	panel := lab.Panel
	site := connectionStackCreated(t, panel.Do("POST", panel.Org("/environments/"+lab.Environment+"/sites"), map[string]string{
		"name": "entry", "hostname": connectionHost, "profile": "inline", "origin_url": "https://shop:8443", "origin_server_name": "shop",
	}))
	if reply := panel.Do("POST", panel.Org("/sites/"+site+"/verify"), map[string]string{"method": "local_demo"}); reply.Status != http.StatusOK {
		t.Fatalf("site verification: %d %s", reply.Status, reply.Body)
	}
	code := connectionStackCreated(t, panel.Do("POST", panel.Org("/sites/"+site+"/enrollment-codes"), map[string]string{}))
	reply := lab.Admin("POST", "/__test/enroll", map[string]string{"code": code})
	if reply.Status != http.StatusOK {
		t.Fatalf("lab agent enrollment: %d %s", reply.Status, reply.Body)
	}
	var enrolled struct {
		AgentID string `json:"agent_id"`
	}
	kit.JSON(t, reply, &enrolled)
	entry := *lab
	entry.Site, entry.Hostname, entry.AgentID = site, connectionHost, enrolled.AgentID
	entry.Await("lab agent attached to the entry site", func(s kit.PolicyStatus) bool { return s.AgentID == entry.AgentID && s.SiteID == site })
	connected := false
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline) && !connected; time.Sleep(time.Second) {
		var agents []struct {
			Connected bool `json:"connected"`
		}
		if reply := panel.Do("GET", panel.Org("/agents?site="+site), nil); reply.Status == http.StatusOK {
			kit.JSON(t, reply, &agents)
			connected = len(agents) > 0 && agents[0].Connected
		}
	}
	if !connected {
		t.Fatal("the lab agent did not connect to the entry site")
	}
	return &entry
}

func connectionStackSettings(t *testing.T, lab *kit.Lab, settings map[string]any) {
	t.Helper()
	if reply := lab.Panel.Do("PUT", lab.Panel.Org("/sites/"+lab.Site+"/connection"), settings); reply.Status != http.StatusOK {
		t.Fatalf("connection settings: %d %s", reply.Status, reply.Body)
	}
}

func connectionStackRun(t *testing.T, lab *kit.Lab) connectionStackTest {
	t.Helper()
	panel := lab.Panel
	var started connectionStackTest
	reply := panel.Do("POST", panel.Org("/sites/"+lab.Site+"/connection-tests"), nil)
	if reply.Status != http.StatusAccepted {
		t.Fatalf("connection test start: %d %s", reply.Status, reply.Body)
	}
	kit.JSON(t, reply, &started)
	done := started
	for deadline := time.Now().Add(100 * time.Second); time.Now().Before(deadline) && done.State == "running"; time.Sleep(time.Second) {
		reply := panel.Do("GET", panel.Org("/sites/"+lab.Site+"/connection-tests/"+started.ID), nil)
		if reply.Status != http.StatusOK {
			t.Fatalf("connection test read: %d %s", reply.Status, reply.Body)
		}
		kit.JSON(t, reply, &done)
	}
	return done
}

func connectionStackReady(t *testing.T, lab *kit.Lab) bool {
	t.Helper()
	var detail struct {
		EnforcementReady bool `json:"enforcement_ready"`
	}
	kit.JSON(t, lab.Panel.Do("GET", lab.Panel.Org("/sites/"+lab.Site), nil), &detail)
	return detail.EnforcementReady
}

func connectionStackPolicy(t *testing.T, lab *kit.Lab) {
	t.Helper()
	panel := lab.Panel
	reply := panel.Do("GET", lab.Policy("/draft"), nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("draft read: %d %s", reply.Status, reply.Body)
	}
	var draft struct {
		Revision int64 `json:"revision"`
	}
	kit.JSON(t, reply, &draft)
	route := map[string]any{
		"id": "orders-create-v1", "method": "POST", "path": "/orders", "mode": "enforce", "additional_query": "reject", "query": []any{},
		"body": map[string]any{
			"kind": "json", "max_bytes": 4096, "required": true, "additional": "reject",
			"fields": []map[string]any{
				{"name": "sku", "type": "string", "required": true, "pattern": "[A-Z]{3}-[0-9]{4}"},
				{"name": "quantity", "type": "integer", "required": true, "minimum": 1, "maximum": 10},
			},
		},
	}
	if reply := panel.Do("PUT", lab.Policy("/draft/routes/orders-create-v1"), map[string]any{"revision": draft.Revision, "route": route}); reply.Status != http.StatusOK {
		t.Fatalf("route save: %d %s", reply.Status, reply.Body)
	}
	check := map[string]any{
		"request":       map[string]any{"method": "POST", "path": "/orders", "query": []any{}, "body": map[string]any{"sku": "ABC-1234", "quantity": 1}, "content_type": "application/json"},
		"expect_action": "allow", "expect_reason": "",
	}
	if reply := panel.Do("PUT", lab.Policy("/tests/order-allowed"), check); reply.Status != http.StatusOK && reply.Status != http.StatusCreated {
		t.Fatalf("policy test save: %d %s", reply.Status, reply.Body)
	}
	var version struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	reply = panel.Do("POST", lab.Policy("/versions"), map[string]string{"note": "connection test"})
	if reply.Status != http.StatusCreated {
		t.Fatalf("version build: %d %s", reply.Status, reply.Body)
	}
	kit.JSON(t, reply, &version)
	for _, step := range []struct {
		action string
		body   any
	}{{"test", nil}, {"rollout", map[string]string{"step": "full"}}} {
		if reply := panel.Do("POST", lab.Policy("/versions/"+version.ID+"/"+step.action), step.body); reply.Status != http.StatusOK {
			t.Fatalf("version %s: %d %s", step.action, reply.Status, reply.Body)
		}
	}
	lab.Running(version.Label)
}

func TestConnectionTestProvesTheDecisionOnAPostBodyAndTheOriginCounter(t *testing.T) {
	lab := connectionStackSite(t)
	connectionStackPolicy(t, lab)
	connectionStackSettings(t, lab, map[string]any{"listener_port": 8443, "probe_path": "/orders", "probe_body": connectionBody, "counter_url": connectionCounter})
	if connectionStackReady(t, lab) {
		t.Fatal("the site was ready before any connection test")
	}
	before := kit.ShopCounter(t)
	done := connectionStackRun(t, lab)
	if done.State != "passed" || done.FailureCode != "" || done.Result == nil || len(done.Result.Requests) != 2 {
		t.Fatalf("the connection test through the direct entry did not pass: %+v", done)
	}
	if done.Result.Entry != connectionHost+":8443" || done.Result.Dialed != "override" || done.Result.Counter != "read" {
		t.Fatalf("entry evidence: %+v", done.Result)
	}
	allowed, refused := done.Result.Requests[0], done.Result.Requests[1]
	if allowed.Kind != "allow" || !allowed.Arrived || !allowed.BodyIntact || allowed.Applied != "allow" || allowed.ClientStatus != allowed.AgentStatus || allowed.ClientStatus >= 400 ||
		allowed.Origin.Kind != "counter" || allowed.Origin.Delta == nil || *allowed.Origin.Delta != 1 || !allowed.Passed {
		t.Fatalf("allowed request evidence: %+v", allowed)
	}
	if refused.Kind != "refuse" || !refused.Arrived || !refused.BodyIntact || refused.Applied != "block" || refused.ReasonCode != "PROBE_REFUSED" || refused.ClientStatus != http.StatusForbidden ||
		refused.Origin.Delta == nil || *refused.Origin.Delta != 0 || !refused.Passed {
		t.Fatalf("refused request evidence: %+v", refused)
	}
	if after := kit.ShopCounter(t); after.Routes["POST /orders"]-before.Routes["POST /orders"] < 1 {
		t.Fatalf("the origin never saw the allowed request: %+v -> %+v", before.Routes, after.Routes)
	}
	if !connectionStackReady(t, lab) {
		t.Fatal("a passed connection test did not make the site ready")
	}
	connectionStackSettings(t, lab, map[string]any{"listener_port": 9443})
	if connectionStackReady(t, lab) {
		t.Fatal("changing the listener kept the site ready")
	}
}

func TestConnectionTestThroughNginxRefusesTrafficThatReachesAnotherSite(t *testing.T) {
	lab := connectionStackSite(t)
	connectionStackSettings(t, lab, map[string]any{"probe_path": "/orders", "probe_body": connectionBody, "counter_url": connectionCounter})
	if reply := lab.Panel.Do("PUT", lab.Panel.Org("/sites/"+lab.Site+"/connection"), map[string]any{"counter_url": "https://control:8443/healthz"}); reply.Status != http.StatusBadRequest || reply.Code() != "COUNTER_URL_INVALID" {
		t.Fatalf("a counter address outside the origin was accepted: %d %s", reply.Status, reply.Body)
	}
	done := connectionStackRun(t, lab)
	if done.State != "failed" || done.FailureCode != "NOT_ARRIVED" || done.Result == nil {
		t.Fatalf("traffic that NGINX routes to the agents of another site must not prove this site: %+v", done)
	}
	if done.Result.Entry != connectionHost+":443" || done.Result.Dialed != "override" || done.Result.Counter != "read" {
		t.Fatalf("entry evidence: %+v", done.Result)
	}
	for _, request := range done.Result.Requests {
		if !request.Sent || request.Arrived || request.ClientStatus == 0 || request.Origin.Kind != "counter" || request.Origin.Delta == nil {
			t.Errorf("request evidence through NGINX: %+v", request)
		}
	}
	if connectionStackReady(t, lab) {
		t.Fatal("a failed connection test made the site ready")
	}
	var coverage struct {
		Unseen []struct {
			Reason string `json:"reason"`
		} `json:"unseen"`
	}
	cov := lab.Panel.Do("GET", lab.Panel.Org("/sites/"+lab.Site+"/coverage"), nil)
	if cov.Status != http.StatusOK {
		t.Fatalf("coverage: %d %s", cov.Status, cov.Body)
	}
	kit.JSON(t, cov, &coverage)
	if len(coverage.Unseen) != 4 {
		t.Fatalf("coverage must list the four unseen-traffic reasons separately: %+v", coverage)
	}
	stranger := kit.SignUp(t, "Foreign Organization")
	if reply := stranger.Do("GET", "/api/v1/orgs/"+stranger.OrgID+"/sites/"+lab.Site+"/connection", nil); reply.Status != http.StatusNotFound {
		t.Fatalf("another tenant read the connection settings: %d", reply.Status)
	}
}

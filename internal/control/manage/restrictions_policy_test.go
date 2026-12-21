package manage_test

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/ids"
)

type policyPreview struct {
	PreviewID     string `json:"preview_id"`
	ApprovalToken string `json:"approval_token"`
	Address       string `json:"address"`
	RouteID       string `json:"route_id"`
	Event         *struct {
		ID         string `json:"id"`
		At         string `json:"at"`
		Address    string `json:"address"`
		RouteID    string `json:"route_id"`
		Action     string `json:"action"`
		ReasonCode string `json:"reason_code"`
	} `json:"event"`
}

type policyRestriction struct {
	Address string `json:"address"`
	RouteID string `json:"route_id"`
	EventID string `json:"event_id"`
	Targets []struct {
		Slug     string `json:"slug"`
		Mode     string `json:"mode"`
		Endpoint string `json:"endpoint"`
	} `json:"targets"`
}

func policyEvent(k *kit, agent *fakeAgent, route string, address any) string {
	k.h.t.Helper()
	ctx := context.Background()
	var id int64
	err := k.h.app.Tx(ctx, k.tenant.OrgID, k.tenant.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO waf.events (org_id, environment_id, site_id, agent_id, request_id, decision_id, route_id, policy_version, mode, action, would_action, origin, severity, reason_code, http_status, client_address, at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, 'rev-1', 'enforce', 'block', 'block', 'security', 'HIGH', 'XSS_PATTERN', 403, $8::inet, $9) RETURNING id`,
			k.tenant.OrgID, k.site.EnvironmentID, k.site.SiteID, agent.identity.AgentID, ids.New("req_"), ids.New("dec_"), route, address, k.h.app.Now().Add(-time.Minute)).Scan(&id)
	})
	if err != nil {
		k.h.t.Fatal(err)
	}
	return strconv.FormatInt(id, 10)
}

func TestPreviewFromEventTakesAddressAndRouteFromTheStoredEvent(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	connector := k.live("cf-main")
	event := policyEvent(k, agent, "search-v1", "203.0.113.77")
	body := k.previewBody(connector.ID)
	delete(body, "address")
	delete(body, "route_id")
	body["event_id"] = event
	var p policyPreview
	expect(t, k.owner.Do("POST", api+"/restrictions/preview", body), 201, "", "preview from an event").JSON(t, &p)
	if p.Address != "203.0.113.77" || p.RouteID != "search-v1" || p.Event == nil || p.Event.ID != event || p.Event.Address != "203.0.113.77" || p.Event.RouteID != "search-v1" || p.Event.Action != "block" || p.Event.ReasonCode != "XSS_PATTERN" || p.Event.At == "" {
		t.Fatalf("the preview must show the address and route verified from the event: %+v", p)
	}
	sent := agent.last("restriction.preview").fields(t)
	if sent["address"] != "203.0.113.77" || sent["route_id"] != "search-v1" {
		t.Fatalf("the agent must receive the address of the event: %+v", sent)
	}
	row := h.only(k.tenant, "restriction.preview")
	var summary map[string]any
	if err := json.Unmarshal([]byte(row.Summary), &summary); err != nil || summary["event_id"] != event || summary["event_address_verified"] != true {
		t.Fatalf("the audit record must name the event: %s", row.Summary)
	}
	var approved struct {
		RestrictionID string `json:"restriction_id"`
	}
	expect(t, k.owner.Do("POST", api+"/restrictions/"+p.PreviewID+"/approve", map[string]string{"approval_token": p.ApprovalToken}), 202, "", "approve the event restriction").JSON(t, &approved)
	applied := agent.last("restriction.apply").fields(t)
	if applied["address"] != "203.0.113.77" || applied["route_id"] != "search-v1" {
		t.Fatalf("the applied restriction must use the address of the event: %+v", applied)
	}
	var seen policyRestriction
	expect(t, k.owner.Do("GET", api+"/restrictions/"+approved.RestrictionID, nil), 200, "", "read the event restriction").JSON(t, &seen)
	if seen.EventID != event || seen.Address != "203.0.113.77" || seen.RouteID != "search-v1" {
		t.Fatalf("history must name the source event: %+v", seen)
	}
	same := k.previewBody(connector.ID)
	same["event_id"], same["address"] = event, "203.0.113.77"
	expect(t, k.owner.Do("POST", api+"/restrictions/preview", same), 201, "", "matching address and route are accepted")
}

func TestPreviewFromEventRefusesMismatchUnknownAndForeignEvents(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	connector := k.live("cf-main")
	event := policyEvent(k, agent, "search-v1", "203.0.113.77")
	nameless := policyEvent(k, agent, "search-v1", nil)
	private := policyEvent(k, agent, "search-v1", "10.0.0.9")
	elsewhere := k.sibling("api.example.com")
	sibling := policyEvent(elsewhere, elsewhere.serving(), "search-v1", "203.0.113.78")
	other := h.tenant()
	foreign := policyEvent(other, other.serving(), "search-v1", "203.0.113.77")
	before, commands := h.count(k.tenant, "restriction_previews"), len(agent.received("restriction.preview"))
	cases := []struct {
		name   string
		change func(map[string]any)
		status int
		code   string
	}{
		{"another address", func(b map[string]any) { b["event_id"], b["address"] = event, "203.0.113.25" }, 409, "EVENT_MISMATCH"},
		{"another route", func(b map[string]any) { b["event_id"], b["route_id"] = event, "orders-v1" }, 409, "EVENT_MISMATCH"},
		{"unknown event", func(b map[string]any) { b["event_id"] = "999999999999" }, 404, "EVENT_UNKNOWN"},
		{"event id that is not a number", func(b map[string]any) { b["event_id"] = "evt_01KCA0010099" }, 404, "EVENT_UNKNOWN"},
		{"malformed event id", func(b map[string]any) { b["event_id"] = "evt 1" }, 400, "EVENT_INVALID"},
		{"event of another organization", func(b map[string]any) { b["event_id"] = foreign; delete(b, "address") }, 404, "EVENT_UNKNOWN"},
		{"event of another site", func(b map[string]any) { b["event_id"] = sibling; delete(b, "address") }, 404, "EVENT_UNKNOWN"},
		{"event without an address", func(b map[string]any) { b["event_id"] = nameless; delete(b, "address") }, 409, "EVENT_ADDRESS_UNVERIFIED"},
		{"event from a private address", func(b map[string]any) { b["event_id"] = private; delete(b, "address") }, 409, "EVENT_ADDRESS_UNVERIFIED"},
		{"no event and no address", func(b map[string]any) { delete(b, "address") }, 400, "ADDRESS_INVALID"},
	}
	for _, c := range cases {
		body := k.previewBody(connector.ID)
		c.change(body)
		expect(t, k.owner.Do("POST", api+"/restrictions/preview", body), c.status, c.code, c.name)
	}
	if h.count(k.tenant, "restriction_previews") != before || len(agent.received("restriction.preview")) != commands {
		t.Fatal("a refused event binding must leave no preview and no command")
	}
	body := other.previewBody()
	body["event_id"] = event
	delete(body, "address")
	expect(t, other.owner.Do("POST", api+"/restrictions/preview", body), 404, "EVENT_UNKNOWN", "another organization names our event")
}

func TestRestrictionTargetsShowRealAndOverriddenEndpoints(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	first, second, third := k.live("cf-main"), k.live("cf-edge"), k.live("cf-old")
	approved := k.approve(k.preview(first.ID, second.ID, third.ID))
	marks := map[string]any{"cf-main": "provider", "cf-edge": "override", "cf-old": "somewhere"}
	agent.mutate(approved.RestrictionID, func(record *applied) {
		for _, action := range record.actions {
			action["endpoint"] = marks[action["connector_id"].(string)]
		}
	})
	var seen policyRestriction
	expect(t, k.owner.Do("GET", api+"/restrictions/"+approved.RestrictionID, nil), 200, "", "read restriction").JSON(t, &seen)
	got := map[string]string{}
	for _, target := range seen.Targets {
		got[target.Slug] = target.Endpoint
		if target.Mode != "dry_run" {
			t.Fatalf("the mode must stay next to the endpoint marker: %+v", target)
		}
	}
	if len(got) != 3 || got["cf-main"] != "provider" || got["cf-edge"] != "override" || got["cf-old"] != "" {
		t.Fatalf("each target must show where its connector points: %+v", got)
	}
	agent.failing("restriction.get", "RESTRICTION_UNKNOWN")
	var kept policyRestriction
	expect(t, k.owner.Do("GET", api+"/restrictions/"+approved.RestrictionID, nil), 200, "", "read restriction without the agent").JSON(t, &kept)
	for _, target := range kept.Targets {
		if target.Endpoint != got[target.Slug] {
			t.Fatalf("the stored snapshot must keep the endpoint marker: %+v", kept.Targets)
		}
	}
}

func TestActivationSendsTheConnectorThresholdsToTheAgent(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	body := k.cloudflare("cf-policy")
	body["automation"] = map[string]any{"enabled": true, "severity": "CRITICAL", "window_seconds": 60, "threshold": 8, "distinct_signals": 2, "ttl_seconds": 300, "max_new_per_minute": 4, "exceptions": []string{"198.51.100.0/24"}}
	created := k.create(body)
	k.probe(created.ID, 1)
	k.activate(created.ID, 1)
	var put struct {
		Automation map[string]any `json:"automation"`
	}
	if err := json.Unmarshal(agent.last("connector.put").Payload, &put); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"enabled": true, "severity": "CRITICAL", "window_seconds": 60.0, "threshold": 8.0, "distinct_signals": 2.0, "ttl_seconds": 300.0, "max_new_per_minute": 4.0}
	for key, value := range want {
		if put.Automation[key] != value {
			t.Fatalf("automation %s: got %v, want %v (%+v)", key, put.Automation[key], value, put.Automation)
		}
	}
	loose := k.cloudflare("cf-loose")
	loose["automation"] = map[string]any{"enabled": true, "threshold": 2}
	expect(t, k.owner.Do("POST", api+"/connectors", loose), 400, "AUTOMATION_BELOW_FLOOR", "a threshold below the floor is refused before it can reach an agent")
}

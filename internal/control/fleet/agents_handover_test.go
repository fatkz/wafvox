package fleet_test

import (
	"encoding/json"
	"testing"
	"time"

	"wafcore/internal/control/coretest"
)

type fleetCareHandover struct {
	State      string `json:"state"`
	Successor  string `json:"successor"`
	CommandID  string `json:"command_id"`
	HandedOver *int   `json:"handed_over"`
	Ownerless  *int   `json:"ownerless"`
}

type fleetCareRevocation struct {
	ID             string             `json:"id"`
	Status         string             `json:"status"`
	AlreadyRevoked bool               `json:"already_revoked"`
	Handover       *fleetCareHandover `json:"handover"`
}

func TestRevokeAgentHandoverNoSuccessor(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	site := k.verifiedSite("shop.example.com")
	agent := h.enroll(k.code(site.ID), "edge-solo")
	h.withCertificate(agent.Serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok"))
	owner := coretest.Login(t, h.app, h.handler, k.tenant.UserID)
	var result fleetCareRevocation
	raw := expect(t, owner.Do("POST", k.base+"/agents/"+agent.AgentID+"/revoke", map[string]string{"reason": "removing the only agent"}), 200, "", "revoke sole agent")
	raw.JSON(t, &result)
	if result.Handover == nil {
		t.Fatalf("handover field is missing")
	}
	if result.Handover.State != "no_successor" {
		t.Fatalf("handover state %q, expected no_successor", result.Handover.State)
	}
	if result.Handover.Successor != "" || result.Handover.CommandID != "" {
		t.Fatalf("no_successor should not carry successor or command_id: %+v", result.Handover)
	}
}

func TestRevokeAgentHandoverWithSuccessor(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	site := k.verifiedSite("shop.example.com")
	first := h.enroll(k.code(site.ID), "edge-1")
	h.withCertificate(first.Serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok"))
	h.clock.Advance(time.Second)
	second := h.enroll(k.code(site.ID), "edge-2")
	h.withCertificate(second.Serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok"))
	owner := coretest.Login(t, h.app, h.handler, k.tenant.UserID)
	var result fleetCareRevocation
	raw := expect(t, owner.Do("POST", k.base+"/agents/"+first.AgentID+"/revoke", map[string]string{"reason": "replacing the first agent"}), 200, "", "revoke first agent")
	raw.JSON(t, &result)
	if result.Handover == nil {
		t.Fatalf("handover field is missing")
	}
	ho := result.Handover
	if ho.State != "done" && ho.State != "queued" {
		t.Fatalf("handover state %q, expected done or queued", ho.State)
	}
	if ho.Successor != second.AgentID {
		t.Fatalf("successor %q, expected %q", ho.Successor, second.AgentID)
	}
	if ho.CommandID == "" {
		t.Fatalf("command_id is empty")
	}
	if ho.State == "done" {
		if ho.HandedOver == nil || ho.Ownerless == nil {
			t.Fatalf("done handover missing counts: %+v", ho)
		}
	}
}

func TestRevokeAgentAlreadyRevokedHasNoHandover(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	site := k.verifiedSite("shop.example.com")
	agent := h.enroll(k.code(site.ID), "edge-once")
	h.withCertificate(agent.Serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok"))
	owner := coretest.Login(t, h.app, h.handler, k.tenant.UserID)
	expect(t, owner.Do("POST", k.base+"/agents/"+agent.AgentID+"/revoke", map[string]string{"reason": "first removal"}), 200, "", "first revoke")
	var result fleetCareRevocation
	raw := expect(t, owner.Do("POST", k.base+"/agents/"+agent.AgentID+"/revoke", map[string]string{"reason": "second removal"}), 200, "", "second revoke")
	raw.JSON(t, &result)
	if !result.AlreadyRevoked {
		t.Fatalf("second revocation should report already_revoked")
	}
	if result.Handover != nil {
		encoded, _ := json.Marshal(result.Handover)
		t.Fatalf("already_revoked should not carry a handover: %s", encoded)
	}
}

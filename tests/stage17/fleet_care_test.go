package stage17

import (
	"net/http"
	"testing"
	"time"

	"wafcore/tests/kit"
)

func fleetCareCreated(t *testing.T, reply kit.Reply) string {
	t.Helper()
	if reply.Status != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", reply.Status, reply.Body)
	}
	var body struct {
		ID   string `json:"id"`
		Code string `json:"code"`
	}
	kit.JSON(t, reply, &body)
	if body.ID != "" {
		return body.ID
	}
	return body.Code
}

type fleetCareHandover struct {
	State      string `json:"state"`
	Successor  string `json:"successor"`
	CommandID  string `json:"command_id"`
	HandedOver *int   `json:"handed_over"`
	Ownerless  *int   `json:"ownerless"`
}

type fleetCareResult struct {
	ID             string             `json:"id"`
	Status         string             `json:"status"`
	AlreadyRevoked bool               `json:"already_revoked"`
	Handover       *fleetCareHandover `json:"handover"`
}

func TestFleetCareRemovalWithSuccessor(t *testing.T) {
	lab := kit.NewLab(t, "staging").Attach()

	code2 := fleetCareCreated(t, lab.Panel.Do("POST", lab.Panel.Org("/sites/"+lab.Site+"/enrollment-codes"), map[string]string{}))
	reply2 := lab.Admin("POST", "/__test/enroll", map[string]string{"code": code2})
	if reply2.Status != http.StatusOK {
		t.Fatalf("second agent enrollment: %d %s", reply2.Status, reply2.Body)
	}
	var agent2 struct {
		AgentID string `json:"agent_id"`
	}
	kit.JSON(t, reply2, &agent2)

	connected := false
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline) && !connected; time.Sleep(200 * time.Millisecond) {
		var agents []struct {
			ID        string `json:"id"`
			Connected bool   `json:"connected"`
		}
		if listed := lab.Panel.Do("GET", lab.Panel.Org("/agents?site="+lab.Site), nil); listed.Status == http.StatusOK {
			kit.JSON(t, listed, &agents)
			for _, item := range agents {
				connected = connected || item.ID == agent2.AgentID && item.Connected
			}
		}
	}
	if !connected {
		t.Fatal("the second agent did not report to the control plane")
	}

	revoke := lab.Panel.Do("POST", lab.Panel.Org("/agents/"+lab.AgentID+"/revoke"), map[string]string{"reason": "fleet care test with successor"})
	if revoke.Status != http.StatusOK {
		t.Fatalf("agent revocation: %d %s", revoke.Status, revoke.Body)
	}
	var result fleetCareResult
	kit.JSON(t, revoke, &result)
	if result.Status != "revoked" || result.AlreadyRevoked {
		t.Fatalf("unexpected revocation result: %+v", result)
	}
	if result.Handover == nil {
		t.Fatalf("handover field is missing from the response")
	}
	h := result.Handover
	if h.Successor != agent2.AgentID {
		t.Fatalf("successor %q, expected %q", h.Successor, agent2.AgentID)
	}
	if h.State != "done" && h.State != "queued" {
		t.Fatalf("handover state %q, expected done or queued", h.State)
	}
	if h.CommandID == "" {
		t.Fatalf("handover command_id is empty")
	}
}

func TestFleetCareRemovalLastAgent(t *testing.T) {
	lab := kit.NewLab(t, "staging").Attach()

	revoke := lab.Panel.Do("POST", lab.Panel.Org("/agents/"+lab.AgentID+"/revoke"), map[string]string{"reason": "fleet care last agent test"})
	if revoke.Status != http.StatusOK {
		t.Fatalf("agent revocation: %d %s", revoke.Status, revoke.Body)
	}
	var result fleetCareResult
	kit.JSON(t, revoke, &result)
	if result.Status != "revoked" || result.AlreadyRevoked {
		t.Fatalf("unexpected revocation result: %+v", result)
	}
	if result.Handover == nil {
		t.Fatalf("handover field is missing from the response")
	}
	if result.Handover.State != "no_successor" {
		t.Fatalf("handover state %q, expected no_successor", result.Handover.State)
	}
}

func TestFleetCareRemovalAlreadyRevoked(t *testing.T) {
	lab := kit.NewLab(t, "staging").Attach()

	lab.Panel.Do("POST", lab.Panel.Org("/agents/"+lab.AgentID+"/revoke"), map[string]string{"reason": "fleet care first"})

	again := lab.Panel.Do("POST", lab.Panel.Org("/agents/"+lab.AgentID+"/revoke"), map[string]string{"reason": "fleet care second"})
	if again.Status != http.StatusOK {
		t.Fatalf("repeated revocation: %d %s", again.Status, again.Body)
	}
	var result fleetCareResult
	kit.JSON(t, again, &result)
	if !result.AlreadyRevoked {
		t.Fatalf("second revocation should report already_revoked")
	}
	if result.Handover != nil {
		t.Fatalf("handover should be absent for an already-revoked agent, got %+v", result.Handover)
	}
}

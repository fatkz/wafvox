package policies_test

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/policy"
)

func agentOf(status rolloutView, id string) agentView {
	for _, item := range status.Agents {
		if item.ID == id {
			return item
		}
	}
	return agentView{}
}

func TestCanaryRolloutWaitsForAgentConfirmation(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	k.seed()
	older, newer := k.agent(), k.agent()
	for _, each := range []core.AgentIdentity{older, newer} {
		if got := h.sync(each, 0, 0, ""); got.Active != nil || got.Shadow != nil {
			t.Fatalf("site without a version should not return an assignment: %+v", got)
		}
	}
	first := k.activated()
	for _, each := range []core.AgentIdentity{older, newer} {
		got := h.sync(each, 0, 0, "")
		if bundle := h.open(k, got.Active); bundle.Serial != 1 || got.Shadow != nil {
			t.Fatalf("active version should be assigned to all agents: %+v", got)
		}
		if again := h.sync(each, 1, 0, ""); again.Active == nil || again.Active.Serial != 1 || again.Active.Label != "rev-1" || again.Active.Envelope != nil {
			t.Fatalf("no envelope should be sent to an agent reporting the applied sequence number: %+v", again.Active)
		}
	}
	k.put(searchRoute(t, 5))
	second := k.tested()
	expect(t, k.owner.Do("POST", k.base+"/versions/"+second.ID+"/rollout", map[string]string{"step": "canary"}), 409, "NO_AGENTS", "canary with agents that were never seen")
	h.heartbeat(newer)
	h.clock.Advance(10 * time.Second)
	h.heartbeat(older)
	for _, each := range []core.AgentIdentity{older, newer} {
		h.sync(each, 1, 0, "")
	}
	if staged := k.canary(second.ID); staged.State != "canary" || staged.ActivatedAt != nil {
		t.Fatalf("canary status: %+v", staged)
	}
	status := k.rollout()
	if status.Active == nil || status.Active.ID != first.ID || status.Canary == nil || *status.Canary != (pointerView{ID: second.ID, Label: "rev-2", Serial: 2}) || len(status.Agents) != 2 {
		t.Fatalf("rollout status after canary: %+v", status)
	}
	chosen, rest := agentOf(status, older.AgentID), agentOf(status, newer.AgentID)
	if !chosen.InCanary || chosen.AssignedSerial != 2 || chosen.AssignedLabel != "rev-2" || !chosen.Connected || chosen.PolicySerial != 1 || chosen.PolicyVersion != "rev-1" || chosen.PolicyError != "" || chosen.Name == "" {
		t.Fatalf("most recently seen agent should be selected for canary: %+v", chosen)
	}
	if rest.InCanary || rest.AssignedSerial != 1 || rest.AssignedLabel != "rev-1" || !rest.Connected {
		t.Fatalf("other agent should stay on the previous active version: %+v", rest)
	}
	offered := h.sync(older, 1, 0, "")
	if bundle := h.open(k, offered.Active); bundle.Serial != 2 || *bundle.Routes[0].Query[1].Maximum != 5 {
		t.Fatalf("canary agent should receive the new version's envelope: %+v", offered.Active)
	}
	if kept := h.sync(newer, 1, 0, ""); kept.Active == nil || kept.Active.Serial != 1 || kept.Active.Envelope != nil {
		t.Fatalf("agent outside the canary should receive the previous active version: %+v", kept.Active)
	}
	third := k.tested()
	for _, step := range []string{"canary", "full"} {
		expect(t, k.owner.Do("POST", k.base+"/versions/"+third.ID+"/rollout", map[string]string{"step": step}), 409, "ROLLOUT_IN_PROGRESS", "second version while canary is in progress "+step)
	}
	expect(t, k.owner.Do("POST", k.base+"/versions/"+second.ID+"/rollout", map[string]string{"step": "canary"}), 409, "STATE_INVALID", "moving a version in canary to canary again")
	promote := func() coretest.Result {
		return k.owner.Do("POST", k.base+"/versions/"+second.ID+"/rollout", map[string]string{"step": "full"})
	}
	refused := expect(t, promote(), 409, "CANARY_NOT_CONFIRMED", "unverified canary")
	if waiting := problemOf(t, refused).Agents; !slices.Equal(waiting, []string{older.AgentID}) {
		t.Fatalf("non-verifying agents should be listed: %s", refused.Body)
	}
	h.sync(older, 2, 0, "COMPILE_FAILED")
	refused = expect(t, promote(), 409, "CANARY_NOT_CONFIRMED", "canary reporting an error")
	if waiting := problemOf(t, refused).Agents; !slices.Equal(waiting, []string{older.AgentID}) {
		t.Fatalf("agent reporting an error should not count as verified: %s", refused.Body)
	}
	if seen := agentOf(k.rollout(), older.AgentID); seen.PolicyError != "COMPILE_FAILED" || seen.PolicySerial != 2 || seen.PolicyVersion != "rev-2" {
		t.Fatalf("error reported by the agent should be stored: %+v", seen)
	}
	if seen := k.version(second.ID); seen.State != "canary" {
		t.Fatalf("rejected rollout should not change the state: %+v", seen)
	}
	h.sync(older, 2, 0, "")
	var promoted versionView
	expect(t, promote(), 200, "", "rolling out a verified canary").JSON(t, &promoted)
	if promoted.State != "active" || promoted.ActivatedAt == nil {
		t.Fatalf("verified canary should become active: %+v", promoted)
	}
	status = k.rollout()
	if status.Active == nil || status.Active.ID != second.ID || status.Canary != nil {
		t.Fatalf("rollout status after full rollout: %+v", status)
	}
	for _, item := range status.Agents {
		if item.InCanary || item.AssignedSerial != 2 {
			t.Fatalf("no canary assignment should remain after full rollout: %+v", item)
		}
	}
	if seen := k.version(first.ID); seen.State != "superseded" {
		t.Fatalf("previous active version should be superseded: %+v", seen)
	}
	if late := h.sync(newer, 1, 0, ""); h.open(k, late.Active).Serial != 2 {
		t.Fatalf("other agent should receive the new envelope after full rollout: %+v", late.Active)
	}
	if done := h.sync(older, 2, 0, ""); done.Active == nil || done.Active.Serial != 2 || done.Active.Envelope != nil {
		t.Fatalf("envelope should not be resent to an agent that applied the new version: %+v", done.Active)
	}
	rows := actions(h.audit(k.tenant), "policy.rollout")
	if len(rows) != 3 || !strings.Contains(rows[1].Summary, `"step": "canary"`) || !strings.Contains(rows[1].Summary, `"agents": 1`) || !strings.Contains(rows[2].Summary, `"step": "full"`) || rows[2].TargetID != second.ID {
		t.Fatalf("rollout audit rows: %+v", rows)
	}
}

func TestCanarySizeComesFromConfiguration(t *testing.T) {
	h := setupCanary(t, 2)
	k := h.tenant("test")
	k.seed()
	agents := []core.AgentIdentity{k.agent(), k.agent(), k.agent()}
	for _, each := range agents {
		h.heartbeat(each)
		h.clock.Advance(5 * time.Second)
	}
	staged := k.tested()
	k.canary(staged.ID)
	status := k.rollout()
	if agentOf(status, agents[0].AgentID).InCanary || !agentOf(status, agents[1].AgentID).InCanary || !agentOf(status, agents[2].AgentID).InCanary {
		t.Fatalf("two most recently seen agents should be selected for canary: %+v", status.Agents)
	}
	if got := h.sync(agents[0], 0, 0, ""); got.Active != nil {
		t.Fatalf("agent outside the canary should not receive an assignment without an active version: %+v", got.Active)
	}
	h.sync(agents[2], 1, 0, "")
	refused := expect(t, k.owner.Do("POST", k.base+"/versions/"+staged.ID+"/rollout", map[string]string{"step": "full"}), 409, "CANARY_NOT_CONFIRMED", "half-verified canary")
	if waiting := problemOf(t, refused).Agents; !slices.Equal(waiting, []string{agents[1].AgentID}) {
		t.Fatalf("only the non-verifying agent should be listed: %s", refused.Body)
	}
	h.sync(agents[1], 1, 0, "")
	if promoted := k.full(staged.ID); promoted.State != "active" {
		t.Fatalf("version should become active once all canary agents verify: %+v", promoted)
	}
	if got := h.sync(agents[0], 0, 0, ""); h.open(k, got.Active).Serial != 1 {
		t.Fatalf("remaining agent should receive the version after full rollout: %+v", got.Active)
	}
}

func TestAgentSyncIsBoundToCertificateIdentity(t *testing.T) {
	h := setup(t)
	a, b := h.tenant("test"), h.tenant("test")
	a.seed()
	a.activated()
	mine, theirs := a.agent(), b.agent()
	sibling := a.sibling("test")
	neighbour := sibling.agent()
	if got := h.sync(theirs, 0, 0, ""); got.Active != nil || got.Shadow != nil {
		t.Fatalf("another organization's agent should not receive this site's bundle: %+v", got)
	}
	if got := h.sync(neighbour, 0, 0, ""); got.Active != nil || got.Shadow != nil {
		t.Fatalf("agent on another site of the same organization should not receive this site's bundle: %+v", got)
	}
	own := h.sync(mine, 0, 0, "")
	if bundle := h.open(a, own.Active); bundle.Tenant != a.tenant.OrgID || bundle.Site.ID != a.site.SiteID {
		t.Fatalf("agent should receive its own site's bundle: %+v", bundle)
	}
	b.put(searchRoute(t, 7))
	b.record("search", probe("q", "book"), "allow", "")
	b.activated()
	foreign := h.sync(theirs, 0, 0, "")
	if bundle := h.open(b, foreign.Active); bundle.Tenant != b.tenant.OrgID || *bundle.Routes[0].Query[1].Maximum != 7 {
		t.Fatalf("another organization's agent should receive its own bundle: %+v", bundle)
	}
	if _, err := policy.Open([]byte(*foreign.Active.Envelope), h.public, policy.Scope{Tenant: a.tenant.OrgID, Environment: a.site.EnvironmentID, Site: a.site.SiteID}); err == nil {
		t.Fatal("another organization's envelope should not open with this site's scope")
	}
	if *foreign.Active.Envelope == *own.Active.Envelope {
		t.Fatal("two organizations received the same envelope")
	}
	h.sync(mine, 1, 0, "SIGNATURE_INVALID")
	if seen := agentOf(a.rollout(), mine.AgentID); seen.PolicyError != "SIGNATURE_INVALID" || seen.PolicySerial != 1 || seen.PolicyVersion != "rev-1" || seen.AssignedSerial != 1 {
		t.Fatalf("reported state should be stored: %+v", seen)
	}
	if seen := agentOf(b.rollout(), theirs.AgentID); seen.PolicyError != "" || seen.PolicySerial != 0 {
		t.Fatalf("one agent's report should not affect another organization's agent: %+v", seen)
	}
	if listed := a.rollout().Agents; len(listed) != 1 || listed[0].ID != mine.AgentID {
		t.Fatalf("rollout status should list only the site's agents: %+v", listed)
	}
	client := h.as(mine)
	invalid := []struct {
		name string
		body any
		code string
	}{
		{"missing sequence number", map[string]any{"applied_label": "", "shadow_serial": 0, "error": ""}, "SERIAL_INVALID"},
		{"negative sequence number", report(-1, "", 0, ""), "SERIAL_INVALID"},
		{"negative shadow number", report(1, "rev-1", -1, ""), "SERIAL_INVALID"},
		{"missing label", map[string]any{"applied_serial": 1, "shadow_serial": 0, "error": ""}, "LABEL_INVALID"},
		{"label with spaces", report(1, "rev 1", 0, ""), "LABEL_INVALID"},
		{"long label", report(1, strings.Repeat("a", 101), 0, ""), "LABEL_INVALID"},
		{"lowercase error", report(1, "rev-1", 0, "signature is invalid"), "ERROR_INVALID"},
		{"long error", report(1, "rev-1", 0, strings.Repeat("A", 201)), "ERROR_INVALID"},
		{"site ID in body", map[string]any{"applied_serial": 1, "applied_label": "rev-1", "shadow_serial": 0, "error": "", "site_id": b.site.SiteID}, "JSON_INVALID"},
	}
	for _, tc := range invalid {
		expect(t, client.Do("POST", "/agent/v1/policy/sync", tc.body), 400, tc.code, tc.name)
	}
	if seen := agentOf(a.rollout(), mine.AgentID); seen.PolicyError != "SIGNATURE_INVALID" {
		t.Fatalf("rejected report should not change the stored state: %+v", seen)
	}
	anonymous := &coretest.Client{T: t, Handler: h.handler}
	expect(t, anonymous.Do("POST", "/agent/v1/policy/sync", report(0, "", 0, "")), 401, "AGENT_CERTIFICATE_REQUIRED", "sync without certificate")
	unknown := &coretest.Client{T: t, Handler: h.handler, Serial: strings.Repeat("ab", 16)}
	expect(t, unknown.Do("POST", "/agent/v1/policy/sync", report(0, "", 0, "")), 403, "AGENT_CERTIFICATE_REJECTED", "sync with an unknown certificate")
	ctx := context.Background()
	err := h.app.Tx(ctx, a.tenant.OrgID, a.tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE waf.agents SET status = 'revoked', revoked_at = $1 WHERE id = $2", h.app.Now(), mine.AgentID)
		return err
	})
	if err != nil {
		t.Fatalf("could not revoke agent: %v", err)
	}
	expect(t, client.Do("POST", "/agent/v1/policy/sync", report(1, "rev-1", 0, "")), 403, "AGENT_CERTIFICATE_REJECTED", "sync with a revoked agent")
}

func TestObserveAssignsShadowToEveryAgent(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	k.seed()
	agents := []core.AgentIdentity{k.agent(), k.agent()}
	first := k.activated()
	k.put(searchRoute(t, 5))
	second, third := k.tested(), k.tested()
	expect(t, k.owner.Do("POST", k.base+"/versions/"+k.build().ID+"/observe", nil), 409, "STATE_INVALID", "shadowing an untested version")
	if observing := k.act(second.ID, "observe", nil); observing.State != "observing" {
		t.Fatalf("shadow status: %+v", observing)
	}
	for _, each := range agents {
		got := h.sync(each, 1, 0, "")
		if got.Active == nil || got.Active.Serial != 1 || got.Active.Envelope != nil {
			t.Fatalf("shadow should not change the active assignment: %+v", got.Active)
		}
		if bundle := h.open(k, got.Shadow); bundle.Serial != 2 || *bundle.Routes[0].Query[1].Maximum != 5 {
			t.Fatalf("shadow version should be assigned to all agents: %+v", got.Shadow)
		}
		if again := h.sync(each, 1, 2, ""); again.Shadow == nil || again.Shadow.Serial != 2 || again.Shadow.Label != "rev-2" || again.Shadow.Envelope != nil {
			t.Fatalf("no envelope should be sent to an agent reporting the shadow sequence number: %+v", again.Shadow)
		}
	}
	if status := k.rollout(); status.Shadow == nil || status.Shadow.ID != second.ID || status.Active == nil || status.Active.ID != first.ID {
		t.Fatalf("rollout status during shadow: %+v", status)
	}
	k.act(third.ID, "observe", nil)
	if seen := k.version(second.ID); seen.State != "tested" {
		t.Fatalf("previous shadow version should return to tested status: %+v", seen)
	}
	if got := h.sync(agents[0], 1, 2, ""); h.open(k, got.Shadow).Serial != 3 {
		t.Fatalf("new shadow version should be assigned: %+v", got.Shadow)
	}
	if approved := k.act(third.ID, "approve", nil); approved.State != "approved" {
		t.Fatalf("version in shadow should be approvable: %+v", approved)
	}
	for _, each := range agents {
		if got := h.sync(each, 1, 3, ""); got.Shadow != nil || got.Active == nil || got.Active.Serial != 1 {
			t.Fatalf("shadow assignment should be removed after approval: %+v", got)
		}
	}
	if status := k.rollout(); status.Shadow != nil {
		t.Fatalf("rollout status should not carry a shadow after approval: %+v", status)
	}
	k.act(second.ID, "observe", nil)
	if got := h.sync(agents[1], 1, 0, ""); got.Shadow == nil || got.Shadow.Serial != 2 {
		t.Fatalf("shadowing again should assign a shadow version: %+v", got)
	}
	if promoted := k.full(second.ID); promoted.State != "active" {
		t.Fatalf("version in shadow should be rollable in the test environment: %+v", promoted)
	}
	for _, each := range agents {
		got := h.sync(each, 1, 2, "")
		if got.Shadow != nil || h.open(k, got.Active).Serial != 2 {
			t.Fatalf("shadow should be removed and the new version should be active after rollout: %+v", got)
		}
	}
	if rows := actions(h.audit(k.tenant), "policy.observe"); len(rows) != 3 || rows[0].TargetID != second.ID || rows[1].TargetID != third.ID {
		t.Fatalf("shadow audit rows: %+v", rows)
	}
}

func TestCancelStopsCanaryAndObservation(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	k.seed()
	agent := k.agent()
	h.heartbeat(agent)
	first := k.activated()
	h.sync(agent, 1, 0, "")
	k.put(searchRoute(t, 5))
	second := k.tested()
	k.canary(second.ID)
	if got := h.sync(agent, 1, 0, "COMPILE_FAILED"); h.open(k, got.Active).Serial != 2 {
		t.Fatalf("canary agent should receive the new version: %+v", got.Active)
	}
	path := k.base + "/versions/" + second.ID
	refused := expect(t, k.owner.Do("POST", path+"/rollout", map[string]string{"step": "full"}), 409, "CANARY_NOT_CONFIRMED", "rolling out a canary that reports an error")
	if waiting := problemOf(t, refused).Agents; !slices.Equal(waiting, []string{agent.AgentID}) {
		t.Fatalf("non-verifying agent should be listed: %s", refused.Body)
	}
	h.clock.Advance(time.Minute)
	stopped := k.cancel(second.ID)
	if stopped.Cancelled.State != "failed" || stopped.Cancelled.ActivatedAt != nil || stopped.Restored == nil {
		t.Fatalf("cancelled canary should be failed and the active version should be republished: %+v", stopped)
	}
	restored := *stopped.Restored
	if restored.Serial != 3 || restored.Label != "rev-3" || restored.Source != "rollback" || restored.State != "active" || restored.RollbackOf == nil || *restored.RollbackOf != first.ID || restored.Note != "canary cancel: rev-2" || restored.CreatedBy != k.tenant.UserID || restored.ActivatedAt == nil || *restored.ActivatedAt != h.clock.Now().Format(time.RFC3339) {
		t.Fatalf("cancel should produce a copy of the active bundle with a higher sequence number: %+v", restored)
	}
	original, copied := routesOf(t, k.version(first.ID).Bundle), routesOf(t, k.version(restored.ID).Bundle)
	if !reflect.DeepEqual(original.Routes, copied.Routes) || original.Security != copied.Security || copied.Serial != 3 || copied.Version != "rev-3" || !copied.IssuedAt.Equal(h.clock.Now()) {
		t.Fatalf("republished bundle should carry the active version's rules: %+v", copied)
	}
	if seen := k.version(first.ID); seen.State != "superseded" {
		t.Fatalf("previous active version should be superseded: %+v", seen)
	}
	status := k.rollout()
	if status.Canary != nil || status.Active == nil || status.Active.ID != restored.ID || agentOf(status, agent.AgentID).InCanary || agentOf(status, agent.AgentID).AssignedSerial != 3 {
		t.Fatalf("rollout status after cancel: %+v", status)
	}
	for _, applied := range []int64{2, 1} {
		got := h.sync(agent, applied, 0, "")
		if bundle := h.open(k, got.Active); bundle.Serial != 3 || *bundle.Routes[0].Query[1].Maximum != 100 {
			t.Fatalf("agents should receive the old rules with a higher sequence number after cancel: %+v", got.Active)
		}
	}
	expect(t, k.owner.Do("POST", path+"/cancel", nil), 409, "NOT_CANCELLABLE", "cancelling a cancelled version again")
	expect(t, k.owner.Do("POST", k.base+"/versions/"+restored.ID+"/cancel", nil), 409, "NOT_CANCELLABLE", "cancelling a republished active version")
	expect(t, k.owner.Do("POST", path+"/rollout", map[string]string{"step": "full"}), 409, "STATE_INVALID", "rolling out a failed version")
	expect(t, k.owner.Do("POST", path+"/test", nil), 409, "STATE_INVALID", "testing a failed version")
	expect(t, k.owner.Do("POST", path+"/observe", nil), 409, "STATE_INVALID", "shadowing a failed version")
	expect(t, k.owner.Do("POST", k.base+"/versions/"+first.ID+"/cancel", nil), 409, "NOT_CANCELLABLE", "cancelling a superseded version")
	expect(t, k.owner.Do("POST", k.base+"/versions/"+k.build().ID+"/cancel", nil), 409, "NOT_CANCELLABLE", "cancelling the new version")
	third := k.tested()
	if staged := k.canary(third.ID); staged.State != "canary" {
		t.Fatalf("another version should be able to enter canary after cancel: %+v", staged)
	}
	if status := k.rollout(); status.Canary == nil || status.Canary.ID != third.ID || !agentOf(status, agent.AgentID).InCanary {
		t.Fatalf("rollout status after the new canary: %+v", status)
	}
	watched := k.tested()
	k.act(watched.ID, "observe", nil)
	if got := h.sync(agent, 3, 0, ""); got.Shadow == nil || got.Shadow.Serial != watched.Serial {
		t.Fatalf("shadow should assign a shadow version: %+v", got)
	}
	if unwatched := k.cancel(watched.ID); unwatched.Cancelled.State != "tested" || unwatched.Restored != nil {
		t.Fatalf("cancelled shadow should return to tested status and not produce a new version: %+v", unwatched)
	}
	if got := h.sync(agent, 3, watched.Serial, ""); got.Shadow != nil {
		t.Fatalf("cancelling shadow should remove the shadow assignment: %+v", got)
	}
	if status := k.rollout(); status.Shadow != nil || status.Canary == nil || status.Canary.ID != third.ID || status.Active == nil || status.Active.ID != restored.ID {
		t.Fatalf("cancelling shadow should not affect the canary and the active version: %+v", status)
	}
	rows := actions(h.audit(k.tenant), "policy.cancel")
	if len(rows) != 2 || rows[0].TargetID != second.ID || rows[1].TargetID != watched.ID || !strings.Contains(rows[1].Summary, `"step": "observe"`) || strings.Contains(rows[1].Summary, "restored") {
		t.Fatalf("cancel audit rows: %+v", rows)
	}
	for _, part := range []string{`"step": "canary"`, `"label": "rev-2"`, `"restored_label": "rev-3"`, `"restored_id": "` + restored.ID + `"`, `"replaced_id": "` + first.ID + `"`} {
		if !strings.Contains(rows[0].Summary, part) {
			t.Fatalf("canary cancel audit row should carry %s: %+v", part, rows[0])
		}
	}
	fresh := k.sibling("test")
	fresh.seed()
	lone := fresh.agent()
	h.heartbeat(lone)
	only := fresh.tested()
	fresh.canary(only.ID)
	if got := h.sync(lone, 0, 0, ""); h.open(fresh, got.Active).Serial != 1 {
		t.Fatalf("first canary agent should receive the version: %+v", got.Active)
	}
	if bare := fresh.cancel(only.ID); bare.Cancelled.State != "failed" || bare.Restored != nil {
		t.Fatalf("cancel on a site without an active version should not produce a new version: %+v", bare)
	}
	if got := h.sync(lone, 1, 0, ""); got.Active != nil || got.Shadow != nil {
		t.Fatalf("no assignment should remain after cancel on a site without an active version: %+v", got)
	}
	if status := fresh.rollout(); status.Active != nil || status.Canary != nil || agentOf(status, lone.AgentID).InCanary || agentOf(status, lone.AgentID).AssignedSerial != 0 {
		t.Fatalf("rollout status after cancel on a site without an active version: %+v", status)
	}
	next := fresh.tested()
	fresh.canary(next.ID)
	if got := h.sync(lone, 1, 0, ""); next.Serial != 2 || h.open(fresh, got.Active).Serial != 2 {
		t.Fatalf("version after cancel should be assigned with a higher sequence number: %+v", got.Active)
	}
	if rows := actions(h.audit(k.tenant), "policy.cancel"); len(rows) != 3 || rows[2].TargetID != only.ID || strings.Contains(rows[2].Summary, "restored") {
		t.Fatalf("audit row of a cancel that does not republish: %+v", rows)
	}
}

func TestRollbackAfterCancelRestoresGenuinelyPreviousRules(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	k.seed()
	agent := k.agent()
	h.heartbeat(agent)
	oldest := k.activated()
	h.clock.Advance(time.Minute)
	k.put(searchRoute(t, 50))
	previous := k.activated()
	h.clock.Advance(time.Minute)
	k.put(searchRoute(t, 5))
	staged := k.tested()
	k.canary(staged.ID)
	stopped := k.cancel(staged.ID)
	if stopped.Restored == nil || stopped.Restored.RollbackOf == nil || *stopped.Restored.RollbackOf != previous.ID || stopped.Restored.Serial != 4 {
		t.Fatalf("cancel should republish the active version: %+v", stopped)
	}
	twin := *stopped.Restored
	h.clock.Advance(time.Minute)
	rollback := func(reason string) versionView {
		var out versionView
		expect(t, k.owner.Do("POST", k.base+"/rollback", map[string]string{"reason": reason}), 201, "", "rollback").JSON(t, &out)
		return out
	}
	back := rollback("Return to the previous rules after cancel")
	if back.Serial != 5 || back.RollbackOf == nil || *back.RollbackOf != oldest.ID || back.State != "active" {
		t.Fatalf("rollback should skip the twin of the running rules and bring back the truly previous rules: %+v", back)
	}
	if bundle := h.open(k, h.sync(agent, 4, 0, "").Active); bundle.Serial != 5 || *bundle.Routes[0].Query[1].Maximum != 100 {
		t.Fatalf("rolled-back bundle should carry the oldest rules: %+v", bundle)
	}
	for id, state := range map[string]string{oldest.ID: "superseded", previous.ID: "superseded", twin.ID: "superseded", staged.ID: "failed"} {
		if seen := k.version(id); seen.State != state {
			t.Fatalf("%s status should be %s: %+v", seen.Label, state, seen)
		}
	}
	h.clock.Advance(time.Minute)
	again := rollback("Return to the previous rules again")
	if again.Serial != 6 || again.RollbackOf == nil || *again.RollbackOf != twin.ID {
		t.Fatalf("second rollback should bring back the most recently active different rules: %+v", again)
	}
	if bundle := h.open(k, h.sync(agent, 5, 0, "").Active); bundle.Serial != 6 || *bundle.Routes[0].Query[1].Maximum != 50 {
		t.Fatalf("second rollback should carry the previous rules: %+v", bundle)
	}
	same := k.sibling("test")
	same.seed()
	same.activated()
	same.activated()
	expect(t, k.owner.Do("POST", same.base+"/rollback", map[string]string{"reason": "Attempt to roll back to the same rules"}), 409, "NOTHING_TO_ROLL_BACK", "rollback when only twin versions exist")
	if status := same.rollout(); status.Active == nil || status.Active.Serial != 2 {
		t.Fatalf("rejected rollback should not change the active version: %+v", status)
	}
}

func routesOf(t *testing.T, raw json.RawMessage) *policy.Bundle {
	t.Helper()
	var bundle policy.Bundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("could not read bundle: %v", err)
	}
	return &bundle
}

func TestRollbackRestoresPreviousVersionAsNewSerial(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	reason := map[string]string{"reason": "Page limit blocked customers"}
	expect(t, k.owner.Do("POST", k.base+"/rollback", reason), 409, "NOTHING_TO_ROLL_BACK", "rollback without versions")
	k.seed()
	agent := k.agent()
	h.heartbeat(agent)
	first := k.activated()
	expect(t, k.owner.Do("POST", k.base+"/rollback", reason), 409, "NOTHING_TO_ROLL_BACK", "rollback with a single version")
	h.clock.Advance(time.Minute)
	k.put(searchRoute(t, 5))
	second := k.activated()
	watched := k.tested()
	k.act(watched.ID, "observe", nil)
	h.sync(agent, 2, 0, "")
	for _, body := range []any{map[string]string{"reason": "tiny"}, map[string]string{}, map[string]string{"reason": strings.Repeat("a", 251)}, map[string]string{"reason": "reason containing a line\nbreak"}} {
		expect(t, k.owner.Do("POST", k.base+"/rollback", body), 400, "REASON_INVALID", "invalid rollback reason")
	}
	h.clock.Advance(time.Minute)
	var restored versionView
	expect(t, k.owner.Do("POST", k.base+"/rollback", reason), 201, "", "rollback").JSON(t, &restored)
	if restored.Serial != 4 || restored.Label != "rev-4" || restored.Source != "rollback" || restored.State != "active" || restored.RollbackOf == nil || *restored.RollbackOf != first.ID || restored.Note != reason["reason"] || restored.CreatedBy != k.tenant.UserID || restored.ActivatedAt == nil || *restored.ActivatedAt != h.clock.Now().Format(time.RFC3339) || restored.Routes != 1 {
		t.Fatalf("rollback should create a new active version with a higher sequence number: %+v", restored)
	}
	original, copied := routesOf(t, k.version(first.ID).Bundle), routesOf(t, k.version(restored.ID).Bundle)
	if !reflect.DeepEqual(original.Routes, copied.Routes) || original.Security != copied.Security || !reflect.DeepEqual(original.Site, copied.Site) {
		t.Fatalf("rolled-back bundle should carry the previous version's routes and security settings: %+v / %+v", original, copied)
	}
	if copied.Version != "rev-4" || copied.Serial != 4 || !copied.IssuedAt.Equal(h.clock.Now()) || copied.IssuedAt.Equal(original.IssuedAt) {
		t.Fatalf("rolled-back bundle should carry a new ID and time: %+v", copied)
	}
	for id, state := range map[string]string{first.ID: "superseded", second.ID: "superseded", watched.ID: "tested"} {
		if seen := k.version(id); seen.State != state {
			t.Fatalf("%s status should be %s after rollback: %+v", seen.Label, state, seen)
		}
	}
	if status := k.rollout(); status.Active == nil || status.Active.ID != restored.ID || status.Canary != nil || status.Shadow != nil {
		t.Fatalf("rollout status after rollback: %+v", status)
	}
	got := h.sync(agent, 2, watched.Serial, "")
	if bundle := h.open(k, got.Active); bundle.Serial != 4 || *bundle.Routes[0].Query[1].Maximum != 100 || got.Shadow != nil {
		t.Fatalf("rolled-back version should be assigned to all agents immediately: %+v", got)
	}
	rows := actions(h.audit(k.tenant), "policy.rollback")
	if len(rows) != 1 || rows[0].Reason != reason["reason"] || rows[0].TargetID != restored.ID || !strings.Contains(rows[0].Summary, `"restored_label": "rev-1"`) || !strings.Contains(rows[0].Summary, `"label": "rev-4"`) {
		t.Fatalf("rollback audit row should carry the reason: %+v", rows)
	}
	h.clock.Advance(11 * time.Minute)
	expect(t, k.owner.Do("POST", k.base+"/rollback", reason), 403, "REAUTH_REQUIRED", "rollback without re-verification")
	key := h.apiKey(k.tenant, "", core.PolicyPublish)
	expect(t, key.Do("POST", k.base+"/rollback", reason), 403, "SESSION_REQUIRED", "rollback with an API key")
	if status := k.rollout(); status.Active == nil || status.Active.ID != restored.ID {
		t.Fatalf("rejected rollback should not change the active version: %+v", status)
	}
	again := k.with(k.login(k.tenant.UserID))
	h.heartbeat(agent)
	staged := again.tested()
	again.canary(staged.ID)
	if got := h.sync(agent, 4, 0, ""); h.open(k, got.Active).Serial != staged.Serial {
		t.Fatalf("canary agent should receive the new version: %+v", got.Active)
	}
	var undone versionView
	expect(t, again.owner.Do("POST", k.base+"/rollback", map[string]string{"reason": "Emergency return during canary"}), 201, "", "rollback during canary").JSON(t, &undone)
	if undone.Serial != staged.Serial+1 || undone.RollbackOf == nil || *undone.RollbackOf != second.ID || undone.State != "active" {
		t.Fatalf("rollback should restore the most recently active old version: %+v", undone)
	}
	if seen := again.version(staged.ID); seen.State != "approved" {
		t.Fatalf("cancelled canary should return to approved status: %+v", seen)
	}
	status := again.rollout()
	if status.Canary != nil || status.Active == nil || status.Active.ID != undone.ID || agentOf(status, agent.AgentID).InCanary || agentOf(status, agent.AgentID).AssignedSerial != undone.Serial {
		t.Fatalf("rollout status after rollback during canary: %+v", status)
	}
	got = h.sync(agent, staged.Serial, 0, "")
	if bundle := h.open(k, got.Active); bundle.Serial != undone.Serial || *bundle.Routes[0].Query[1].Maximum != 5 {
		t.Fatalf("canary agent should receive the rolled-back version: %+v", got.Active)
	}
	if seen := again.version(restored.ID); seen.State != "superseded" {
		t.Fatalf("active version before rollback should be superseded: %+v", seen)
	}
	for _, step := range []string{"canary", "full"} {
		expect(t, again.owner.Do("POST", k.base+"/versions/"+staged.ID+"/rollout", map[string]string{"step": step}), 409, "VERSION_STALE", "rolling out a sequence number older than the active version "+step)
	}
	if next := again.canary(again.tested().ID); next.State != "canary" || next.Serial != undone.Serial+1 {
		t.Fatalf("a newly built version should be able to enter canary after rollback: %+v", next)
	}
}

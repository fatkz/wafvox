package manage_test

import (
	"reflect"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/waf"
)

func networkWide(r *waf.Report) {
	r.ScopeOK, r.Capabilities.RouteScope = false, false
	r.ScopeIssues = []waf.Limit{{Code: "ROUTE_SCOPE_NOT_SUPPORTED", Detail: "Device policy cannot express a route scope"}}
}

func (k *kit) fortigate(slug, mode string, automated bool) map[string]any {
	return map[string]any{
		"site_id":    k.site.SiteID,
		"slug":       slug,
		"provider":   "fortigate",
		"name":       "FortiGate / test",
		"mode":       mode,
		"scope":      k.scope(),
		"settings":   map[string]any{"device_ref": "agent://secret/fg-device", "feed_id": "feed-0001", "policy_ref": "agent://secret/fg-policy", "refresh_seconds": "60"},
		"automation": map[string]any{"enabled": automated},
	}
}

func (k *kit) wide(agent *fakeAgent, slug string) connectorView {
	k.h.t.Helper()
	agent.reports(networkWide)
	created := k.create(k.fortigate(slug, "live", false))
	k.probe(created.ID, 1)
	var out connectorView
	body := map[string]any{"version": 1, "acknowledge_network_wide": true}
	expect(k.h.t, k.owner.Do("POST", api+"/connectors/"+created.ID+"/activate", body), 200, "", "activate a network-wide connector").JSON(k.h.t, &out)
	agent.reports(nil)
	return out
}

func TestNetworkWideActivationNeedsAcknowledgementRoleAndNoAutomation(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	admin, _ := k.member(core.RoleAdmin)
	developer, _ := k.member(core.RoleDeveloper)
	agent.reports(networkWide)
	created := k.create(k.fortigate("fg-edge", "live", true))
	if created.NetworkWide || created.Versions[0].NetworkWide {
		t.Fatalf("an untested version must not count as network wide: %+v", created)
	}
	if tested := k.probe(created.ID, 1); tested.Status != "tested" || tested.Health != "degraded" || tested.Report.Capabilities.RouteScope {
		t.Fatalf("a version whose route scope cannot be proven must be tested and degraded: %+v", tested)
	}
	if seen := k.view(created.ID); !seen.NetworkWide || !seen.version(t, 1).NetworkWide || seen.State != "draft" {
		t.Fatalf("a report without route scope must be flagged network wide: %+v", seen)
	}
	path := api + "/connectors/" + created.ID + "/activate"
	ack := func(version int) map[string]any {
		return map[string]any{"version": version, "acknowledge_network_wide": true}
	}
	audited := h.count(k.tenant, "audit_log")
	expect(t, k.owner.Do("POST", path, map[string]any{"version": 1}), 409, "NETWORK_WIDE_ACK_REQUIRED", "network-wide activation without acknowledgement")
	expect(t, k.owner.Do("POST", path, map[string]any{"version": 1, "acknowledge_network_wide": false}), 409, "NETWORK_WIDE_ACK_REQUIRED", "network-wide activation with a declined acknowledgement")
	expect(t, admin.Do("POST", path, map[string]any{"version": 1}), 409, "NETWORK_WIDE_ACK_REQUIRED", "admin activation without acknowledgement")
	expect(t, admin.Do("POST", path, ack(1)), 403, "PERMISSION_DENIED", "admin without the network-wide permission")
	expect(t, developer.Do("POST", path, ack(1)), 403, "PERMISSION_DENIED", "developer without the network-wide permission")
	expect(t, k.owner.Do("POST", path, ack(1)), 409, "AUTOMATION_NOT_SUPPORTED", "network-wide version with automation enabled")
	if len(agent.received("connector.put")) != 0 || h.count(k.tenant, "audit_log") != audited || k.view(created.ID).State != "draft" {
		t.Fatalf("rejected activations must not reach the agent or leave a trace")
	}
	manual := k.patch(created.ID, 1, map[string]any{"automation": map[string]any{"enabled": false}})
	if manual.LatestVersion != 2 || manual.NetworkWide {
		t.Fatalf("an untested new version must not count as network wide: %+v", manual)
	}
	k.probe(created.ID, 2)
	expect(t, admin.Do("POST", path, ack(2)), 403, "PERMISSION_DENIED", "admin with automation disabled")
	var activated connectorView
	expect(t, k.owner.Do("POST", path, ack(2)), 200, "", "acknowledged network-wide activation by the owner").JSON(t, &activated)
	if activated.State != "active" || *activated.ActiveVersion != 2 || *activated.ActiveMode != "live" || !activated.NetworkWide || !activated.version(t, 2).NetworkWide || activated.version(t, 2).Status != "active" {
		t.Fatalf("a network-wide version must activate live: %+v", activated)
	}
	sent := agent.last("connector.put").fields(t)
	if automation, _ := sent["automation"].(map[string]any); automation["enabled"] != false {
		t.Fatalf("a network-wide connector must be sent without automation: %+v", sent)
	}
	row := h.only(k.tenant, "connector.activate")
	if fields := row.fields(t); row.ActorID != k.tenant.UserID || fields["network_wide"] != true || fields["network_wide_acknowledged"] != true || fields["mode"] != "live" || fields["active_version"] != float64(2) {
		t.Fatalf("activation audit must record the network-wide acknowledgement: %+v", row)
	}
	agent.reports(func(r *waf.Report) { r.ScopeOK = false })
	bound := k.create(k.fortigate("fg-bound", "live", false))
	k.probe(bound.ID, 1)
	if seen := k.view(bound.ID); seen.NetworkWide {
		t.Fatalf("a provider that can express route scope must not count as network wide: %+v", seen)
	}
	expect(t, k.owner.Do("POST", api+"/connectors/"+bound.ID+"/activate", ack(1)), 409, "SCOPE_NOT_PROVEN", "version with provable but unproven scope")
}

func TestNetworkWideRulesLeaveOtherActivationsUnchanged(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	developer, _ := k.member(core.RoleDeveloper)
	agent.reports(networkWide)
	dry := k.create(k.fortigate("fg-dry", "dry_run", true))
	k.probe(dry.ID, 1)
	var passive connectorView
	expect(t, developer.Do("POST", api+"/connectors/"+dry.ID+"/activate", map[string]int{"version": 1}), 200, "", "dry_run network-wide version").JSON(t, &passive)
	if passive.State != "active" || *passive.ActiveMode != "dry_run" || !passive.NetworkWide {
		t.Fatalf("a dry_run version must activate without acknowledgement and show as network wide: %+v", passive)
	}
	agent.reports(nil)
	body := k.cloudflare("cf-live")
	body["mode"], body["automation"] = "live", map[string]any{"enabled": true}
	routed := k.create(body)
	k.probe(routed.ID, 1)
	var live connectorView
	expect(t, developer.Do("POST", api+"/connectors/"+routed.ID+"/activate", map[string]int{"version": 1}), 200, "", "route-scoped live version").JSON(t, &live)
	if live.State != "active" || live.NetworkWide || live.version(t, 1).NetworkWide || *live.ActiveMode != "live" {
		t.Fatalf("a route-scoped connector must not be affected: %+v", live)
	}
	rows := actions(h.audit(k.tenant), "connector.activate")
	if len(rows) != 2 || rows[0].fields(t)["network_wide"] != true || rows[0].fields(t)["network_wide_acknowledged"] != false || rows[1].fields(t)["network_wide"] != false {
		t.Fatalf("audit must record the network-wide state: %+v", rows)
	}
	if sent := agent.last("connector.put").fields(t); sent["automation"].(map[string]any)["enabled"] != true {
		t.Fatalf("automation of a route-scoped connector must be kept: %+v", sent)
	}
	agent.reports(networkWide)
	k.patch(routed.ID, 1, map[string]any{"region": "eu-west"})
	k.probe(routed.ID, 2)
	if seen := k.view(routed.ID); seen.NetworkWide || !seen.version(t, 2).NetworkWide || seen.version(t, 1).NetworkWide {
		t.Fatalf("the top-level flag must follow the report of the active version: %+v", seen)
	}
}

func TestNetworkWidePreviewAndApproveNeedDoubleConfirmation(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	admin, adminUser := k.member(core.RoleAdmin)
	publisher, _ := k.member(core.RolePublisher)
	routed := k.live("cf-main")
	wide := k.wide(agent, "fg-edge")
	plain := k.preview(routed.ID)
	if plain.NetworkWide || plain.Summary.NetworkWide != 0 || plain.Targets[0].NetworkWide {
		t.Fatalf("a route-scoped preview must not be network wide: %+v", plain)
	}
	ordinary := k.as(publisher).approve(k.as(publisher).preview(routed.ID))
	if ordinary.State != "active" {
		t.Fatalf("a route-scoped restriction must not need an extra confirmation: %+v", ordinary)
	}
	if seen := k.restriction(ordinary.RestrictionID); seen.NetworkWide || seen.Targets[0].NetworkWide {
		t.Fatalf("a route-scoped restriction must not show as network wide: %+v", seen)
	}
	h.clock.Advance(time.Second)
	p := k.preview(routed.ID, wide.ID)
	if !p.NetworkWide || p.Summary.NetworkWide != 1 || p.Summary.Targets != 2 {
		t.Fatalf("a network-wide target must be flagged in the preview: %+v", p)
	}
	for _, target := range p.Targets {
		if target.NetworkWide != (target.Slug == "fg-edge") || target.Provider == "" {
			t.Fatalf("the target flag must come from the connector report: %+v", target)
		}
	}
	if row := actions(h.audit(k.tenant), "restriction.preview"); row[len(row)-1].fields(t)["network_wide"] != float64(1) {
		t.Fatalf("preview audit must carry the network-wide target count: %+v", row[len(row)-1])
	}
	path := approvePath(p.PreviewID)
	confirmed := map[string]any{"approval_token": p.ApprovalToken, "confirm_network_wide": true}
	before := h.count(k.tenant, "managed_restrictions")
	expect(t, k.owner.Do("POST", path, token(p)), 409, "NETWORK_WIDE_CONFIRMATION_REQUIRED", "network-wide restriction without the second confirmation")
	expect(t, k.owner.Do("POST", path, map[string]any{"approval_token": p.ApprovalToken, "confirm_network_wide": false}), 409, "NETWORK_WIDE_CONFIRMATION_REQUIRED", "declined second confirmation")
	expect(t, k.owner.Do("POST", path, map[string]any{"approval_token": p.ApprovalToken + "x", "confirm_network_wide": true}), 403, "APPROVAL_REJECTED", "wrong approval value with the second confirmation")
	mine := k.as(admin).preview(routed.ID, wide.ID)
	own := map[string]any{"approval_token": mine.ApprovalToken, "confirm_network_wide": true}
	expect(t, admin.Do("POST", approvePath(mine.PreviewID), token(mine)), 409, "NETWORK_WIDE_CONFIRMATION_REQUIRED", "admin request without the second confirmation")
	expect(t, admin.Do("POST", approvePath(mine.PreviewID), own), 403, "PERMISSION_DENIED", "admin without the network-wide permission")
	expect(t, admin.Do("POST", approvePath(mine.PreviewID), own), 403, "PERMISSION_DENIED", "a rejected approval must not consume the preview")
	used := true
	h.scalar(k.tenant, "SELECT bool_or(used_at IS NOT NULL) FROM waf.restriction_previews WHERE id IN ($1, $2)", &used, p.PreviewID, mine.PreviewID)
	if used || h.count(k.tenant, "managed_restrictions") != before || len(agent.received("restriction.apply")) != 1 {
		t.Fatalf("rejected network-wide approvals must not consume the preview or reach the agent")
	}
	var approved approvalView
	expect(t, k.owner.Do("POST", path, confirmed), 202, "", "doubly confirmed network-wide restriction by the owner").JSON(t, &approved)
	if approved.State != "active" || len(approved.Actions) != 2 {
		t.Fatalf("a doubly confirmed restriction must be applied: %+v", approved)
	}
	expect(t, k.owner.Do("POST", path, confirmed), 409, "PREVIEW_USED", "approved preview a second time")
	rows := actions(h.audit(k.tenant), "restriction.approve")
	last := rows[len(rows)-1]
	if fields := last.fields(t); last.TargetID != approved.RestrictionID || last.ActorID != k.tenant.UserID || fields["network_wide"] != true || rows[0].fields(t)["network_wide"] != false || rows[0].ActorID == adminUser.UserID {
		t.Fatalf("approval audit must record the network-wide confirmation: %+v", rows)
	}
	seen := k.restriction(approved.RestrictionID)
	if !seen.NetworkWide || len(seen.Targets) != 2 {
		t.Fatalf("restriction must show as network wide: %+v", seen)
	}
	for _, target := range seen.Targets {
		if target.NetworkWide != (target.Slug == "fg-edge") {
			t.Fatalf("network-wide flag of the target is wrong: %+v", target)
		}
	}
	listed := k.restrictions("")
	if len(listed) != 2 || !listed[0].NetworkWide || listed[1].NetworkWide || !reflect.DeepEqual(targetWide(listed[0].Targets), targetWide(seen.Targets)) {
		t.Fatalf("list must carry the network-wide flag: %+v", listed)
	}
	agent.on("restriction.preview", func(o order) answer {
		return answer{ID: o.ID, OK: true, Result: map[string]any{
			"local": map[string]any{"applicable": true, "issues": []any{}},
			"targets": []map[string]any{
				{"connector_id": "cf-main", "applicable": true},
				{"connector_id": "fg-edge", "applicable": false, "issues": []map[string]string{{"code": "FEED_NOT_BOUND", "detail": "List is not bound to the device policy"}}},
			},
		}}
	})
	skipped := k.as(publisher).preview(routed.ID, wide.ID)
	if skipped.NetworkWide || skipped.Summary.NetworkWide != 0 || skipped.Summary.NotApplicable != 1 {
		t.Fatalf("a non-applicable network-wide target must not need the second confirmation: %+v", skipped)
	}
	if partial := k.as(publisher).approve(skipped); partial.RestrictionID == "" {
		t.Fatalf("approval must work as before without an applicable network-wide target: %+v", partial)
	}
}

func targetWide(targets []targetView) map[string]bool {
	out := map[string]bool{}
	for _, target := range targets {
		out[target.Slug] = target.NetworkWide
	}
	return out
}

func TestNetworkWideFlagIsBoundIntoPreviewDigest(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	routed := k.live("cf-main")
	wide := k.wide(agent, "fg-edge")
	downgraded := k.preview(routed.ID)
	var first, second string
	h.scalar(k.tenant, "SELECT digest FROM waf.restriction_previews WHERE id = $1", &first, downgraded.PreviewID)
	agent.reports(networkWide)
	if retested := k.probe(routed.ID, 1); retested.Status != "active" {
		t.Fatalf("a retested active version must stay active: %+v", retested)
	}
	expect(t, k.owner.Do("POST", approvePath(downgraded.PreviewID), token(downgraded)), 409, "PREVIEW_STALE", "target turned network wide after the preview")
	expect(t, k.owner.Do("POST", approvePath(downgraded.PreviewID), map[string]any{"approval_token": downgraded.ApprovalToken, "confirm_network_wide": true}), 409, "PREVIEW_STALE", "stale preview with the second confirmation")
	again := k.preview(routed.ID)
	h.scalar(k.tenant, "SELECT digest FROM waf.restriction_previews WHERE id = $1", &second, again.PreviewID)
	if !again.NetworkWide || !again.Targets[0].NetworkWide || first == second {
		t.Fatalf("the preview digest must change when the flag changes: %+v", again)
	}
	expect(t, k.owner.Do("POST", approvePath(again.PreviewID), token(again)), 409, "NETWORK_WIDE_CONFIRMATION_REQUIRED", "the new preview needs the second confirmation")
	both := k.preview(routed.ID, wide.ID)
	agent.reports(nil)
	k.probe(wide.ID, 1)
	body := map[string]any{"approval_token": both.ApprovalToken, "confirm_network_wide": true}
	expect(t, k.owner.Do("POST", approvePath(both.PreviewID), body), 409, "PREVIEW_STALE", "target whose flag changed after the preview")
	if h.count(k.tenant, "managed_restrictions") != 0 {
		t.Fatalf("stale previews must not create a restriction")
	}
	if seen := k.view(wide.ID); seen.NetworkWide || seen.State != "active" {
		t.Fatalf("the flag of a retested active version must be updated: %+v", seen)
	}
}

package manage_test

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/manage"
	"wafcore/internal/waf"
)

var operationShape = regexp.MustCompile(`^[a-zA-Z0-9_-]{12,80}$`)

func approvePath(preview string) string {
	return api + "/restrictions/" + preview + "/approve"
}

func token(preview previewView) map[string]string {
	return map[string]string{"approval_token": preview.ApprovalToken}
}

func TestPreviewReturnsMaskedPlanPerTarget(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	first, second := k.live("cf-main"), k.live("cf-edge")
	got := expect(t, k.owner.Do("POST", api+"/restrictions/preview", k.previewBody(first.ID, second.ID)), 201, "", "preview restriction")
	leaks(t, "preview response", string(got.Body))
	var p previewView
	got.JSON(t, &p)
	if !core.UUID.MatchString(p.PreviewID) || len(p.ApprovalToken) < 40 || p.ExpiresAt != h.clock.Now().Add(10*time.Minute).Format(time.RFC3339) {
		t.Fatalf("preview must have an id, a single-use value and a 10 minute lifetime: %+v", p)
	}
	if p.SiteID != k.site.SiteID || p.Address != "203.0.113.25" || p.RouteID != "search-v1" || p.TTLSeconds != 600 || p.Reason != "Verified attack source" || p.Scope != (waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"}) {
		t.Fatalf("preview must reflect the request: %+v", p)
	}
	if !p.Local.Applicable || p.Local.Issues == nil || len(p.Targets) != 2 || p.Summary.Targets != 2 || p.Summary.Applicable != 2 || p.Summary.NotApplicable != 0 {
		t.Fatalf("preview must carry the local result and the target summary: %+v", p)
	}
	slugs := map[string]string{first.ID: "cf-main", second.ID: "cf-edge"}
	for _, target := range p.Targets {
		if slugs[target.ConnectorID] != target.Slug || target.Version != 1 || target.Provider != "cloudflare" || target.Mode != "dry_run" || !target.Applicable || target.Issues == nil {
			t.Fatalf("target must carry connector id, slug and applicability: %+v", target)
		}
		if len(target.Steps) != 2 || len(target.Rollback) != 1 || target.Rollback[0].Operation != "remove" || target.Rollback[0].Method != "DELETE" {
			t.Fatalf("target must carry the request steps and the rollback plan: %+v", target)
		}
		add := target.Steps[1]
		if add.Operation != "add" || add.Method != "POST" || !strings.HasPrefix(add.URL, "https://api.cloudflare.com/") || add.Body == nil || add.Note != "Adds a single address" {
			t.Fatalf("the add step must be returned as the agent sent it: %+v", add)
		}
		if add.Headers["Authorization"] != "Bearer "+hidden || add.Headers["X-Api-Key"] != hidden || add.Headers["Idempotency-Key"] != "act_demo_000001-ban" || add.Headers["Content-Type"] != "application/json" {
			t.Fatalf("step headers must be masked: %+v", add.Headers)
		}
		delete(slugs, target.ConnectorID)
	}
	if len(slugs) != 0 {
		t.Fatalf("expected one target for every selected connector: %+v", p.Targets)
	}
	sent := agent.last("restriction.preview").fields(t)
	want := map[string]any{
		"address": "203.0.113.25", "route_id": "search-v1", "reason_code": "MANUAL_OPERATOR", "ttl_seconds": float64(600),
		"scope":      map[string]any{"environment": "test", "host": "shop.example.com", "method": "GET", "path": "/search"},
		"connectors": []any{map[string]any{"id": "cf-edge", "version": float64(1)}, map[string]any{"id": "cf-main", "version": float64(1)}},
	}
	if !reflect.DeepEqual(sent, want) {
		t.Fatalf("preview command must carry only the contract fields: %+v", sent)
	}
	var hash, digest, stored string
	h.scalar(k.tenant, "SELECT approval_hash FROM waf.restriction_previews WHERE id = $1", &hash, p.PreviewID)
	h.scalar(k.tenant, "SELECT digest FROM waf.restriction_previews WHERE id = $1", &digest, p.PreviewID)
	h.scalar(k.tenant, "SELECT request::text || result::text FROM waf.restriction_previews WHERE id = $1", &stored, p.PreviewID)
	sum := sha256.Sum256([]byte(p.ApprovalToken))
	if hash != hex.EncodeToString(sum[:]) || len(digest) != 64 || strings.Contains(stored, p.ApprovalToken) {
		t.Fatalf("only the digest of the approval value may be stored: %s", hash)
	}
	row := h.only(k.tenant, "restriction.preview")
	fields := row.fields(t)
	if row.TargetType != "restriction_preview" || row.TargetID != p.PreviewID || row.Reason != p.Reason || fields["address"] != p.Address || fields["connectors"] != float64(2) || fields["applicable"] != float64(2) || fields["site_id"] != k.site.SiteID {
		t.Fatalf("preview audit must carry identifiers and counts: %+v", row)
	}
	if strings.Contains(row.Summary, p.ApprovalToken) || strings.Contains(row.Summary, "api.cloudflare.com") {
		t.Fatalf("preview audit must not carry the approval value or steps: %s", row.Summary)
	}
	agent.on("restriction.preview", func(o order) answer {
		return answer{ID: o.ID, OK: true, Result: map[string]any{
			"local": map[string]any{"applicable": false, "issues": []map[string]string{{"code": "ALREADY_RESTRICTED", "detail": "Address is already restricted"}}},
			"targets": []map[string]any{
				{"connector_id": "cf-main", "version": 1, "provider": "cloudflare", "mode": "dry_run", "applicable": true, "issues": []any{}, "steps": []any{}, "rollback": []any{}},
				{"connector_id": "cf-edge", "version": 1, "provider": "cloudflare", "mode": "dry_run", "applicable": false, "issues": []map[string]string{{"code": "ROUTE_SCOPE_NOT_SUPPORTED", "detail": "Route scope cannot be expressed"}}},
			},
		}}
	})
	mixed := k.preview(first.ID, second.ID)
	if mixed.Summary.Targets != 2 || mixed.Summary.Applicable != 1 || mixed.Summary.NotApplicable != 1 || mixed.Local.Applicable || len(mixed.Local.Issues) != 1 || mixed.Local.Issues[0]["code"] != "ALREADY_RESTRICTED" {
		t.Fatalf("a non-applicable target must be summarized: %+v", mixed)
	}
	for _, target := range mixed.Targets {
		if target.Slug == "cf-edge" && (target.Applicable || len(target.Issues) != 1 || target.Issues[0]["code"] != "ROUTE_SCOPE_NOT_SUPPORTED" || target.Steps == nil || target.Rollback == nil) {
			t.Fatalf("a non-applicable target must carry its reason: %+v", target)
		}
	}
	for name, result := range map[string]map[string]any{
		"missing target":         {"local": map[string]any{"applicable": true}, "targets": []map[string]any{{"connector_id": "cf-main", "applicable": true}}},
		"foreign target":         {"local": map[string]any{"applicable": true}, "targets": []map[string]any{{"connector_id": "cf-main", "applicable": true}, {"connector_id": "other", "applicable": true}}},
		"without a local result": {"targets": []map[string]any{{"connector_id": "cf-main", "applicable": true}, {"connector_id": "cf-edge", "applicable": true}}},
	} {
		agent.on("restriction.preview", func(o order) answer { return answer{ID: o.ID, OK: true, Result: result} })
		expect(t, k.owner.Do("POST", api+"/restrictions/preview", k.previewBody(first.ID, second.ID)), 502, "AGENT_RESULT_INVALID", name)
	}
	if total := h.count(k.tenant, "restriction_previews"); total != 2 {
		t.Fatalf("only the two valid previews must be stored: %d", total)
	}
}

func TestPreviewWithoutConnectorsIsLocalOnly(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	p := k.preview()
	if p.Targets == nil || len(p.Targets) != 0 || p.Summary.Targets != 0 || !p.Local.Applicable {
		t.Fatalf("a preview without connectors must carry only the local result: %+v", p)
	}
	if sent := agent.last("restriction.preview").fields(t); !reflect.DeepEqual(sent["connectors"], []any{}) {
		t.Fatalf("a preview without connectors must send an empty list: %+v", sent)
	}
	approved := k.approve(p)
	if approved.State != "active" || approved.Actions == nil || len(approved.Actions) != 0 || !strings.HasPrefix(approved.LocalID, "rst_") {
		t.Fatalf("a local-only restriction must be active: %+v", approved)
	}
	seen := k.restriction(approved.RestrictionID)
	if seen.State != "active" || seen.Local == nil || seen.Local.State != "active" || len(seen.Targets) != 0 || seen.Summary.Targets != 0 || seen.Stale {
		t.Fatalf("a local-only restriction must show the local result: %+v", seen)
	}
	var revoked revokeView
	expect(t, k.owner.Do("POST", api+"/restrictions/"+approved.RestrictionID+"/revoke", map[string]string{"reason": "Local-only restriction removed"}), 202, "", "revoke a local restriction").JSON(t, &revoked)
	if revoked.State != "revoking" || revoked.Receipts == nil || len(revoked.Receipts) != 0 {
		t.Fatalf("revoking a local restriction must be accepted without receipts: %+v", revoked)
	}
	if after := k.restriction(approved.RestrictionID); after.State != "revoked" || after.Local.State != "revoked" {
		t.Fatalf("a local restriction must be revoked once removed: %+v", after)
	}
}

func TestPreviewValidation(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	k.serving()
	active := k.live("cf-main")
	draft := k.create(k.cloudflare("cf-draft"))
	elsewhere := k.sibling("api.example.com")
	elsewhere.serving()
	foreign := elsewhere.live("cf-main")
	set := func(key string, value any) func(map[string]any) {
		return func(body map[string]any) { body[key] = value }
	}
	cases := []struct {
		name   string
		change func(map[string]any)
		status int
		code   string
	}{
		{"network prefix", set("address", "203.0.113.0/24"), 400, "ADDRESS_INVALID"},
		{"private address", set("address", "10.0.0.5"), 400, "ADDRESS_INVALID"},
		{"private address 172", set("address", "172.16.4.1"), 400, "ADDRESS_INVALID"},
		{"private address 192", set("address", "192.168.1.1"), 400, "ADDRESS_INVALID"},
		{"loopback", set("address", "127.0.0.1"), 400, "ADDRESS_INVALID"},
		{"link-local", set("address", "169.254.1.1"), 400, "ADDRESS_INVALID"},
		{"multicast", set("address", "224.0.0.1"), 400, "ADDRESS_INVALID"},
		{"unspecified address", set("address", "0.0.0.0"), 400, "ADDRESS_INVALID"},
		{"IPv6 loopback", set("address", "::1"), 400, "ADDRESS_INVALID"},
		{"IPv6 link-local", set("address", "fe80::1"), 400, "ADDRESS_INVALID"},
		{"IPv6 private", set("address", "fc00::1"), 400, "ADDRESS_INVALID"},
		{"IPv6 multicast", set("address", "ff02::1"), 400, "ADDRESS_INVALID"},
		{"mapped IPv4", set("address", "::ffff:203.0.113.5"), 400, "ADDRESS_INVALID"},
		{"leading zeros", set("address", "203.000.113.5"), 400, "ADDRESS_INVALID"},
		{"uppercase IPv6", set("address", "2001:DB8::1"), 400, "ADDRESS_INVALID"},
		{"uncompressed IPv6", set("address", "2001:db8:0:0::1"), 400, "ADDRESS_INVALID"},
		{"zoned IPv6", set("address", "2001:db8::1%eth0"), 400, "ADDRESS_INVALID"},
		{"host name", set("address", "example.com"), 400, "ADDRESS_INVALID"},
		{"empty address", set("address", ""), 400, "ADDRESS_INVALID"},
		{"missing address", func(b map[string]any) { delete(b, "address") }, 400, "ADDRESS_INVALID"},
		{"short duration", set("ttl_seconds", 59), 400, "TTL_INVALID"},
		{"long duration", set("ttl_seconds", 3601), 400, "TTL_INVALID"},
		{"missing duration", func(b map[string]any) { delete(b, "ttl_seconds") }, 400, "TTL_INVALID"},
		{"short reason", set("reason", "tiny"), 400, "REASON_INVALID"},
		{"long reason", set("reason", strings.Repeat("a", 251)), 400, "REASON_INVALID"},
		{"reason with a control character", set("reason", "reason with a line\nbreak inside"), 400, "REASON_INVALID"},
		{"missing route", set("route_id", ""), 400, "ROUTE_INVALID"},
		{"long route", set("route_id", strings.Repeat("r", 101)), 400, "ROUTE_INVALID"},
		{"different host", set("scope", map[string]string{"environment": "test", "host": "other.example.com", "method": "GET", "path": "/search"}), 400, "SCOPE_INVALID"},
		{"invalid method", set("scope", map[string]string{"environment": "test", "host": "shop.example.com", "method": "FETCH", "path": "/search"}), 400, "SCOPE_INVALID"},
		{"missing scope", func(b map[string]any) { delete(b, "scope") }, 400, "SCOPE_INVALID"},
		{"malformed connector id", set("connector_ids", []string{"cf-main"}), 400, "CONNECTORS_INVALID"},
		{"duplicate connector", set("connector_ids", []string{active.ID, active.ID}), 400, "CONNECTORS_INVALID"},
		{"unknown connector", set("connector_ids", []string{unknownID}), 404, "CONNECTOR_UNKNOWN"},
		{"connector of another site", set("connector_ids", []string{foreign.ID}), 404, "CONNECTOR_UNKNOWN"},
		{"draft connector", set("connector_ids", []string{draft.ID}), 409, "CONNECTOR_NOT_ACTIVE"},
		{"unknown site", set("site_id", unknownID), 404, "SITE_UNKNOWN"},
		{"malformed event id", set("event_id", "evt 1"), 400, "EVENT_INVALID"},
		{"unknown field", set("org_id", unknownID), 400, "JSON_INVALID"},
	}
	before := h.count(k.tenant, "agent_commands")
	for _, c := range cases {
		body := k.previewBody(active.ID)
		c.change(body)
		expect(t, k.owner.Do("POST", api+"/restrictions/preview", body), c.status, c.code, c.name)
	}
	if h.count(k.tenant, "restriction_previews") != 0 || h.count(k.tenant, "agent_commands") != before {
		t.Fatalf("rejected previews must leave no rows and no commands")
	}
	body := k.previewBody(active.ID)
	body["address"], body["ttl_seconds"] = "2001:db8::25", 60
	var p previewView
	expect(t, k.owner.Do("POST", api+"/restrictions/preview", body), 201, "", "IPv6 preview").JSON(t, &p)
	if p.Address != "2001:db8::25" || p.TTLSeconds != 60 {
		t.Fatalf("an IPv6 address must be accepted: %+v", p)
	}
}

func TestApproveReturnsMasterAndChildIds(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	first, second := k.live("cf-main"), k.live("cf-edge")
	p := k.preview(first.ID, second.ID)
	h.clock.Advance(30 * time.Second)
	agent.settle()
	got := expect(t, k.owner.Do("POST", approvePath(p.PreviewID), token(p)), 202, "", "approve restriction")
	leaks(t, "approval response", string(got.Body))
	var approved approvalView
	got.JSON(t, &approved)
	expires := h.clock.Now().Add(600 * time.Second).Format(time.RFC3339)
	if !core.UUID.MatchString(approved.RestrictionID) || !strings.HasPrefix(approved.LocalID, "rst_") || approved.State != "active" || approved.ExpiresAt != expires || len(approved.Actions) != 2 || approved.Rejected == nil || len(approved.Rejected) != 0 {
		t.Fatalf("approval must return the master and child ids: %+v", approved)
	}
	ids := map[string]string{"cf-main": first.ID, "cf-edge": second.ID}
	for _, action := range approved.Actions {
		if !strings.HasPrefix(action.ActionID, "act_") || ids[action.Slug] != action.ConnectorID || action.Provider != "cloudflare" {
			t.Fatalf("child action must carry the connector id and slug: %+v", action)
		}
	}
	sent := agent.last("restriction.apply").fields(t)
	want := map[string]any{
		"restriction_id": approved.RestrictionID, "address": "203.0.113.25", "route_id": "search-v1", "reason_code": "MANUAL_OPERATOR", "expires_at": expires, "actor": k.tenant.UserID,
		"scope":      map[string]any{"environment": "test", "host": "shop.example.com", "method": "GET", "path": "/search"},
		"connectors": []any{map[string]any{"id": "cf-edge", "version": float64(1)}, map[string]any{"id": "cf-main", "version": float64(1)}},
	}
	if !reflect.DeepEqual(sent, want) {
		t.Fatalf("apply command must carry the contract fields: %+v", sent)
	}
	listed := k.restrictions("?site_id=" + k.site.SiteID)
	if len(listed) != 1 || listed[0].ID != approved.RestrictionID || listed[0].State != "active" || listed[0].LocalID != approved.LocalID || listed[0].Address != "203.0.113.25" || listed[0].CreatedBy != k.tenant.UserID || listed[0].ApprovedBy != k.tenant.UserID || listed[0].PreviewID != p.PreviewID || listed[0].Reason != p.Reason || listed[0].ExpiresAt != expires {
		t.Fatalf("the approved restriction must be stored: %+v", listed)
	}
	if len(listed[0].Targets) != 2 || listed[0].Targets[0].State != "pending" || !listed[0].Stale || listed[0].StaleReason != "SNAPSHOT" {
		t.Fatalf("list must return the stored snapshot without reaching the agent: %+v", listed[0])
	}
	row := h.only(k.tenant, "restriction.approve")
	fields := row.fields(t)
	if row.TargetType != "managed_restriction" || row.TargetID != approved.RestrictionID || row.Reason != p.Reason || fields["preview_id"] != p.PreviewID || fields["address"] != "203.0.113.25" || fields["connectors"] != float64(2) || fields["state"] != "requested" || strings.Contains(row.Summary, p.ApprovalToken) {
		t.Fatalf("approval audit must carry the identifiers: %+v", row)
	}
	used := false
	h.scalar(k.tenant, "SELECT used_at IS NOT NULL FROM waf.restriction_previews WHERE id = $1", &used, p.PreviewID)
	if !used {
		t.Fatalf("the approved preview must be marked as used")
	}
}

func TestApprovePartialAndFailedOutcomes(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	first, second := k.live("cf-main"), k.live("cf-edge")
	agent.on("restriction.apply", func(o order) answer {
		return answer{ID: o.ID, OK: true, Result: map[string]any{
			"local_id": "rst_partial_000001",
			"actions":  []map[string]string{{"action_id": "act_partial_000001", "connector_id": "cf-main"}},
			"rejected": []map[string]string{{"connector_id": "cf-edge", "code": "QUOTA_EXCEEDED"}},
		}}
	})
	partial := k.approve(k.preview(first.ID, second.ID))
	if partial.State != "partial" || len(partial.Actions) != 1 || partial.Actions[0].ConnectorID != first.ID || len(partial.Rejected) != 1 || partial.Rejected[0].ConnectorID != second.ID || partial.Rejected[0].Slug != "cf-edge" || partial.Rejected[0].Code != "QUOTA_EXCEEDED" || partial.Rejected[0].Provider != "cloudflare" {
		t.Fatalf("partial success must be returned explicitly: %+v", partial)
	}
	stored := k.restrictions("")[0]
	if stored.State != "partial" || stored.Summary.Failed != 1 || stored.Summary.Pending != 1 || stored.Summary.Targets != 2 {
		t.Fatalf("partial success must be stored: %+v", stored)
	}
	for _, target := range stored.Targets {
		if target.Slug == "cf-edge" && (target.State != "failed" || target.ErrorCode != "QUOTA_EXCEEDED" || target.ActionID != "") {
			t.Fatalf("a rejected target must carry its error code: %+v", target)
		}
	}
	agent.on("restriction.apply", func(o order) answer {
		return answer{ID: o.ID, OK: true, Result: map[string]any{"local_id": "rst_unreported_0001", "actions": []any{}}}
	})
	silent := k.approve(k.preview(first.ID))
	if silent.State != "partial" || len(silent.Rejected) != 1 || silent.Rejected[0].Code != "NOT_REPORTED" {
		t.Fatalf("a target the agent does not report must count as rejected: %+v", silent)
	}
	agent.failing("restriction.apply", "ENFORCER_DOWN")
	p := k.preview(first.ID)
	got := expect(t, k.owner.Do("POST", approvePath(p.PreviewID), token(p)), 502, "ENFORCER_DOWN", "agent refuses the apply")
	failed := problemOf(t, got).RestrictionID
	if !core.UUID.MatchString(failed) {
		t.Fatalf("error response must carry the restriction id: %s", got.Body)
	}
	expect(t, k.owner.Do("POST", approvePath(p.PreviewID), token(p)), 409, "PREVIEW_USED", "same preview after a failed approval")
	for _, item := range k.restrictions("") {
		if item.ID == failed && item.State != "failed" {
			t.Fatalf("a restriction refused by the agent must be failed: %+v", item)
		}
	}
	agent.on("restriction.apply", func(o order) answer { return answer{ID: o.ID, OK: true, Result: map[string]any{"actions": []any{}}} })
	p = k.preview()
	expect(t, k.owner.Do("POST", approvePath(p.PreviewID), token(p)), 502, "AGENT_RESULT_INVALID", "agent answer without a local id")
}

func TestPreviewBinding(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	connector := k.live("cf-main")
	admin, _ := k.member(core.RoleAdmin)
	other := h.tenant()
	p := k.preview(connector.ID)
	path := approvePath(p.PreviewID)
	wrong := map[string]string{"approval_token": p.ApprovalToken + "x"}
	expect(t, k.owner.Do("POST", path, wrong), 403, "APPROVAL_REJECTED", "wrong approval value")
	expect(t, k.owner.Do("POST", path, map[string]string{}), 400, "APPROVAL_TOKEN_REQUIRED", "without an approval value")
	expect(t, admin.Do("POST", path, token(p)), 403, "PREVIEW_NOT_YOURS", "preview of another user")
	expect(t, admin.Do("POST", path, wrong), 403, "APPROVAL_REJECTED", "another user with a wrong value")
	expect(t, other.owner.Do("POST", path, token(p)), 404, "PREVIEW_UNKNOWN", "approval from another organization")
	expect(t, with(other.owner, core.OrganizationHeader, k.tenant.OrgID).Do("POST", path, token(p)), 404, "ORGANIZATION_UNKNOWN", "approval with the header of a foreign organization")
	expect(t, k.owner.Do("POST", approvePath(unknownID), token(p)), 404, "PREVIEW_UNKNOWN", "unknown preview")
	expect(t, k.owner.Do("POST", approvePath("preview"), token(p)), 404, "PREVIEW_UNKNOWN", "malformed preview id")
	if h.count(k.tenant, "managed_restrictions") != 0 || len(agent.received("restriction.apply")) != 0 {
		t.Fatalf("rejected approvals must not create a restriction")
	}
	approved := k.approve(p)
	expect(t, k.owner.Do("POST", path, token(p)), 409, "PREVIEW_USED", "second use")
	expect(t, k.owner.Do("POST", path, wrong), 409, "PREVIEW_USED", "wrong value on a used preview")
	expect(t, admin.Do("POST", path, token(p)), 409, "PREVIEW_USED", "another user on a used preview")
	late := k.preview(connector.ID)
	h.clock.Advance(10*time.Minute + time.Second)
	agent.settle()
	fresh := k.as(k.login(k.tenant.UserID))
	expect(t, k.owner.Do("POST", approvePath(late.PreviewID), token(late)), 403, "REAUTH_REQUIRED", "approve with an old session")
	expect(t, fresh.owner.Do("POST", approvePath(late.PreviewID), token(late)), 410, "PREVIEW_EXPIRED", "expired preview")
	stale := fresh.preview(connector.ID)
	fresh.patch(connector.ID, 1, map[string]any{"region": "eu-west"})
	expect(t, fresh.owner.Do("POST", approvePath(stale.PreviewID), token(stale)), 202, "", "a draft version must not make the preview stale")
	stale = fresh.preview(connector.ID)
	fresh.probe(connector.ID, 2)
	fresh.activate(connector.ID, 2)
	expect(t, fresh.owner.Do("POST", approvePath(stale.PreviewID), token(stale)), 409, "PREVIEW_STALE", "active version changed")
	expect(t, fresh.owner.Do("POST", approvePath(stale.PreviewID), token(stale)), 409, "PREVIEW_STALE", "a stale preview must not be consumed")
	again := fresh.preview(connector.ID)
	if current := fresh.approve(again); len(current.Actions) != 1 {
		t.Fatalf("a new preview must be approvable: %+v", current)
	}
	if sent := agent.last("restriction.apply").fields(t); !reflect.DeepEqual(sent["connectors"], []any{map[string]any{"id": "cf-main", "version": float64(2)}}) {
		t.Fatalf("approval must send the current active version: %+v", sent)
	}
	closing := fresh.preview(connector.ID)
	expect(t, fresh.owner.Do("POST", api+"/connectors/"+connector.ID+"/disable", nil), 200, "", "disable connector")
	expect(t, fresh.owner.Do("POST", approvePath(closing.PreviewID), token(closing)), 409, "PREVIEW_STALE", "connector disabled")
	if total := h.count(k.tenant, "managed_restrictions"); total != 3 || len(agent.received("restriction.apply")) != 3 {
		t.Fatalf("only three approvals must create a restriction: %d", total)
	}
	if rows := actions(h.audit(k.tenant), "restriction.approve"); len(rows) != 3 || rows[0].TargetID != approved.RestrictionID {
		t.Fatalf("every successful approval must write exactly one audit row: %+v", rows)
	}
	key := h.apiKey(k, "", core.RestrictionApprove, core.RestrictionRead)
	expect(t, key.Do("POST", approvePath(closing.PreviewID), token(closing)), 403, "SESSION_REQUIRED", "approve with an API key")
}

func TestConcurrentApprovesExactlyOneWins(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	connector := k.live("cf-main")
	p := k.preview(connector.ID)
	var calls []<-chan coretest.Result
	for range 4 {
		calls = append(calls, async(k.owner, "POST", approvePath(p.PreviewID), token(p)))
	}
	won := 0
	for _, call := range calls {
		got := await(t, call, 8*time.Second)
		switch {
		case got.Status == 202:
			won++
		case got.Status == 409 && got.Code() == "PREVIEW_USED":
		default:
			t.Fatalf("a concurrent approval returned an unexpected answer: %d %s", got.Status, got.Body)
		}
	}
	if won != 1 || h.count(k.tenant, "managed_restrictions") != 1 || len(agent.received("restriction.apply")) != 1 || len(actions(h.audit(k.tenant), "restriction.approve")) != 1 {
		t.Fatalf("exactly one of the concurrent approvals must win: %d", won)
	}
}

func TestGetRestrictionMergesLocalResultWithEachAction(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	first, second := k.live("cf-main"), k.live("cf-edge")
	p := k.preview(first.ID, second.ID)
	approved := k.approve(p)
	h.clock.Advance(100 * time.Second)
	agent.settle()
	seen := k.restriction(approved.RestrictionID)
	if seen.ID != approved.RestrictionID || seen.SiteID != k.site.SiteID || seen.PreviewID != p.PreviewID || seen.Address != "203.0.113.25" || seen.RouteID != "search-v1" || seen.Reason != p.Reason || seen.State != "active" || seen.LocalID != approved.LocalID || seen.ExpiresAt != approved.ExpiresAt || seen.RemainingSeconds != 500 || seen.Stale || seen.StaleReason != "" {
		t.Fatalf("restriction view must carry the stored row: %+v", seen)
	}
	if seen.Local == nil || seen.Local.State != "active" || seen.Local.ExpiresAt != approved.ExpiresAt || seen.Local.StartsAt == "" || seen.UpdatedAt != h.clock.Now().Format(time.RFC3339) {
		t.Fatalf("the local result must come from the live answer: %+v", seen)
	}
	actionIDs := map[string]string{}
	for _, action := range approved.Actions {
		actionIDs[action.Slug] = action.ActionID
	}
	connectorIDs := map[string]string{"cf-main": first.ID, "cf-edge": second.ID}
	if len(seen.Targets) != 2 {
		t.Fatalf("every target must be shown: %+v", seen.Targets)
	}
	for _, target := range seen.Targets {
		if target.ActionID != actionIDs[target.Slug] || target.ConnectorID != connectorIDs[target.Slug] || target.ConnectorVersion != 1 || target.Provider != "cloudflare" || target.Mode != "dry_run" {
			t.Fatalf("target identifiers are wrong: %+v", target)
		}
		if target.State != "confirmed" || target.VerificationLevel != "membership_checked" || target.RemoteRef != "rem-"+target.Slug || target.CheckedAt == nil || target.ExpiresAt != approved.ExpiresAt || target.RemainingSeconds != 500 || target.Attempts != 1 || target.ErrorCode != "" || target.Overdue {
			t.Fatalf("target must carry the live state: %+v", target)
		}
	}
	if seen.Summary.Targets != 2 || seen.Summary.Confirmed != 2 || seen.Summary.Pending != 0 || seen.Summary.Failed != 0 || seen.Summary.Overdue != 0 {
		t.Fatalf("summary is wrong: %+v", seen.Summary)
	}
	if sent := agent.last("restriction.get").fields(t); !reflect.DeepEqual(sent, map[string]any{"restriction_id": approved.RestrictionID, "local_id": approved.LocalID}) {
		t.Fatalf("read command must carry only the identifiers: %+v", sent)
	}
	agent.mutate(approved.RestrictionID, func(record *applied) {
		record.actions[0]["state"], record.actions[0]["error_code"] = "failed", "REQUEST_REJECTED"
		record.actions[1]["state"], record.actions[1]["verification_level"], record.actions[1]["overdue"], record.actions[1]["attempts"], record.actions[1]["error_code"] = "submitted", "accepted", true, 4, "REMOVAL_OVERDUE"
		delete(record.actions[1], "checked_at")
	})
	mixed := k.restriction(approved.RestrictionID)
	if mixed.State != "partial" || mixed.Summary.Confirmed != 0 || mixed.Summary.Pending != 1 || mixed.Summary.Failed != 1 || mixed.Summary.Overdue != 1 {
		t.Fatalf("partial success must be visible explicitly: %+v", mixed)
	}
	for _, target := range mixed.Targets {
		if target.State == "submitted" && (target.Attempts != 4 || !target.Overdue || target.ErrorCode != "REMOVAL_OVERDUE" || target.VerificationLevel != "accepted" || target.CheckedAt != nil) {
			t.Fatalf("a pending target must carry attempt and overdue details: %+v", target)
		}
		if target.State == "failed" && target.ErrorCode != "REQUEST_REJECTED" {
			t.Fatalf("a failed target must carry its error code: %+v", target)
		}
	}
	gets := len(agent.received("restriction.get"))
	listed := k.restrictions("?site_id=" + k.site.SiteID)
	if len(listed) != 1 || listed[0].State != "partial" || !listed[0].Stale || listed[0].Summary.Failed != 1 || len(agent.received("restriction.get")) != gets {
		t.Fatalf("list must return the last snapshot without reaching the agent: %+v", listed)
	}
	agent.shutdown()
	h.clock.Advance(91 * time.Second)
	stale := k.restriction(approved.RestrictionID)
	if !stale.Stale || stale.StaleReason != "AGENT_UNAVAILABLE" || stale.State != "partial" || stale.Local == nil || stale.Local.State != "active" || stale.Summary != mixed.Summary || stale.RemainingSeconds != 409 || stale.UpdatedAt != mixed.UpdatedAt {
		t.Fatalf("the last snapshot must be returned as stale without an agent: %+v", stale)
	}
	if !reflect.DeepEqual(targetStates(stale.Targets), targetStates(mixed.Targets)) {
		t.Fatalf("the stale snapshot must carry the last target states: %+v", stale.Targets)
	}
	expect(t, k.owner.Do("GET", api+"/restrictions/"+unknownID, nil), 404, "RESTRICTION_UNKNOWN", "unknown restriction")
	expect(t, k.owner.Do("GET", api+"/restrictions/restriction", nil), 404, "RESTRICTION_UNKNOWN", "malformed restriction id")
	expect(t, k.owner.Do("GET", api+"/restrictions?site_id="+unknownID, nil), 404, "SITE_UNKNOWN", "restrictions of an unknown site")
}

func targetStates(targets []targetView) map[string]string {
	out := map[string]string{}
	for _, target := range targets {
		out[target.Slug] = target.State + "/" + target.ErrorCode
	}
	return out
}

func TestGetRestrictionFallsBackToSnapshotOnAgentTrouble(t *testing.T) {
	h := setupWith(t, manage.Deps{Wait: 4 * time.Second, Poll: 5 * time.Millisecond})
	k := h.tenant()
	agent := k.serving()
	connector := k.live("cf-main")
	approved := k.approve(k.preview(connector.ID))
	agent.failing("restriction.get", "RESTRICTION_UNKNOWN")
	if lost := k.restriction(approved.RestrictionID); !lost.Stale || lost.StaleReason != "RESTRICTION_UNKNOWN" || lost.State != "active" || len(lost.Targets) != 1 {
		t.Fatalf("the stored snapshot must be returned on an agent failure: %+v", lost)
	}
	agent.on("restriction.get", func(o order) answer {
		return answer{ID: o.ID, OK: true, Result: map[string]any{"local": map[string]any{"state": "active"}, "actions": []map[string]any{{"action_id": "x", "state": "sleeping"}}}}
	})
	if odd := k.restriction(approved.RestrictionID); !odd.Stale || odd.StaleReason != "AGENT_RESULT_INVALID" {
		t.Fatalf("the stored snapshot must be returned on a malformed agent answer: %+v", odd)
	}
	agent.silent("restriction.get")
	if slow := k.restriction(approved.RestrictionID); !slow.Stale || slow.StaleReason != "AGENT_TIMEOUT" || slow.State != "active" {
		t.Fatalf("the stored snapshot must be returned when the agent does not answer: %+v", slow)
	}
}

func TestRevokeSendsReasonAndFinishesWhenTargetsAreDone(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	first, second := k.live("cf-main"), k.live("cf-edge")
	approved := k.approve(k.preview(first.ID, second.ID))
	path := api + "/restrictions/" + approved.RestrictionID + "/revoke"
	reason := "False alarm, source verified"
	expect(t, k.owner.Do("POST", path, map[string]string{"reason": "tiny"}), 400, "REASON_INVALID", "revoke with a short reason")
	expect(t, k.owner.Do("POST", path, map[string]string{}), 400, "REASON_INVALID", "revoke without a reason")
	expect(t, k.owner.Do("POST", path, map[string]string{"reason": reason, "operation_id": "tiny"}), 400, "OPERATION_INVALID", "malformed operation id")
	expect(t, k.owner.Do("POST", api+"/restrictions/"+unknownID+"/revoke", map[string]string{"reason": reason}), 404, "RESTRICTION_UNKNOWN", "revoke an unknown restriction")
	if len(agent.received("restriction.revoke")) != 0 {
		t.Fatalf("a rejected revoke must not reach the agent")
	}
	var revoked revokeView
	expect(t, k.owner.Do("POST", path, map[string]string{"reason": reason}), 202, "", "revoke restriction").JSON(t, &revoked)
	if revoked.RestrictionID != approved.RestrictionID || !operationShape.MatchString(revoked.OperationID) || revoked.State != "revoking" || len(revoked.Receipts) != 2 {
		t.Fatalf("revoke must return the operation id and one receipt per target: %+v", revoked)
	}
	known := map[string]bool{}
	for _, action := range approved.Actions {
		known[action.ActionID] = true
	}
	for _, receipt := range revoked.Receipts {
		if !known[receipt.ActionID] || !strings.HasPrefix(receipt.ReceiptID, "rcp_") || receipt.Status != "accepted" {
			t.Fatalf("receipt must point at the target action: %+v", receipt)
		}
	}
	sent := agent.last("restriction.revoke").fields(t)
	want := map[string]any{"restriction_id": approved.RestrictionID, "local_id": approved.LocalID, "operation_id": revoked.OperationID, "reason": reason, "actor": k.tenant.UserID}
	if !reflect.DeepEqual(sent, want) {
		t.Fatalf("revoke command must carry the reason and the operation id: %+v", sent)
	}
	row := h.only(k.tenant, "restriction.revoke")
	fields := row.fields(t)
	if row.TargetID != approved.RestrictionID || row.Reason != reason || fields["previous_state"] != "active" || fields["state"] != "revoking" || fields["operation_id"] != revoked.OperationID || fields["receipts"] != float64(2) {
		t.Fatalf("revoke audit must carry the previous and the new state: %+v", row)
	}
	stored := k.restrictions("")[0]
	if stored.State != "revoking" || stored.RevokeReason != reason || stored.RevokedBy == nil || *stored.RevokedBy != k.tenant.UserID {
		t.Fatalf("revoke request must be written to the row: %+v", stored)
	}
	var repeated revokeView
	expect(t, k.owner.Do("POST", path, map[string]string{"reason": reason, "operation_id": revoked.OperationID}), 202, "", "repeat with the same operation id").JSON(t, &repeated)
	if repeated.OperationID != revoked.OperationID || repeated.State != "revoking" || len(repeated.Receipts) != 2 || repeated.Receipts[0].Status != "duplicate" || repeated.Receipts[0].ReceiptID != revoked.Receipts[0].ReceiptID {
		t.Fatalf("a repeated revoke must return the same receipts: %+v", repeated)
	}
	if rows := actions(h.audit(k.tenant), "restriction.revoke"); len(rows) != 1 {
		t.Fatalf("a repeated revoke must not write a second audit row: %+v", rows)
	}
	conflict := expect(t, k.owner.Do("POST", path, map[string]string{"reason": "A different reason was given", "operation_id": revoked.OperationID}), 409, "OPERATION_CONFLICT", "same operation id with a different reason")
	if problemOf(t, conflict).OperationID != revoked.OperationID || k.restrictions("")[0].RevokeReason != reason {
		t.Fatalf("a conflicting operation must not change the reason: %s", conflict.Body)
	}
	done := k.restriction(approved.RestrictionID)
	if done.State != "revoked" || done.Local.State != "revoked" || done.Summary.Finished != 2 || done.Summary.Confirmed != 0 || done.Stale || done.RemainingSeconds != 0 {
		t.Fatalf("restriction must be revoked once every target is finished: %+v", done)
	}
	for _, target := range done.Targets {
		if target.State != "revoked" || target.VerificationLevel != "removal_checked" || target.RemainingSeconds != 0 {
			t.Fatalf("revoked target state is wrong: %+v", target)
		}
	}
	gets := len(agent.received("restriction.get"))
	if again := k.restriction(approved.RestrictionID); again.State != "revoked" || again.Stale || len(agent.received("restriction.get")) != gets {
		t.Fatalf("a finished restriction must be returned without asking the agent: %+v", again)
	}
	expect(t, k.owner.Do("POST", path, map[string]string{"reason": reason}), 409, "RESTRICTION_FINISHED", "revoke a finished restriction")
	other := k.approve(k.preview(first.ID))
	var chosen revokeView
	body := map[string]string{"reason": reason, "operation_id": "op-operator-000042"}
	expect(t, k.owner.Do("POST", api+"/restrictions/"+other.RestrictionID+"/revoke", body), 202, "", "revoke with a given operation id").JSON(t, &chosen)
	if chosen.OperationID != "op-operator-000042" || agent.last("restriction.revoke").fields(t)["operation_id"] != "op-operator-000042" {
		t.Fatalf("the given operation id must be used: %+v", chosen)
	}
	third := k.approve(k.preview(first.ID))
	agent.failing("restriction.revoke", "ENFORCER_DOWN")
	failed := expect(t, k.owner.Do("POST", api+"/restrictions/"+third.RestrictionID+"/revoke", map[string]string{"reason": reason}), 502, "ENFORCER_DOWN", "agent refuses the revoke")
	if !operationShape.MatchString(problemOf(t, failed).OperationID) || k.restriction(third.RestrictionID).State != "active" {
		t.Fatalf("restriction must stay active and the operation id must be returned when the agent refuses: %s", failed.Body)
	}
}

func TestEnforcementHaltResumeAndStatus(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	halt, resume := api+"/enforcement/halt", api+"/enforcement/resume"
	reason := "Provider quota is exhausted"
	untouched := h.count(k.tenant, "audit_log")
	for name, body := range map[string]map[string]string{
		"invalid level": {"site_id": k.site.SiteID, "level": "some", "reason": reason},
		"missing level": {"site_id": k.site.SiteID, "reason": reason},
	} {
		expect(t, k.owner.Do("POST", halt, body), 400, "LEVEL_INVALID", name)
	}
	expect(t, k.owner.Do("POST", halt, map[string]string{"site_id": k.site.SiteID, "level": "adds", "reason": "tiny"}), 400, "REASON_INVALID", "halt with a short reason")
	expect(t, k.owner.Do("POST", halt, map[string]string{"site_id": unknownID, "level": "adds", "reason": reason}), 404, "SITE_UNKNOWN", "halt an unknown site")
	expect(t, k.owner.Do("POST", resume, map[string]string{"site_id": k.site.SiteID, "reason": "tiny"}), 400, "REASON_INVALID", "resume with a short reason")
	expect(t, k.owner.Do("GET", api+"/enforcement/status", nil), 404, "SITE_UNKNOWN", "status without a site")
	if len(agent.received("enforcement.halt")) != 0 || h.count(k.tenant, "audit_log") != untouched {
		t.Fatalf("rejected requests must not reach the agent")
	}
	var halted map[string]any
	expect(t, k.owner.Do("POST", halt, map[string]string{"site_id": k.site.SiteID, "level": "adds", "reason": reason}), 200, "", "halt additions").JSON(t, &halted)
	if !reflect.DeepEqual(halted, map[string]any{"site_id": k.site.SiteID, "halted": true, "level": "adds"}) {
		t.Fatalf("halt response is wrong: %+v", halted)
	}
	if sent := agent.last("enforcement.halt").fields(t); !reflect.DeepEqual(sent, map[string]any{"level": "adds", "reason": reason, "actor": k.tenant.UserID}) {
		t.Fatalf("halt command must carry level, reason and actor: %+v", sent)
	}
	row := h.only(k.tenant, "enforcement.halt")
	if fields := row.fields(t); row.TargetType != "site" || row.TargetID != k.site.SiteID || row.Reason != reason || fields["level"] != "adds" || fields["previous_level"] != "" {
		t.Fatalf("halt audit must carry the previous and the new level: %+v", row)
	}
	var status map[string]any
	expect(t, k.owner.Do("GET", statusPath(k), nil), 200, "", "status").JSON(t, &status)
	if !reflect.DeepEqual(status, roundTrip(t, stats("adds"))) {
		t.Fatalf("status must pass the agent answer through unchanged: %+v", status)
	}
	expect(t, k.owner.Do("POST", halt, map[string]string{"site_id": k.site.SiteID, "level": "all", "reason": reason}), 200, "", "halt everything")
	if rows := actions(h.audit(k.tenant), "enforcement.halt"); len(rows) != 2 || rows[1].fields(t)["previous_level"] != "adds" || rows[1].fields(t)["level"] != "all" {
		t.Fatalf("the second halt must record the previous level: %+v", rows)
	}
	var resumed map[string]any
	expect(t, k.owner.Do("POST", resume, map[string]string{"site_id": k.site.SiteID, "reason": "Quota renewed, resuming"}), 200, "", "resume").JSON(t, &resumed)
	if !reflect.DeepEqual(resumed, map[string]any{"site_id": k.site.SiteID, "halted": false, "level": ""}) {
		t.Fatalf("resume response is wrong: %+v", resumed)
	}
	if sent := agent.last("enforcement.resume").fields(t); !reflect.DeepEqual(sent, map[string]any{"actor": k.tenant.UserID}) {
		t.Fatalf("resume command must carry only the actor: %+v", sent)
	}
	back := h.only(k.tenant, "enforcement.resume")
	if fields := back.fields(t); back.Reason != "Quota renewed, resuming" || fields["previous_level"] != "all" || fields["level"] != "" {
		t.Fatalf("resume audit must carry the previous level: %+v", back)
	}
	expect(t, k.owner.Do("GET", statusPath(k), nil), 200, "", "status after resume").JSON(t, &status)
	if status["halt"] != "" {
		t.Fatalf("the halt must be lifted after resume: %+v", status)
	}
	agent.on("enforcement.stats", func(o order) answer { return answer{ID: o.ID, OK: true, Result: map[string]any{}} })
	expect(t, k.owner.Do("GET", statusPath(k), nil), 200, "", "empty status")
	agent.failing("enforcement.halt", "QUEUE_UNAVAILABLE")
	audited := h.count(k.tenant, "audit_log")
	expect(t, k.owner.Do("POST", halt, map[string]string{"site_id": k.site.SiteID, "level": "all", "reason": reason}), 502, "QUEUE_UNAVAILABLE", "agent refuses the halt")
	if h.count(k.tenant, "audit_log") != audited {
		t.Fatalf("a failed halt must not write an audit row")
	}
	h.clock.Advance(11 * time.Minute)
	expect(t, k.owner.Do("POST", halt, map[string]string{"site_id": k.site.SiteID, "level": "all", "reason": reason}), 403, "REAUTH_REQUIRED", "halt with an old session")
	expect(t, k.owner.Do("POST", resume, map[string]string{"site_id": k.site.SiteID, "reason": reason}), 403, "REAUTH_REQUIRED", "resume with an old session")
}

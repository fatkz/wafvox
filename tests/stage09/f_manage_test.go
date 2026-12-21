package stage09

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"wafcore/internal/waf/providers/cloudflare/cloudflarefake"
	"wafcore/tests/kit"
)

type connectorView struct {
	ID                  string            `json:"id"`
	SiteID              string            `json:"site_id"`
	Slug                string            `json:"slug"`
	Provider            string            `json:"provider"`
	Name                string            `json:"name"`
	State               string            `json:"state"`
	Health              string            `json:"health"`
	LatestVersion       int               `json:"latest_version"`
	ActiveVersion       *int              `json:"active_version"`
	Mode                string            `json:"mode"`
	ActiveMode          string            `json:"active_mode"`
	Settings            map[string]string `json:"settings"`
	VerifiedPermissions []string          `json:"verified_permissions"`
	MissingPermissions  []string          `json:"missing_permissions"`
	Quota               *struct {
		Used  int `json:"used"`
		Limit int `json:"limit"`
	} `json:"quota"`
	ScopeOK     *bool      `json:"scope_ok"`
	NetworkWide bool       `json:"network_wide"`
	LastTestAt  *time.Time `json:"last_test_at"`
	Versions    []struct {
		Version int    `json:"version"`
		Mode    string `json:"mode"`
		Status  string `json:"status"`
	} `json:"versions"`
}

type previewView struct {
	PreviewID     string    `json:"preview_id"`
	ExpiresAt     time.Time `json:"expires_at"`
	ApprovalToken string    `json:"approval_token"`
	Address       string    `json:"address"`
	TTLSeconds    int       `json:"ttl_seconds"`
	NetworkWide   bool      `json:"network_wide"`
	Local         struct {
		Applicable bool     `json:"applicable"`
		Issues     []string `json:"issues"`
	} `json:"local"`
	Targets []struct {
		ConnectorID string   `json:"connector_id"`
		Slug        string   `json:"slug"`
		Provider    string   `json:"provider"`
		Mode        string   `json:"mode"`
		Applicable  bool     `json:"applicable"`
		NetworkWide bool     `json:"network_wide"`
		Issues      []string `json:"issues"`
		Steps       []step   `json:"steps"`
		Rollback    []step   `json:"rollback"`
	} `json:"targets"`
	Summary struct {
		Targets       int `json:"targets"`
		Applicable    int `json:"applicable"`
		NotApplicable int `json:"not_applicable"`
	} `json:"summary"`
}

type restrictionView struct {
	ID               string    `json:"id"`
	Address          string    `json:"address"`
	State            string    `json:"state"`
	LocalID          string    `json:"local_id"`
	Reason           string    `json:"reason"`
	RevokeReason     string    `json:"revoke_reason"`
	ExpiresAt        time.Time `json:"expires_at"`
	RemainingSeconds int       `json:"remaining_seconds"`
	Stale            bool      `json:"stale"`
	Local            *struct {
		State     string    `json:"state"`
		ExpiresAt time.Time `json:"expires_at"`
	} `json:"local"`
	Targets []struct {
		ActionID          string     `json:"action_id"`
		Slug              string     `json:"slug"`
		Provider          string     `json:"provider"`
		Mode              string     `json:"mode"`
		State             string     `json:"state"`
		VerificationLevel string     `json:"verification_level"`
		RemoteRef         string     `json:"remote_ref"`
		CheckedAt         *time.Time `json:"checked_at"`
		RemainingSeconds  int        `json:"remaining_seconds"`
		Attempts          int        `json:"attempts"`
		ErrorCode         string     `json:"error_code"`
		Overdue           bool       `json:"overdue"`
	} `json:"targets"`
	Summary struct {
		Targets   int `json:"targets"`
		Confirmed int `json:"confirmed"`
		Pending   int `json:"pending"`
		Failed    int `json:"failed"`
		Overdue   int `json:"overdue"`
		Finished  int `json:"finished"`
	} `json:"summary"`
}

func manage(panel *kit.Panel, method, path string, body any) kit.Reply {
	return panel.Do(method, "/management/v1"+path, body)
}

func stepUp(t *testing.T, panel *kit.Panel) {
	t.Helper()
	if reply := panel.Do("POST", "/api/v1/auth/reauth", map[string]string{"password": kit.PanelPassword}); reply.Status != http.StatusOK && reply.Status != http.StatusNoContent {
		t.Fatalf("step-up sign-in failed: %d %s", reply.Status, reply.Body)
	}
}

func draft(t *testing.T, bound *kit.Lab, provider, mode string, automation map[string]any) (map[string]any, string) {
	t.Helper()
	entry := kit.SimManifest(t)[provider]
	slug := connector(provider)
	body := map[string]any{"site_id": bound.Site, "slug": slug, "provider": provider, "name": "Lab " + provider, "mode": mode, "scope": kit.WafScope(), "settings": entry.Settings}
	if automation != nil {
		body["automation"] = automation
	}
	return body, slug
}

func create(t *testing.T, bound *kit.Lab, provider, mode string) connectorView {
	t.Helper()
	body, _ := draft(t, bound, provider, mode, nil)
	reply := manage(bound.Panel, "POST", "/connectors", body)
	if reply.Status != http.StatusCreated {
		t.Fatalf("connector was not created: %d %s", reply.Status, reply.Body)
	}
	var out connectorView
	kit.JSON(t, reply, &out)
	return out
}

func ready(t *testing.T, bound *kit.Lab, provider string) connectorView {
	t.Helper()
	made := create(t, bound, provider, "live")
	if reply := manage(bound.Panel, "POST", "/connectors/"+made.ID+"/test", map[string]int{"version": 1}); reply.Status != http.StatusOK {
		t.Fatalf("connection test failed: %d %s", reply.Status, reply.Body)
	}
	stepUp(t, bound.Panel)
	reply := manage(bound.Panel, "POST", "/connectors/"+made.ID+"/activate", map[string]int{"version": 1})
	if reply.Status != http.StatusOK {
		t.Fatalf("activation failed: %d %s", reply.Status, reply.Body)
	}
	var out connectorView
	kit.JSON(t, reply, &out)
	if out.ActiveVersion == nil || *out.ActiveVersion != 1 || out.ActiveMode != "live" {
		t.Fatalf("connector is not active in live mode: %+v", out)
	}
	return out
}

func preparePreview(t *testing.T, bound *kit.Lab, ip string, ttl int, ids ...string) previewView {
	t.Helper()
	reply := manage(bound.Panel, "POST", "/restrictions/preview", map[string]any{"site_id": bound.Site, "address": ip, "route_id": "search-v1", "scope": kit.WafScope(), "ttl_seconds": ttl, "reason": "Repeated injection attempts confirmed by the analyst", "connector_ids": ids})
	if reply.Status != http.StatusCreated {
		t.Fatalf("preview failed: %d %s", reply.Status, reply.Body)
	}
	var out previewView
	kit.JSON(t, reply, &out)
	return out
}

func approve(t *testing.T, bound *kit.Lab, seen previewView) string {
	t.Helper()
	stepUp(t, bound.Panel)
	reply := manage(bound.Panel, "POST", "/restrictions/"+seen.PreviewID+"/approve", map[string]string{"approval_token": seen.ApprovalToken})
	if reply.Status != http.StatusAccepted {
		t.Fatalf("approval failed: %d %s", reply.Status, reply.Body)
	}
	var out struct {
		RestrictionID string `json:"restriction_id"`
		LocalID       string `json:"local_id"`
		Actions       []struct {
			ActionID string `json:"action_id"`
			Slug     string `json:"slug"`
		} `json:"actions"`
	}
	kit.JSON(t, reply, &out)
	if out.RestrictionID == "" || out.LocalID == "" {
		t.Fatalf("approval returned no restriction: %s", reply.Body)
	}
	return out.RestrictionID
}

func watch(t *testing.T, bound *kit.Lab, id, what string, limit time.Duration, done func(restrictionView) bool) restrictionView {
	t.Helper()
	deadline := time.Now().Add(limit)
	var last restrictionView
	for {
		reply := manage(bound.Panel, "GET", "/restrictions/"+id, nil)
		if reply.Status != http.StatusOK {
			t.Fatalf("restriction could not be read: %d %s", reply.Status, reply.Body)
		}
		last = restrictionView{}
		kit.JSON(t, reply, &last)
		if done(last) {
			return last
		}
		if time.Now().After(deadline) {
			t.Fatalf("restriction did not reach the expected view (%s): %+v", what, last)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func TestProviderCatalogueShowsOnlyLocallyVerifiedProfiles(t *testing.T) {
	bound := fresh(t)
	reply := manage(bound.Panel, "GET", "/providers", nil)
	var page struct {
		Providers []struct {
			ID           string   `json:"id"`
			Name         string   `json:"name"`
			Config       []string `json:"config"`
			Custom       bool     `json:"custom"`
			Mode         string   `json:"mode"`
			VerifiedLive bool     `json:"verified_live"`
			Status       string   `json:"status"`
		} `json:"providers"`
	}
	kit.JSON(t, reply, &page)
	seen := map[string]bool{}
	for _, item := range page.Providers {
		seen[item.ID] = true
		if item.VerifiedLive || item.Status != "local contract passed" || item.Mode != "dry_run" || item.Name == "" {
			t.Fatalf("provider %s is presented as verified in a customer environment or live by default: %+v", item.ID, item)
		}
		manifest, known := kit.SimManifest(t)[item.ID]
		if !known {
			t.Fatalf("provider %s has no local protocol server", item.ID)
		}
		if !item.Custom {
			want := []string{}
			for key := range manifest.Settings {
				want = append(want, key)
			}
			got := append([]string{}, item.Config...)
			sort.Strings(want)
			sort.Strings(got)
			if strings.Join(want, ",") != strings.Join(got, ",") {
				t.Fatalf("provider %s asks for %v but the local protocol server uses %v", item.ID, got, want)
			}
		}
	}
	if reply.Status != http.StatusOK || len(page.Providers) != 16 || len(seen) != 16 {
		t.Fatalf("catalogue is incomplete: %d %d providers", reply.Status, len(page.Providers))
	}
}

func TestConnectorVersionsAreDraftedTestedAndActivatedExplicitly(t *testing.T) {
	bound := fresh(t, "cloudflare")
	body, slug := draft(t, bound, "cloudflare", "live", nil)
	leaked := map[string]any{}
	for key, value := range body {
		leaked[key] = value
	}
	settings := map[string]string{}
	for key, value := range body["settings"].(map[string]string) {
		settings[key] = value
	}
	settings["token_ref"] = cloudflarefake.Token
	leaked["settings"] = settings
	if reply := manage(bound.Panel, "POST", "/connectors", leaked); reply.Status != http.StatusBadRequest || reply.Code() != "SECRET_NOT_ALLOWED" || strings.Contains(string(reply.Body), cloudflarefake.Token) {
		t.Fatalf("a raw credential was accepted or echoed: %d %s", reply.Status, reply.Body)
	}
	unknown := map[string]any{}
	for key, value := range body {
		unknown[key] = value
	}
	unknown["provider"] = "imaginary_waf"
	if reply := manage(bound.Panel, "POST", "/connectors", unknown); reply.Status != http.StatusBadRequest || reply.Code() != "PROVIDER_UNKNOWN" {
		t.Fatalf("unknown provider: %d %s", reply.Status, reply.Body)
	}
	made := manage(bound.Panel, "POST", "/connectors", body)
	var view connectorView
	kit.JSON(t, made, &view)
	if made.Status != http.StatusCreated || view.LatestVersion != 1 || view.ActiveVersion != nil || view.Slug != slug || made.Header.Get("ETag") != `"1"` {
		t.Fatalf("first version is not a draft: %d %s etag %q", made.Status, made.Body, made.Header.Get("ETag"))
	}
	if !strings.HasPrefix(view.Settings["token_ref"], "agent://secret/") {
		t.Fatalf("stored setting is not a vault reference: %+v", view.Settings)
	}
	if reply := manage(bound.Panel, "POST", "/connectors", body); reply.Status != http.StatusConflict || reply.Code() != "SLUG_TAKEN" {
		t.Fatalf("duplicate slug: %d %s", reply.Status, reply.Body)
	}
	stepUp(t, bound.Panel)
	if reply := manage(bound.Panel, "POST", "/connectors/"+view.ID+"/activate", map[string]int{"version": 1}); reply.Status != http.StatusConflict || reply.Code() != "VERSION_NOT_TESTED" {
		t.Fatalf("an untested version was activated: %d %s", reply.Status, reply.Body)
	}
	tested := manage(bound.Panel, "POST", "/connectors/"+view.ID+"/test", map[string]int{"version": 1})
	var result struct {
		Status string `json:"status"`
		Health string `json:"health"`
		Report struct {
			Reachable  bool     `json:"reachable"`
			Authorized bool     `json:"authorized"`
			Granted    []string `json:"granted"`
			ScopeOK    bool     `json:"scope_ok"`
		} `json:"report"`
	}
	kit.JSON(t, tested, &result)
	if tested.Status != http.StatusOK || !result.Report.Reachable || !result.Report.Authorized || !result.Report.ScopeOK || len(result.Report.Granted) == 0 || result.Status != "tested" {
		t.Fatalf("test report: %d %s", tested.Status, tested.Body)
	}
	if state := kit.SimState(t, "cloudflare"); state.Writes != 0 {
		t.Fatalf("the connection test wrote to the provider: %+v", state)
	}
	stepUp(t, bound.Panel)
	active := manage(bound.Panel, "POST", "/connectors/"+view.ID+"/activate", map[string]int{"version": 1})
	kit.JSON(t, active, &view)
	if active.Status != http.StatusOK || view.ActiveVersion == nil || *view.ActiveVersion != 1 || view.Health != "ok" || view.LastTestAt == nil || len(view.VerifiedPermissions) == 0 || view.Quota == nil {
		t.Fatalf("activation view: %d %s", active.Status, active.Body)
	}
	var agent struct {
		Connectors []struct {
			ID      string `json:"id"`
			Version int    `json:"version"`
			Mode    string `json:"mode"`
		} `json:"connectors"`
	}
	kit.JSON(t, bound.Admin("GET", "/internal/v1/waf/connectors", nil), &agent)
	if len(agent.Connectors) != 1 || agent.Connectors[0].ID != slug || agent.Connectors[0].Version != 1 || agent.Connectors[0].Mode != "live" {
		t.Fatalf("the agent does not hold the activated connector: %+v", agent.Connectors)
	}
	change := map[string]any{"name": "Lab cloudflare renamed"}
	if reply := bound.Panel.With(map[string]string{"If-Match": `"7"`}).Do("PATCH", "/management/v1/connectors/"+view.ID, change); reply.Status != http.StatusPreconditionFailed || reply.Code() != "VERSION_MISMATCH" {
		t.Fatalf("stale If-Match: %d %s", reply.Status, reply.Body)
	}
	if reply := manage(bound.Panel, "PATCH", "/connectors/"+view.ID, change); reply.Status != http.StatusPreconditionFailed && reply.Status != http.StatusPreconditionRequired && reply.Status != http.StatusBadRequest {
		t.Fatalf("a write without If-Match was accepted: %d %s", reply.Status, reply.Body)
	}
	patched := bound.Panel.With(map[string]string{"If-Match": `"1"`}).Do("PATCH", "/management/v1/connectors/"+view.ID, change)
	kit.JSON(t, patched, &view)
	if patched.Status != http.StatusOK || view.LatestVersion != 2 || view.ActiveVersion == nil || *view.ActiveVersion != 1 || view.Name != "Lab cloudflare renamed" {
		t.Fatalf("a new version replaced the active one before it was tested: %d %s", patched.Status, patched.Body)
	}
	stepUp(t, bound.Panel)
	if reply := manage(bound.Panel, "POST", "/connectors/"+view.ID+"/activate", map[string]int{"version": 2}); reply.Status != http.StatusConflict || reply.Code() != "VERSION_NOT_TESTED" {
		t.Fatalf("an untested second version was activated: %d %s", reply.Status, reply.Body)
	}
	kit.JSON(t, bound.Admin("GET", "/internal/v1/waf/connectors", nil), &agent)
	if len(agent.Connectors) != 1 || agent.Connectors[0].Version != 1 {
		t.Fatalf("the agent switched versions without activation: %+v", agent.Connectors)
	}
	listed := manage(bound.Panel, "GET", "/connectors?site_id="+bound.Site, nil)
	if listed.Status != http.StatusOK || !strings.Contains(string(listed.Body), view.ID) || strings.Contains(string(listed.Body), cloudflarefake.Token) {
		t.Fatalf("connector list: %d %s", listed.Status, listed.Body)
	}
}

func TestPreviewApprovePartialFailureAndRevokeAreOneOperatorFlow(t *testing.T) {
	bound := fresh(t, "cloudflare", "aws_waf")
	cloudflare := ready(t, bound, "cloudflare")
	aws := ready(t, bound, "aws_waf")
	ip := address()
	seen := preparePreview(t, bound, ip, 900, cloudflare.ID, aws.ID)
	if !seen.Local.Applicable || seen.Summary.Targets != 2 || seen.Summary.Applicable != 2 || seen.ApprovalToken == "" || seen.TTLSeconds != 900 || seen.NetworkWide {
		t.Fatalf("preview summary: %+v", seen)
	}
	for _, target := range seen.Targets {
		if !target.Applicable || len(target.Steps) == 0 || len(target.Rollback) == 0 || target.Mode != "live" {
			t.Fatalf("target has no request or rollback plan: %+v", target)
		}
		for _, planned := range append(target.Steps, target.Rollback...) {
			for name, value := range planned.Headers {
				lower := strings.ToLower(name)
				if (lower == "authorization" || strings.Contains(lower, "token")) && !strings.Contains(value, "[REDACTED]") {
					t.Fatalf("preview shows a credential header: %s", name)
				}
			}
			if strings.Contains(string(planned.Body)+planned.URL, cloudflarefake.Token) {
				t.Fatal("preview leaks the provider credential")
			}
		}
	}
	if kit.SimState(t, "cloudflare").Writes != 0 || kit.SimState(t, "aws_waf").Writes != 0 {
		t.Fatal("preview wrote to a provider")
	}
	var local struct {
		Items []json.RawMessage `json:"items"`
	}
	kit.JSON(t, bound.Admin("GET", "/internal/v1/enforcement/restrictions", nil), &local)
	if len(local.Items) != 0 || len(kit.WafActions(t, "")) != 0 {
		t.Fatal("preview had side effects on the agent")
	}
	stepUp(t, bound.Panel)
	if reply := manage(bound.Panel, "POST", "/restrictions/"+seen.PreviewID+"/approve", map[string]string{}); reply.Status != http.StatusBadRequest || reply.Code() != "APPROVAL_TOKEN_REQUIRED" {
		t.Fatalf("approval without the token: %d %s", reply.Status, reply.Body)
	}
	if reply := manage(bound.Panel, "POST", "/restrictions/"+seen.PreviewID+"/approve", map[string]string{"approval_token": strings.Repeat("a", len(seen.ApprovalToken))}); reply.Status != http.StatusForbidden {
		t.Fatalf("approval with a forged token: %d %s", reply.Status, reply.Body)
	}
	publisher := bound.Panel.Invite("publisher")
	stepUp(t, publisher)
	if reply := manage(publisher, "POST", "/restrictions/"+seen.PreviewID+"/approve", map[string]string{"approval_token": seen.ApprovalToken}); reply.Status != http.StatusForbidden || reply.Code() != "PREVIEW_NOT_YOURS" {
		t.Fatalf("another operator approved the preview: %d %s", reply.Status, reply.Body)
	}
	kit.SimKnob(t, "aws_waf", "fail", map[string]int{"status": 400, "count": 50})
	id := approve(t, bound, seen)
	if reply := manage(bound.Panel, "POST", "/restrictions/"+seen.PreviewID+"/approve", map[string]string{"approval_token": seen.ApprovalToken}); reply.Status != http.StatusConflict || reply.Code() != "PREVIEW_USED" {
		t.Fatalf("the preview was approved twice: %d %s", reply.Status, reply.Body)
	}
	partial := watch(t, bound, id, "one confirmed and one failed target", 60*time.Second, func(v restrictionView) bool {
		return v.Summary.Confirmed == 1 && v.Summary.Failed == 1
	})
	if partial.Local == nil || partial.Local.State != "active" || partial.Summary.Targets != 2 || partial.Address != ip || partial.RemainingSeconds <= 0 || partial.RemainingSeconds > 900 {
		t.Fatalf("combined view: %+v", partial)
	}
	for _, target := range partial.Targets {
		switch target.Provider {
		case "cloudflare":
			if target.State != "confirmed" || target.VerificationLevel != "membership_checked" || target.RemoteRef == "" || target.CheckedAt == nil || target.RemainingSeconds <= 0 || target.ErrorCode != "" {
				t.Fatalf("confirmed target view: %+v", target)
			}
		case "aws_waf":
			if target.State != "failed" || target.ErrorCode == "" || target.VerificationLevel == "membership_checked" {
				t.Fatalf("failed target view: %+v", target)
			}
		default:
			t.Fatalf("unexpected target: %+v", target)
		}
	}
	members(t, "cloudflare", ip, 1)
	members(t, "aws_waf", ip, 0)
	listed := manage(bound.Panel, "GET", "/restrictions?site_id="+bound.Site, nil)
	if listed.Status != http.StatusOK || !strings.Contains(string(listed.Body), id) {
		t.Fatalf("restriction list: %d %s", listed.Status, listed.Body)
	}
	if reply := manage(bound.Panel, "POST", "/restrictions/"+id+"/revoke", map[string]string{"reason": "no"}); reply.Status != http.StatusBadRequest || reply.Code() != "REASON_INVALID" {
		t.Fatalf("revoke without a real reason: %d %s", reply.Status, reply.Body)
	}
	revoked := manage(bound.Panel, "POST", "/restrictions/"+id+"/revoke", map[string]string{"reason": "Customer verified, false alarm"})
	if revoked.Status != http.StatusAccepted {
		t.Fatalf("revoke: %d %s", revoked.Status, revoked.Body)
	}
	ended := watch(t, bound, id, "a revoked restriction", 60*time.Second, func(v restrictionView) bool {
		if v.State != "revoked" {
			return false
		}
		for _, target := range v.Targets {
			if target.Provider == "cloudflare" && target.VerificationLevel != "removal_checked" {
				return false
			}
		}
		return true
	})
	if ended.RevokeReason != "Customer verified, false alarm" {
		t.Fatalf("revoke reason is not recorded: %+v", ended)
	}
	settle(t, "cloudflare", ip, 0, 30*time.Second)
	if reply := manage(bound.Panel, "POST", "/restrictions/"+id+"/revoke", map[string]string{"reason": "Customer verified, false alarm"}); reply.Status != http.StatusConflict || reply.Code() != "RESTRICTION_FINISHED" {
		t.Fatalf("second revoke: %d %s", reply.Status, reply.Body)
	}
	audit := bound.Panel.Do("GET", bound.Panel.Org("/audit?limit=200"), nil)
	for _, action := range []string{"connector.create", "connector.test", "connector.activate", "restriction.preview", "restriction.approve", "restriction.revoke"} {
		if !strings.Contains(string(audit.Body), `"`+action+`"`) {
			t.Fatalf("audit trail has no %s entry", action)
		}
	}
	if strings.Contains(string(audit.Body), cloudflarefake.Token) || strings.Contains(string(audit.Body), seen.ApprovalToken) {
		t.Fatal("audit trail contains a credential or an approval token")
	}
}

func TestStalePreviewMustBeRepeatedAfterAConnectorChange(t *testing.T) {
	bound := fresh(t, "cloudflare")
	cloudflare := ready(t, bound, "cloudflare")
	seen := preparePreview(t, bound, address(), 600, cloudflare.ID)
	patched := bound.Panel.With(map[string]string{"If-Match": `"1"`}).Do("PATCH", "/management/v1/connectors/"+cloudflare.ID, map[string]any{"name": "Lab cloudflare v2"})
	if patched.Status != http.StatusOK {
		t.Fatalf("connector change: %d %s", patched.Status, patched.Body)
	}
	if reply := manage(bound.Panel, "POST", "/connectors/"+cloudflare.ID+"/test", map[string]int{"version": 2}); reply.Status != http.StatusOK {
		t.Fatalf("second version test: %d %s", reply.Status, reply.Body)
	}
	stepUp(t, bound.Panel)
	if reply := manage(bound.Panel, "POST", "/connectors/"+cloudflare.ID+"/activate", map[string]int{"version": 2}); reply.Status != http.StatusOK {
		t.Fatalf("second version activation: %d %s", reply.Status, reply.Body)
	}
	stepUp(t, bound.Panel)
	if reply := manage(bound.Panel, "POST", "/restrictions/"+seen.PreviewID+"/approve", map[string]string{"approval_token": seen.ApprovalToken}); reply.Status != http.StatusConflict || reply.Code() != "PREVIEW_STALE" {
		t.Fatalf("a preview made for the old version was approved: %d %s", reply.Status, reply.Body)
	}
	if kit.SimState(t, "cloudflare").Writes != 0 || len(kit.WafActions(t, "")) != 0 {
		t.Fatal("a stale approval reached the agent")
	}
}

func TestRolesSeparateConnectorManagersApproversAndAnalysts(t *testing.T) {
	bound := fresh(t, "cloudflare")
	cloudflare := ready(t, bound, "cloudflare")
	body, _ := draft(t, bound, "aws_waf", "dry_run", nil)
	preview := map[string]any{"site_id": bound.Site, "address": address(), "route_id": "search-v1", "scope": kit.WafScope(), "ttl_seconds": 600, "reason": "Repeated injection attempts confirmed by the analyst", "connector_ids": []string{cloudflare.ID}}
	halt := map[string]string{"site_id": bound.Site, "level": "adds", "reason": "Provider incident drill"}
	for _, role := range []struct {
		name                            string
		read, write, approves, canHalts int
	}{
		{"security_analyst", 200, 403, 403, 403},
		{"read_only", 200, 403, 403, 403},
		{"developer", 200, 201, 403, 403},
		{"publisher", 200, 403, 201, 403},
	} {
		t.Run(role.name, func(t *testing.T) {
			member := bound.Panel.Invite(role.name)
			if reply := manage(member, "GET", "/connectors?site_id="+bound.Site, nil); reply.Status != role.read {
				t.Fatalf("read: %d %s", reply.Status, reply.Body)
			}
			if reply := manage(member, "GET", "/restrictions?site_id="+bound.Site, nil); reply.Status != role.read {
				t.Fatalf("restriction read: %d %s", reply.Status, reply.Body)
			}
			mine := map[string]any{}
			for key, value := range body {
				mine[key] = value
			}
			mine["slug"] = connector("aws_waf")
			if reply := manage(member, "POST", "/connectors", mine); reply.Status != role.write {
				t.Fatalf("connector write: %d %s", reply.Status, reply.Body)
			}
			if reply := manage(member, "POST", "/restrictions/preview", preview); reply.Status != role.approves {
				t.Fatalf("preview: %d %s", reply.Status, reply.Body)
			}
			stepUp(t, member)
			if reply := manage(member, "POST", "/enforcement/halt", halt); reply.Status != role.canHalts {
				t.Fatalf("emergency stop: %d %s", reply.Status, reply.Body)
			}
		})
	}
	t.Run("billing", func(t *testing.T) {
		invited := bound.Panel.Do("POST", bound.Panel.Org("/invitations"), map[string]string{"email": kit.UniqueEmail("removed"), "role": "billing"})
		if invited.Status != 400 || invited.Code() != "ROLE_INVALID" {
			t.Fatalf("the removed role can still be given to a member, so it could reach connectors: %d %s", invited.Status, invited.Body)
		}
	})
	outsider := kit.SignUp(t, "Unrelated Organisation")
	if reply := manage(outsider, "GET", "/connectors/"+cloudflare.ID, nil); reply.Status != http.StatusNotFound {
		t.Fatalf("another organisation read the connector: %d %s", reply.Status, reply.Body)
	}
	foreign := outsider.With(map[string]string{"X-Waf-Organization": bound.Panel.OrgID})
	if reply := foreign.Do("GET", "/management/v1/connectors?site_id="+bound.Site, nil); reply.Status != http.StatusForbidden && reply.Status != http.StatusNotFound {
		t.Fatalf("another organisation listed connectors by naming this organisation: %d %s", reply.Status, reply.Body)
	}
	for _, path := range []string{"/agent/v1/commands/sync", "/agent/v1/policy/sync"} {
		if reply := bound.Panel.Do("POST", path, map[string]any{}); reply.Status != http.StatusNotFound {
			t.Fatalf("agent path %s is reachable on the browser listener: %d", path, reply.Status)
		}
	}
}

func TestEmergencyStopHoldsNewWritesButLetsRemovalsFinish(t *testing.T) {
	bound := fresh(t, "cloudflare")
	cloudflare := ready(t, bound, "cloudflare")
	before := address()
	existing := approve(t, bound, preparePreview(t, bound, before, 900, cloudflare.ID))
	watch(t, bound, existing, "a confirmed target", 60*time.Second, func(v restrictionView) bool { return v.Summary.Confirmed == 1 })
	stepUp(t, bound.Panel)
	if reply := manage(bound.Panel, "POST", "/enforcement/halt", map[string]string{"site_id": bound.Site, "level": "everything", "reason": "Provider incident drill"}); reply.Status != http.StatusBadRequest || reply.Code() != "LEVEL_INVALID" {
		t.Fatalf("unknown stop level: %d %s", reply.Status, reply.Body)
	}
	halted := manage(bound.Panel, "POST", "/enforcement/halt", map[string]string{"site_id": bound.Site, "level": "adds", "reason": "Provider incident drill"})
	if halted.Status != http.StatusOK {
		t.Fatalf("emergency stop: %d %s", halted.Status, halted.Body)
	}
	var status struct {
		Halt   string `json:"halt"`
		Reason string `json:"reason"`
	}
	kit.JSON(t, manage(bound.Panel, "GET", "/enforcement/status?site_id="+bound.Site, nil), &status)
	if status.Halt != "adds" || status.Reason != "Provider incident drill" {
		t.Fatalf("status does not show the stop: %+v", status)
	}
	during := address()
	held := approve(t, bound, preparePreview(t, bound, during, 900, cloudflare.ID))
	time.Sleep(3 * time.Second)
	waiting := watch(t, bound, held, "a local restriction", 20*time.Second, func(v restrictionView) bool { return v.Local != nil && v.Local.State == "active" })
	if waiting.Summary.Confirmed != 0 || len(kit.SimMembers(t, "cloudflare", during)) != 0 {
		t.Fatalf("a new external write passed the emergency stop: %+v", waiting)
	}
	if reply := manage(bound.Panel, "POST", "/restrictions/"+existing+"/revoke", map[string]string{"reason": "Customer verified, false alarm"}); reply.Status != http.StatusAccepted {
		t.Fatalf("revoke during the stop: %d %s", reply.Status, reply.Body)
	}
	settle(t, "cloudflare", before, 0, 40*time.Second)
	stepUp(t, bound.Panel)
	if reply := manage(bound.Panel, "POST", "/enforcement/resume", map[string]string{"site_id": bound.Site, "reason": "Provider incident resolved"}); reply.Status != http.StatusOK {
		t.Fatalf("resume: %d %s", reply.Status, reply.Body)
	}
	watch(t, bound, held, "the held write to finish", 60*time.Second, func(v restrictionView) bool { return v.Summary.Confirmed == 1 })
	members(t, "cloudflare", during, 1)
	audit := string(bound.Panel.Do("GET", bound.Panel.Org("/audit?limit=200"), nil).Body)
	if !strings.Contains(audit, `"enforcement.halt"`) || !strings.Contains(audit, `"enforcement.resume"`) || !strings.Contains(audit, "Provider incident drill") {
		t.Fatal("emergency stop and resume are not audited with their reason")
	}
}

func TestLostAuthorisationIsVisibleAndRecoversAfterARetest(t *testing.T) {
	bound := fresh(t, "cloudflare")
	cloudflare := ready(t, bound, "cloudflare")
	kit.SimKnob(t, "cloudflare", "revoke", nil)
	time.Sleep(1500 * time.Millisecond)
	ip := address()
	id := approve(t, bound, preparePreview(t, bound, ip, 900, cloudflare.ID))
	stuck := watch(t, bound, id, "an authorisation error on the target", 60*time.Second, func(v restrictionView) bool {
		return len(v.Targets) == 1 && v.Targets[0].ErrorCode != "" && v.Targets[0].State != "confirmed"
	})
	if stuck.Local == nil || stuck.Local.State != "active" {
		t.Fatalf("local protection stopped when the provider credential was lost: %+v", stuck)
	}
	var status struct {
		Paused []string `json:"paused_connectors"`
		Alerts []struct {
			Kind string `json:"kind"`
			Open bool   `json:"open"`
		} `json:"alerts"`
	}
	kit.JSON(t, manage(bound.Panel, "GET", "/enforcement/status?site_id="+bound.Site, nil), &status)
	alerted := false
	for _, item := range status.Alerts {
		alerted = alerted || (item.Kind == "CONNECTOR_AUTH_FAILED" && item.Open)
	}
	if len(status.Paused) != 1 || status.Paused[0] != cloudflare.Slug || !alerted {
		t.Fatalf("lost authorisation is not shown to the operator: %+v", status)
	}
	calls := kit.SimState(t, "cloudflare").Calls
	time.Sleep(4 * time.Second)
	if later := kit.SimState(t, "cloudflare").Calls; later > calls+2 {
		t.Fatalf("retry storm after an authorisation failure: %d -> %d calls", calls, later)
	}
	failing := manage(bound.Panel, "POST", "/connectors/"+cloudflare.ID+"/test", map[string]int{"version": 1})
	var report struct {
		Health string `json:"health"`
		Report struct {
			Authorized bool `json:"authorized"`
		} `json:"report"`
	}
	kit.JSON(t, failing, &report)
	if failing.Status == http.StatusOK && (report.Report.Authorized || report.Health == "ok") {
		t.Fatalf("a revoked credential passed the connection test: %s", failing.Body)
	}
	kit.SimKnob(t, "cloudflare", "restore", nil)
	passing := manage(bound.Panel, "POST", "/connectors/"+cloudflare.ID+"/test", map[string]int{"version": 1})
	kit.JSON(t, passing, &report)
	if passing.Status != http.StatusOK || !report.Report.Authorized {
		t.Fatalf("restored credential did not pass the test: %d %s", passing.Status, passing.Body)
	}
	watch(t, bound, id, "the target to recover", 90*time.Second, func(v restrictionView) bool { return v.Summary.Confirmed == 1 })
	members(t, "cloudflare", ip, 1)
}

func TestNetworkWideTargetsNeedTheOwnerAndASecondConfirmation(t *testing.T) {
	bound := fresh(t, "fortigate")
	made := create(t, bound, "fortigate", "live")
	if reply := manage(bound.Panel, "POST", "/connectors/"+made.ID+"/test", map[string]int{"version": 1}); reply.Status != http.StatusOK {
		t.Fatalf("connection test failed: %d %s", reply.Status, reply.Body)
	}
	stepUp(t, bound.Panel)
	if reply := manage(bound.Panel, "POST", "/connectors/"+made.ID+"/activate", map[string]int{"version": 1}); reply.Status != http.StatusConflict || reply.Code() != "NETWORK_WIDE_ACK_REQUIRED" {
		t.Fatalf("a network-wide connector went live without acknowledgement: %d %s", reply.Status, reply.Body)
	}
	admin := bound.Panel.Invite("admin")
	stepUp(t, admin)
	if reply := manage(admin, "POST", "/connectors/"+made.ID+"/activate", map[string]any{"version": 1, "acknowledge_network_wide": true}); reply.Status != http.StatusForbidden {
		t.Fatalf("an administrator activated a network-wide connector: %d %s", reply.Status, reply.Body)
	}
	stepUp(t, bound.Panel)
	active := manage(bound.Panel, "POST", "/connectors/"+made.ID+"/activate", map[string]any{"version": 1, "acknowledge_network_wide": true})
	var view connectorView
	kit.JSON(t, active, &view)
	if active.Status != http.StatusOK || !view.NetworkWide || view.ActiveMode != "live" {
		t.Fatalf("owner activation: %d %s", active.Status, active.Body)
	}
	ip := address()
	seen := preparePreview(t, bound, ip, 900, made.ID)
	if !seen.NetworkWide || len(seen.Targets) != 1 || !seen.Targets[0].NetworkWide {
		t.Fatalf("preview does not flag the network-wide effect: %+v", seen)
	}
	stepUp(t, bound.Panel)
	if reply := manage(bound.Panel, "POST", "/restrictions/"+seen.PreviewID+"/approve", map[string]string{"approval_token": seen.ApprovalToken}); reply.Status != http.StatusConflict || reply.Code() != "NETWORK_WIDE_CONFIRMATION_REQUIRED" {
		t.Fatalf("a network-wide restriction was approved with a single confirmation: %d %s", reply.Status, reply.Body)
	}
	if state := kit.SimState(t, "fortigate"); len(state.Members) != 0 {
		t.Fatalf("the device list changed before the second confirmation: %+v", state)
	}
	stepUp(t, bound.Panel)
	approved := manage(bound.Panel, "POST", "/restrictions/"+seen.PreviewID+"/approve", map[string]any{"approval_token": seen.ApprovalToken, "confirm_network_wide": true})
	if approved.Status != http.StatusAccepted {
		t.Fatalf("second confirmation: %d %s", approved.Status, approved.Body)
	}
	var out struct {
		RestrictionID string `json:"restriction_id"`
	}
	kit.JSON(t, approved, &out)
	deadline := time.Now().Add(60 * time.Second)
	for {
		kit.SimTry(t, "fortigate", "refresh", nil)
		reply := manage(bound.Panel, "GET", "/restrictions/"+out.RestrictionID, nil)
		var current restrictionView
		kit.JSON(t, reply, &current)
		if current.Summary.Confirmed == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the device never enforced the list: %+v", current)
		}
		time.Sleep(300 * time.Millisecond)
	}
	members(t, "fortigate", ip, 1)
}

func percentile(values []time.Duration, p float64) time.Duration {
	sorted := append([]time.Duration{}, values...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	index := int(float64(len(sorted))*p+0.5) - 1
	return sorted[max(0, min(index, len(sorted)-1))]
}

func sample(t *testing.T, bound *kit.Lab, count int) []time.Duration {
	t.Helper()
	out := make([]time.Duration, 0, count)
	for i := range count {
		started := time.Now()
		reply := bound.Send("GET", fmt.Sprintf("/search?q=book&page=%d", 1+i%50), nil, nil)
		out = append(out, time.Since(started))
		if reply.Status != http.StatusOK {
			t.Fatalf("request %d failed during the latency measurement: %d", i+1, reply.Status)
		}
	}
	return out
}

func TestSlowAndFailingProvidersDoNotSlowTheRequestPath(t *testing.T) {
	bound := fresh(t, "cloudflare", "aws_waf")
	cloudflare := connect(t, "cloudflare", "live", nil)
	aws := connect(t, "aws_waf", "live", nil)
	sample(t, bound, 100)
	baseline := sample(t, bound, 600)
	kit.SimKnob(t, "cloudflare", "delay", map[string]bool{"hold": true})
	kit.SimKnob(t, "aws_waf", "fail", map[string]int{"status": 503, "count": 1000})
	actions := []string{}
	for range 40 {
		_, applied := kit.WafApply(t, address(), 10*time.Minute, cloudflare, aws)
		if len(applied.Actions) != 2 {
			t.Fatalf("expected two children per restriction: %+v", applied)
		}
		for _, item := range applied.Actions {
			actions = append(actions, item.ActionID)
		}
	}
	stats := kit.WafStatus(t)
	if stats.Adds+stats.Verifications < 40 {
		t.Fatalf("the queue is not under load: %+v", stats)
	}
	loaded := sample(t, bound, 600)
	blocked := bound.Send("GET", attack(1), nil, nil)
	if blocked.Status != http.StatusForbidden {
		t.Fatalf("local blocking stopped while providers were slow: %d", blocked.Status)
	}
	base50, base99 := percentile(baseline, 0.50), percentile(baseline, 0.99)
	load50, load99 := percentile(loaded, 0.50), percentile(loaded, 0.99)
	t.Logf("request path latency: baseline p50 %s p99 %s; with 80 queued provider jobs p50 %s p99 %s", base50, base99, load50, load99)
	if limit := max(3*base99, base99+25*time.Millisecond); load99 > limit {
		t.Fatalf("local p99 grew from %s to %s (limit %s) while providers were slow", base99, load99, limit)
	}
	if limit := max(3*base50, base50+10*time.Millisecond); load50 > limit {
		t.Fatalf("local p50 grew from %s to %s (limit %s) while providers were slow", base50, load50, limit)
	}
	pending := 0
	for _, id := range actions {
		if state := kit.WafAction1(t, id).State; state == "pending" || state == "submitted" {
			pending++
		}
	}
	if pending < 40 {
		t.Fatalf("provider jobs finished although the providers were held: %d pending", pending)
	}
}

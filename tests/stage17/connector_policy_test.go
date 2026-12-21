package stage17

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"wafcore/tests/kit"
)

func policyLab(t *testing.T, providers ...string) *kit.Lab {
	t.Helper()
	lab := kit.NewLab(t, "test").Attach()
	analyticsPublish(t, lab)
	lab.ResetEnforcement()
	kit.WafReset(t)
	for _, provider := range providers {
		kit.SimReset(t, provider)
	}
	t.Cleanup(func() {
		kit.WafReset(t)
		lab.ResetEnforcement()
	})
	return lab
}

func policyAttack(n int) string {
	return "/search?q=" + url.QueryEscape(fmt.Sprintf("<script>alert(%d)</script>", n))
}

func policyStrike(t *testing.T, lab *kit.Lab, from, count int) {
	t.Helper()
	for i := range count {
		reply := lab.Visit(&kit.Visitor{}, policyAttack(from+i), false)
		rec := lab.Record(reply.Header.Get("X-Request-Id"))
		if reply.Status != http.StatusForbidden || rec.Origin != "security" {
			t.Fatalf("attack %d was not a security block: %d %+v", from+i+1, reply.Status, rec)
		}
	}
}

func policyRefused(t *testing.T, lab *kit.Lab, n int) {
	t.Helper()
	reply := lab.Visit(&kit.Visitor{}, policyAttack(n), false)
	rec := lab.Record(reply.Header.Get("X-Request-Id"))
	if reply.Status != http.StatusForbidden || rec.Origin != "active_restriction" {
		t.Fatalf("the request was not refused by the address restriction: %d %+v", reply.Status, rec)
	}
}

func policyAddress(t *testing.T, lab *kit.Lab) string {
	t.Helper()
	reply := lab.Visit(&kit.Visitor{}, "/search?q=book", false)
	rec := lab.Record(reply.Header.Get("X-Request-Id"))
	if reply.Status != http.StatusOK || rec.ClientAddress == "" {
		t.Fatalf("could not learn the tester address: %d %+v", reply.Status, rec)
	}
	return rec.ClientAddress
}

func policyChildren(t *testing.T, parent string, want int, limit time.Duration) map[string]kit.WafAction {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		out := map[string]kit.WafAction{}
		for _, child := range kit.WafActions(t, parent) {
			out[child.ConnectorID] = child
		}
		if len(out) >= want || time.Now().After(deadline) {
			return out
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestConnectorsOnOneSiteOpenExternalTasksAtTheirOwnThresholds(t *testing.T) {
	lab := policyLab(t, "cloudflare", "aws_waf")
	loose, strict := "c"+kit.Token(4)+"_loose", "c"+kit.Token(4)+"_strict"
	kit.WafConnect(t, loose, "cloudflare", "live", map[string]any{"enabled": true, "max_new_per_minute": 30, "severity": "LOW", "window_seconds": 900, "threshold": 2, "distinct_signals": 0, "ttl_seconds": 600})
	kit.WafConnect(t, strict, "aws_waf", "live", map[string]any{"enabled": true, "max_new_per_minute": 30, "severity": "HIGH", "window_seconds": 90, "threshold": 8, "distinct_signals": 1, "ttl_seconds": 300})
	var listed struct {
		Connectors []struct {
			ID       string `json:"id"`
			Endpoint string `json:"endpoint"`
			Policy   struct {
				Severity      string `json:"severity"`
				WindowSeconds int    `json:"window_seconds"`
				Threshold     int    `json:"threshold"`
				Distinct      int    `json:"distinct_signals"`
				TTLSeconds    int    `json:"ttl_seconds"`
			} `json:"policy"`
		} `json:"connectors"`
	}
	kit.JSON(t, lab.Admin("GET", "/internal/v1/waf/connectors", nil), &listed)
	seen := 0
	for _, item := range listed.Connectors {
		switch item.ID {
		case loose:
			seen++
			if item.Policy.Severity != "HIGH" || item.Policy.WindowSeconds != 120 || item.Policy.Threshold != 5 || item.Policy.Distinct != 1 || item.Endpoint != "override" {
				t.Fatalf("thresholds below the floor must be read as the floor and the simulator endpoint must be marked: %+v", item)
			}
		case strict:
			seen++
			if item.Policy.WindowSeconds != 90 || item.Policy.Threshold != 8 || item.Policy.TTLSeconds != 300 || item.Endpoint != "override" {
				t.Fatalf("the stricter connector must keep its own thresholds: %+v", item)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("the agent registry must list both connectors: %+v", listed.Connectors)
	}
	ip := policyAddress(t, lab)
	if reply := lab.Admin("PUT", "/internal/v1/enforcement/evidence", map[string]any{"ip": ip, "dedicated": true, "ttl_seconds": 600, "note": "Analyst confirmed the abuse"}); reply.Status != http.StatusOK {
		t.Fatalf("evidence was not stored: %d %s", reply.Status, reply.Body)
	}
	policyStrike(t, lab, 0, 4)
	time.Sleep(time.Second)
	if early := kit.WafActions(t, ""); len(early) != 0 {
		t.Fatalf("no external task may open below the floor of five refusals: %+v", early)
	}
	policyStrike(t, lab, 4, 1)
	var page struct {
		Items []struct {
			ID        string    `json:"id"`
			Kind      string    `json:"kind"`
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"items"`
	}
	kit.JSON(t, lab.Admin("GET", "/internal/v1/enforcement/restrictions", nil), &page)
	parent := ""
	var expires time.Time
	for _, item := range page.Items {
		if item.Kind == "ip" {
			parent, expires = item.ID, item.ExpiresAt
		}
	}
	if parent == "" {
		t.Fatalf("the local address restriction must follow the fixed table: %+v", page.Items)
	}
	first := policyChildren(t, parent, 1, 15*time.Second)
	if len(first) != 1 || first[loose].ActionID == "" || !first[loose].ExpiresAt.Equal(expires) {
		t.Fatalf("only the connector at the floor may open with the local restriction: %+v", first)
	}
	policyRefused(t, lab, 10)
	policyRefused(t, lab, 11)
	time.Sleep(time.Second)
	if still := policyChildren(t, parent, 2, time.Second); len(still) != 1 {
		t.Fatalf("the stricter connector opened before its eighth refusal: %+v", still)
	}
	policyRefused(t, lab, 12)
	both := policyChildren(t, parent, 2, 15*time.Second)
	if len(both) != 2 || both[strict].ActionID == "" || both[strict].Address != ip || both[strict].RouteID != "search-v1" {
		t.Fatalf("the stricter connector must open at its eighth refusal: %+v", both)
	}
	if !both[strict].ExpiresAt.Equal(expires.Add(-300 * time.Second)) {
		t.Fatalf("the task must carry the duration of its own connector: %s, local restriction ends %s", both[strict].ExpiresAt, expires)
	}
	for _, child := range both {
		kit.WafState(t, child.ActionID, "confirmed", 30*time.Second)
	}
	if found := kit.SimMembers(t, "cloudflare", ip); len(found) != 1 {
		t.Fatalf("the first simulator must hold the address once: %+v", found)
	}
	if found := kit.SimMembers(t, "aws_waf", ip); len(found) != 1 {
		t.Fatalf("the second simulator must hold the address once: %+v", found)
	}
	policyRefused(t, lab, 13)
	if again := policyChildren(t, parent, 3, time.Second); len(again) != 2 {
		t.Fatalf("later refusals opened more tasks: %+v", again)
	}
	kit.WafConnect(t, strict, "aws_waf", "live", map[string]any{"enabled": true, "max_new_per_minute": 30, "window_seconds": 120, "threshold": 6, "distinct_signals": 1, "ttl_seconds": 600})
	kit.JSON(t, lab.Admin("GET", "/internal/v1/waf/connectors", nil), &listed)
	for _, item := range listed.Connectors {
		if item.ID == strict && item.Policy.Threshold != 6 {
			t.Fatalf("a new connector record must change the threshold without restarting the agent: %+v", item)
		}
	}
	if reply := lab.Admin("POST", "/internal/v1/enforcement/restrictions/"+parent+"/revoke", map[string]string{"reason": "Connector policy test finished"}); reply.Status != http.StatusOK {
		t.Fatalf("local revoke failed: %d %s", reply.Status, reply.Body)
	}
	for _, child := range both {
		kit.WafState(t, child.ActionID, "revoked", 30*time.Second)
	}
}

type policyTarget struct {
	Slug              string `json:"slug"`
	Mode              string `json:"mode"`
	State             string `json:"state"`
	VerificationLevel string `json:"verification_level"`
	Endpoint          string `json:"endpoint"`
}

func policyManage(p *kit.Panel, method, path string, body any) kit.Reply {
	return p.Do(method, "/management/v1"+path, body)
}

func policyStepUp(t *testing.T, p *kit.Panel) {
	t.Helper()
	if reply := p.Do("POST", "/api/v1/auth/reauth", map[string]string{"password": kit.PanelPassword}); reply.Status != http.StatusOK && reply.Status != http.StatusNoContent {
		t.Fatalf("step-up sign-in failed: %d %s", reply.Status, reply.Body)
	}
}

func TestManualRestrictionStartedFromAnEventIsBoundToItsAddress(t *testing.T) {
	lab := policyLab(t, "cloudflare")
	started := time.Now().UTC().Add(-time.Minute)
	ip := policyAddress(t, lab)
	policyStrike(t, lab, 0, 1)
	analyticsCut(t, lab)
	var events struct {
		Items []struct {
			ID            int64  `json:"id"`
			RouteID       string `json:"route_id"`
			ClientAddress string `json:"client_address"`
			Action        string `json:"action"`
		} `json:"items"`
	}
	event := ""
	deadline := time.Now().Add(30 * time.Second)
	for event == "" {
		analyticsGet(t, lab.Panel, "/events?limit=100&"+analyticsWindow(started, time.Now().UTC().Add(time.Minute), lab.Site), &events)
		for _, item := range events.Items {
			if item.Action == "block" && item.RouteID == "search-v1" && item.ClientAddress == ip {
				event = strconv.FormatInt(item.ID, 10)
			}
		}
		if event == "" {
			if time.Now().After(deadline) {
				t.Fatalf("the refusal did not reach the event list: %+v", events.Items)
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
	entry := kit.SimManifest(t)["cloudflare"]
	slug := "c" + kit.Token(4) + "_event"
	made := policyManage(lab.Panel, "POST", "/connectors", map[string]any{"site_id": lab.Site, "slug": slug, "provider": "cloudflare", "name": "Lab cloudflare", "mode": "live", "scope": kit.WafScope(), "settings": entry.Settings})
	var connector struct {
		ID string `json:"id"`
	}
	kit.JSON(t, made, &connector)
	if made.Status != http.StatusCreated {
		t.Fatalf("connector was not created: %d %s", made.Status, made.Body)
	}
	if reply := policyManage(lab.Panel, "POST", "/connectors/"+connector.ID+"/test", map[string]int{"version": 1}); reply.Status != http.StatusOK {
		t.Fatalf("connection test failed: %d %s", reply.Status, reply.Body)
	}
	policyStepUp(t, lab.Panel)
	if reply := policyManage(lab.Panel, "POST", "/connectors/"+connector.ID+"/activate", map[string]int{"version": 1}); reply.Status != http.StatusOK {
		t.Fatalf("activation failed: %d %s", reply.Status, reply.Body)
	}
	body := func(change func(map[string]any)) map[string]any {
		out := map[string]any{"site_id": lab.Site, "event_id": event, "scope": kit.WafScope(), "ttl_seconds": 600, "reason": "Repeated injection attempts seen in the event", "connector_ids": []string{connector.ID}}
		change(out)
		return out
	}
	teamExpect(t, "another address", policyManage(lab.Panel, "POST", "/restrictions/preview", body(func(b map[string]any) { b["address"] = "203.0.113.250" })), http.StatusConflict, "EVENT_MISMATCH")
	teamExpect(t, "another route", policyManage(lab.Panel, "POST", "/restrictions/preview", body(func(b map[string]any) { b["route_id"] = "orders-v1" })), http.StatusConflict, "EVENT_MISMATCH")
	teamExpect(t, "unknown event", policyManage(lab.Panel, "POST", "/restrictions/preview", body(func(b map[string]any) { b["event_id"] = "999999999999" })), http.StatusNotFound, "EVENT_UNKNOWN")
	stranger := kit.NewLab(t, "test")
	foreign := map[string]any{"site_id": stranger.Site, "event_id": event, "scope": kit.WafScope(), "ttl_seconds": 600, "reason": "Another organization names our event", "connector_ids": []string{}}
	teamExpect(t, "event of another organization", policyManage(stranger.Panel, "POST", "/restrictions/preview", foreign), http.StatusNotFound, "EVENT_UNKNOWN")
	teamExpect(t, "event with a private address", policyManage(lab.Panel, "POST", "/restrictions/preview", body(func(map[string]any) {})), http.StatusConflict, "EVENT_ADDRESS_UNVERIFIED")
	direct := map[string]any{"site_id": lab.Site, "address": "203.0.113.25", "route_id": "search-v1", "scope": kit.WafScope(), "ttl_seconds": 600, "reason": "Manual restriction to verify the endpoint marker", "connector_ids": []string{connector.ID}}
	previewed := policyManage(lab.Panel, "POST", "/restrictions/preview", direct)
	var preview struct {
		PreviewID     string `json:"preview_id"`
		ApprovalToken string `json:"approval_token"`
		Address       string `json:"address"`
		RouteID       string `json:"route_id"`
		TTLSeconds    int    `json:"ttl_seconds"`
		Reason        string `json:"reason"`
		Targets       []struct {
			Slug string `json:"slug"`
		} `json:"targets"`
	}
	kit.JSON(t, previewed, &preview)
	if previewed.Status != http.StatusCreated || preview.Address != "203.0.113.25" || preview.RouteID != "search-v1" || preview.TTLSeconds != 600 || preview.Reason == "" || len(preview.Targets) != 1 || preview.Targets[0].Slug != slug {
		t.Fatalf("the preview must show the address, scope, duration, reason and targets: %d %s", previewed.Status, previewed.Body)
	}
	policyStepUp(t, lab.Panel)
	approved := policyManage(lab.Panel, "POST", "/restrictions/"+preview.PreviewID+"/approve", map[string]string{"approval_token": preview.ApprovalToken})
	var outcome struct {
		RestrictionID string `json:"restriction_id"`
	}
	kit.JSON(t, approved, &outcome)
	if approved.Status != http.StatusAccepted || outcome.RestrictionID == "" {
		t.Fatalf("approval failed: %d %s", approved.Status, approved.Body)
	}
	var history struct {
		Address string         `json:"address"`
		Targets []policyTarget `json:"targets"`
	}
	deadline = time.Now().Add(40 * time.Second)
	for {
		reply := policyManage(lab.Panel, "GET", "/restrictions/"+outcome.RestrictionID, nil)
		if reply.Status != http.StatusOK {
			t.Fatalf("restriction could not be read: %d %s", reply.Status, reply.Body)
		}
		kit.JSON(t, reply, &history)
		if len(history.Targets) == 1 && history.Targets[0].State == "confirmed" && history.Targets[0].Endpoint != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("history did not show the confirmed target with its endpoint marker: %s", reply.Body)
		}
		time.Sleep(300 * time.Millisecond)
	}
	target := history.Targets[0]
	if history.Address != "203.0.113.25" || target.Slug != slug || target.Mode != "live" || target.VerificationLevel == "" || target.Endpoint != "override" {
		t.Fatalf("history must show the mode, the evidence level and that the connector points at an overridden endpoint: %+v", history)
	}
	policyStepUp(t, lab.Panel)
	revoked := policyManage(lab.Panel, "POST", "/restrictions/"+outcome.RestrictionID+"/revoke", map[string]string{"reason": "Connector policy test finished"})
	if revoked.Status != http.StatusOK && revoked.Status != http.StatusAccepted {
		t.Fatalf("revoke failed: %d %s", revoked.Status, revoked.Body)
	}
}

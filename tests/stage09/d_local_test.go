package stage09

import (
	"testing"
	"time"

	"wafcore/tests/kit"
)

func TestLocalAndDeviceProvidersCompleteTheFullCycle(t *testing.T) {
	for _, item := range []struct {
		provider string
		refresh  bool
	}{{"nginx_plus", false}, {"haproxy", false}, {"crowdsec", false}, {"fortigate", true}, {"panos", true}} {
		t.Run(item.provider, func(t *testing.T) { cycle(t, item.provider, item.refresh) })
	}
}

func TestNetworkWideProvidersAreNeverUsedByRouteAutomation(t *testing.T) {
	bound := fresh(t, "nginx_plus", "haproxy", "crowdsec", "fortigate", "panos")
	automated := map[string]any{"enabled": true, "max_new_per_minute": 30}
	ids := []string{}
	for _, provider := range []string{"nginx_plus", "haproxy", "crowdsec", "fortigate", "panos"} {
		ids = append(ids, connect(t, provider, "live", automated))
	}
	ip := own(t, bound)
	if reply := bound.Admin("PUT", "/internal/v1/enforcement/evidence", map[string]any{"ip": ip, "dedicated": true, "ttl_seconds": 600, "note": "Analyst confirmed the abuse"}); reply.Status != 200 {
		t.Fatalf("evidence was not stored: %d %s", reply.Status, reply.Body)
	}
	strike(t, bound, 5)
	blocked := bound.Visit(&kit.Visitor{}, "/search?q=book", true)
	if rec := bound.Record(blocked.Header.Get("X-Request-Id")); blocked.Status != 403 || rec.Origin != "active_restriction" {
		t.Fatalf("the local address restriction did not start: %d %+v", blocked.Status, rec)
	}
	time.Sleep(2 * time.Second)
	if actions := kit.WafActions(t, ""); len(actions) != 0 {
		t.Fatalf("a route violation was turned into a network-wide block: %+v (connectors %v)", actions, ids)
	}
	for _, provider := range []string{"nginx_plus", "haproxy", "crowdsec"} {
		if state := kit.SimState(t, provider); state.Writes != 0 || len(state.Members) != 0 {
			t.Fatalf("%s was written by automation: %+v", provider, state)
		}
	}
}

func TestCrowdSecRouteOnlyScopeIsRefused(t *testing.T) {
	fresh(t, "crowdsec")
	id := connector("crowdsec")
	config := kit.WafConfig(t, id, "crowdsec", "live")
	settings := map[string]string{}
	for key, value := range config["settings"].(map[string]string) {
		settings[key] = value
	}
	settings["bouncer_scope"] = "route_only"
	config["settings"] = settings
	if _, code := kit.WafCommand(t, "connector.put", map[string]any{"config": config, "automation": map[string]any{"enabled": false}}); code != "" {
		t.Fatalf("connector was not stored: %s", code)
	}
	ip := address()
	_, applied := kit.WafApply(t, ip, 20*time.Minute, id)
	done := kit.WafAwait(t, single(t, applied), "a scope refusal", 30*time.Second, func(a kit.WafAction) bool { return a.State == "failed" })
	if done.ErrorCode != "ROUTE_SCOPE_NOT_SUPPORTED" {
		t.Fatalf("an address-wide decision was sent for a route-only connector: %+v", done)
	}
	if state := kit.SimState(t, "crowdsec"); state.Writes != 0 || len(state.Members) != 0 {
		t.Fatalf("a decision reached the local API: %+v", state)
	}
}

func TestRestartedProxiesAreReconciledFromTheLedger(t *testing.T) {
	for _, provider := range []string{"haproxy", "nginx_plus"} {
		t.Run(provider, func(t *testing.T) {
			fresh(t, provider)
			id := connect(t, provider, "live", nil)
			customer := "192.0.2.61"
			kit.SimKnob(t, provider, "seed", map[string]string{"address": customer})
			ip := address()
			restriction, applied := kit.WafApply(t, ip, 20*time.Minute, id)
			action := single(t, applied)
			kit.WafState(t, action, "confirmed", 30*time.Second)
			kit.SimKnob(t, provider, "restart", nil)
			if len(kit.SimMembers(t, provider, ip)) != 0 {
				t.Fatalf("the simulated restart kept runtime entries")
			}
			kept := len(kit.SimMembers(t, provider, customer))
			for index := range kit.WorkerURLs(t) {
				kit.WorkerRestart(t, index)
			}
			deadline := time.Now().Add(60 * time.Second)
			for len(kit.SimMembers(t, provider, ip)) == 0 {
				if time.Now().After(deadline) {
					t.Fatalf("the lost entry was not restored after the workers reconciled: %+v", kit.SimState(t, provider))
				}
				time.Sleep(250 * time.Millisecond)
			}
			if again := kit.WafAction1(t, action); again.State != "confirmed" || !again.ExpiresAt.Equal(kit.WafAction1(t, action).ExpiresAt) {
				t.Fatalf("reconciled action is not active: %+v", again)
			}
			for _, member := range kit.SimMembers(t, provider, customer) {
				if member.Owner == "ours" {
					t.Fatalf("reconciliation claimed an entry it never owned: %+v", member)
				}
			}
			if after := len(kit.SimMembers(t, provider, customer)); after != kept {
				t.Fatalf("reconciliation changed the customer's entry count from %d to %d", kept, after)
			}
			if code := kit.WafRevoke(t, restriction, "Operator ended the restriction"); code != "" {
				t.Fatalf("revoke failed: %s", code)
			}
			kit.WafState(t, action, "revoked", 30*time.Second)
			settle(t, provider, ip, 0, 30*time.Second)
		})
	}
}

func TestFeedDevicesNeedARefreshBeforeMembershipCounts(t *testing.T) {
	for _, provider := range []string{"fortigate", "panos"} {
		t.Run(provider, func(t *testing.T) {
			fresh(t, provider)
			id := connect(t, provider, "live", nil)
			ip := address()
			restriction, applied := kit.WafApply(t, ip, 20*time.Minute, id)
			action := single(t, applied)
			published := kit.WafAwait(t, action, "a published list", 30*time.Second, func(a kit.WafAction) bool { return a.VerificationLevel == "feed_published" })
			if published.State != "submitted" {
				t.Fatalf("publishing the list was counted as enforcement: %+v", published)
			}
			time.Sleep(2 * time.Second)
			if still := kit.WafAction1(t, action); still.State != "submitted" || len(kit.SimMembers(t, provider, ip)) != 0 {
				t.Fatalf("membership was confirmed before the device fetched the list: %+v", still)
			}
			kit.SimKnob(t, provider, "refresh", nil)
			done := kit.WafState(t, action, "confirmed", 30*time.Second)
			if done.VerificationLevel != "membership_checked" {
				t.Fatalf("device download was not recorded as the evidence: %+v", done)
			}
			members(t, provider, ip, 1)
			if code := kit.WafRevoke(t, restriction, "Operator ended the restriction"); code != "" {
				t.Fatalf("revoke failed: %s", code)
			}
			time.Sleep(2 * time.Second)
			stale := kit.WafAction1(t, action)
			if stale.VerificationLevel == "removal_checked" || len(kit.SimMembers(t, provider, ip)) != 1 {
				t.Fatalf("removal was confirmed while the device still serves its cached list: %+v", stale)
			}
			kit.SimKnob(t, provider, "refresh", nil)
			kit.WafAwait(t, action, "a verified removal", 30*time.Second, func(a kit.WafAction) bool { return a.VerificationLevel == "removal_checked" })
			members(t, provider, ip, 0)
		})
	}
}

func TestOfflineDeviceKeepsTheRemovalAlertOpen(t *testing.T) {
	fresh(t, "fortigate")
	id := connect(t, "fortigate", "live", nil)
	ip := address()
	_, applied := kit.WafApply(t, ip, 10*time.Second, id)
	action := single(t, applied)
	kit.WafAwait(t, action, "a published list", 20*time.Second, func(a kit.WafAction) bool { return a.VerificationLevel == "feed_published" })
	kit.SimKnob(t, "fortigate", "refresh", nil)
	kit.WafState(t, action, "confirmed", 8*time.Second)
	kit.SimKnob(t, "fortigate", "offline", map[string]bool{"offline": true})
	deadline := time.Now().Add(90 * time.Second)
	for {
		stats := kit.WafStatus(t)
		if found, ok := alert(stats, "REMOVAL_OVERDUE"); ok && found.Open && found.Severity == "critical" && found.ConnectorID == id {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("an offline device with a cached entry raised no critical alert: %+v", stats)
		}
		time.Sleep(250 * time.Millisecond)
	}
	members(t, "fortigate", ip, 1)
	if stuck := kit.WafAction1(t, action); stuck.VerificationLevel == "removal_checked" {
		t.Fatalf("removal was reported as verified for an offline device: %+v", stuck)
	}
	kit.SimKnob(t, "fortigate", "offline", map[string]bool{"offline": false})
	kit.SimKnob(t, "fortigate", "refresh", nil)
	kit.WafAwait(t, action, "a verified removal", 60*time.Second, func(a kit.WafAction) bool { return a.VerificationLevel == "removal_checked" })
	members(t, "fortigate", ip, 0)
	deadline = time.Now().Add(30 * time.Second)
	for {
		stats := kit.WafStatus(t)
		found, ok := alert(stats, "REMOVAL_OVERDUE")
		if stats.OverdueRemovals == 0 && (!ok || !found.Open) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the alert stayed open after the device dropped the entry: %+v", stats)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func TestCrowdSecRemovesOnlyItsOwnDecision(t *testing.T) {
	fresh(t, "crowdsec")
	id := connect(t, "crowdsec", "live", nil)
	ip := address()
	kit.SimKnob(t, "crowdsec", "seed", map[string]string{"address": ip})
	restriction, applied := kit.WafApply(t, ip, 20*time.Minute, id)
	action := single(t, applied)
	kit.WafState(t, action, "confirmed", 30*time.Second)
	before := kit.SimMembers(t, "crowdsec", ip)
	if code := kit.WafRevoke(t, restriction, "Operator ended the restriction"); code != "" {
		t.Fatalf("revoke failed: %s", code)
	}
	kit.WafState(t, action, "revoked", 30*time.Second)
	time.Sleep(time.Second)
	foreign := 0
	for _, member := range kit.SimMembers(t, "crowdsec", ip) {
		if member.Owner == "ours" {
			t.Fatalf("own decision survived the revoke: %+v", member)
		}
		foreign++
	}
	if foreign != 1 {
		t.Fatalf("the decision of another origin was touched: before %+v, after %+v", before, kit.SimMembers(t, "crowdsec", ip))
	}
}

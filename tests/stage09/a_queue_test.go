package stage09

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/tests/kit"
)

func TestTwoWorkersCreateExactlyOneMembershipPerAddress(t *testing.T) {
	fresh(t, "cloudflare")
	for index := range kit.WorkerURLs(t) {
		if reply := kit.WorkerCall(t, index, "GET", "/metrics"); reply.Status != http.StatusOK || !strings.Contains(string(reply.Body), "waf_worker_live_writes 1") {
			t.Fatalf("worker %d is not serving with live writes: %d %s", index+1, reply.Status, reply.Body)
		}
	}
	if len(kit.WorkerURLs(t)) < 2 {
		t.Fatalf("the drill needs two workers, got %d", len(kit.WorkerURLs(t)))
	}
	id := connect(t, "cloudflare", "live", nil)
	addresses := []string{}
	for range 12 {
		addresses = append(addresses, address())
	}
	type planned struct {
		ip      string
		actions []string
	}
	results := make([]planned, len(addresses))
	var wg sync.WaitGroup
	for index, ip := range addresses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, first := kit.WafApply(t, ip, 5*time.Minute, id)
			_, second := kit.WafApply(t, ip, 5*time.Minute, id)
			results[index] = planned{ip: ip, actions: []string{single(t, first), single(t, second)}}
		}()
	}
	wg.Wait()
	for _, item := range results {
		for _, action := range item.actions {
			done := kit.WafState(t, action, "confirmed", 30*time.Second)
			if done.VerificationLevel != "membership_checked" || done.RemoteRef == "" || done.Address != item.ip {
				t.Fatalf("action was confirmed without membership proof: %+v", done)
			}
		}
		found := members(t, "cloudflare", item.ip, 1)
		if found[0].Owner != "ours" {
			t.Fatalf("membership for %s is not marked as ours: %+v", item.ip, found[0])
		}
	}
	state := kit.SimState(t, "cloudflare")
	if len(state.Members) != len(addresses) || state.Writes != len(addresses) {
		t.Fatalf("two workers produced %d members with %d writes for %d addresses", len(state.Members), state.Writes, len(addresses))
	}
}

func TestLostResponseIsVerifiedBeforeAnyRepeat(t *testing.T) {
	fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	kit.SimKnob(t, "cloudflare", "drop", nil)
	ip := address()
	_, applied := kit.WafApply(t, ip, 5*time.Minute, id)
	done := kit.WafState(t, single(t, applied), "confirmed", 40*time.Second)
	if done.VerificationLevel != "membership_checked" || !done.Owned {
		t.Fatalf("lost response did not end in a verified membership: %+v", done)
	}
	members(t, "cloudflare", ip, 1)
	if writes := kit.SimState(t, "cloudflare").Writes; writes != 1 {
		t.Fatalf("the add was sent %d times after a lost response, want 1", writes)
	}
}

func TestWorkerRestartDoesNotRepeatAnAcceptedAdd(t *testing.T) {
	fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	kit.SimKnob(t, "cloudflare", "delay", map[string]bool{"hold": true})
	ip := address()
	_, applied := kit.WafApply(t, ip, 5*time.Minute, id)
	action := single(t, applied)
	held := kit.WafState(t, action, "submitted", 20*time.Second)
	if held.VerificationLevel != "accepted" || held.RemoteRef != "" {
		t.Fatalf("an unfinished provider operation was reported as %q", held.VerificationLevel)
	}
	expires := held.ExpiresAt
	for index := range kit.WorkerURLs(t) {
		kit.WorkerRestart(t, index)
	}
	time.Sleep(2 * time.Second)
	if still := kit.WafAction1(t, action); still.State != "submitted" {
		t.Fatalf("held operation changed state across a restart: %+v", still)
	}
	kit.SimKnob(t, "cloudflare", "delay", map[string]bool{"release": true})
	done := kit.WafState(t, action, "confirmed", 40*time.Second)
	if !done.ExpiresAt.Equal(expires) {
		t.Fatalf("expiry moved across a restart: %s -> %s", expires, done.ExpiresAt)
	}
	members(t, "cloudflare", ip, 1)
	if writes := kit.SimState(t, "cloudflare").Writes; writes != 1 {
		t.Fatalf("restart repeated the add: %d writes", writes)
	}
}

func TestTemporaryFailuresAreRetriedWithoutMovingTheExpiry(t *testing.T) {
	fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	kit.SimKnob(t, "cloudflare", "fail", map[string]int{"status": 503, "count": 2})
	ip := address()
	_, applied := kit.WafApply(t, ip, 5*time.Minute, id)
	action := single(t, applied)
	first := kit.WafAction1(t, action)
	done := kit.WafState(t, action, "confirmed", 60*time.Second)
	if !done.ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatalf("retries moved the expiry: %s -> %s", first.ExpiresAt, done.ExpiresAt)
	}
	members(t, "cloudflare", ip, 1)
	if writes := kit.SimState(t, "cloudflare").Writes; writes != 1 {
		t.Fatalf("retries produced %d applied writes, want 1", writes)
	}
}

func TestLateAddIsNeverAppliedAfterTheIntentExpired(t *testing.T) {
	fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	kit.SimKnob(t, "cloudflare", "fail", map[string]int{"status": 503, "count": 200})
	ip := address()
	_, applied := kit.WafApply(t, ip, 6*time.Second, id)
	action := single(t, applied)
	ended := kit.WafState(t, action, "expired", 30*time.Second)
	if ended.Owned || ended.RemoteRef != "" {
		t.Fatalf("an add that never succeeded claims a remote entry: %+v", ended)
	}
	kit.SimReset(t, "cloudflare")
	time.Sleep(4 * time.Second)
	members(t, "cloudflare", ip, 0)
	if state := kit.SimState(t, "cloudflare"); state.Writes != 0 {
		t.Fatalf("a late add was sent after expiry: %d writes", state.Writes)
	}
	if final := kit.WafAction1(t, action); final.State != "expired" {
		t.Fatalf("expired action came back to life: %+v", final)
	}
}

func TestExpiryRemovesOnlyTheOwnedEntryAtTheOriginalTime(t *testing.T) {
	fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	customer := address()
	kit.SimKnob(t, "cloudflare", "seed", map[string]string{"address": customer})
	ip := address()
	_, applied := kit.WafApply(t, ip, 8*time.Second, id)
	action := single(t, applied)
	confirmed := kit.WafState(t, action, "confirmed", 6*time.Second)
	ended := kit.WafState(t, action, "expired", 30*time.Second)
	if !ended.ExpiresAt.Equal(confirmed.ExpiresAt) {
		t.Fatalf("expiry changed while active: %s -> %s", confirmed.ExpiresAt, ended.ExpiresAt)
	}
	if time.Now().Before(confirmed.ExpiresAt) {
		t.Fatalf("membership ended %s before its expiry", time.Until(confirmed.ExpiresAt))
	}
	settle(t, "cloudflare", ip, 0, 20*time.Second)
	removed := kit.WafAwait(t, action, "removal proof", 20*time.Second, func(a kit.WafAction) bool { return a.VerificationLevel == "removal_checked" })
	if removed.Owned || removed.Overdue {
		t.Fatalf("removed entry is still owned or overdue: %+v", removed)
	}
	if kept := members(t, "cloudflare", customer, 1); kept[0].Owner == "ours" {
		t.Fatalf("customer entry was claimed: %+v", kept[0])
	}
}

func TestOverdueRemovalRaisesACriticalAlertUntilItSucceeds(t *testing.T) {
	fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	ip := address()
	_, applied := kit.WafApply(t, ip, 6*time.Second, id)
	action := single(t, applied)
	kit.WafState(t, action, "confirmed", 5*time.Second)
	kit.SimKnob(t, "cloudflare", "fail", map[string]int{"status": 503, "count": 200})
	deadline := time.Now().Add(60 * time.Second)
	var raised kit.WafAlert
	for {
		stats := kit.WafStatus(t)
		if found, ok := alert(stats, "REMOVAL_OVERDUE"); ok && found.Open && stats.OverdueRemovals >= 1 {
			raised = found
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no open overdue-removal alert: %+v", stats)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if raised.Severity != "critical" || raised.ActionID != action || raised.ConnectorID != id {
		t.Fatalf("overdue alert is not critical or not bound to the action: %+v", raised)
	}
	members(t, "cloudflare", ip, 1)
	if stuck := kit.WafAction1(t, action); !stuck.Overdue || stuck.State == "revoked" {
		t.Fatalf("overdue action is not flagged: %+v", stuck)
	}
	kit.SimKnob(t, "cloudflare", "fail", map[string]int{"status": 503, "count": 1})
	settle(t, "cloudflare", ip, 0, 90*time.Second)
	deadline = time.Now().Add(30 * time.Second)
	for {
		stats := kit.WafStatus(t)
		found, ok := alert(stats, "REMOVAL_OVERDUE")
		if stats.OverdueRemovals == 0 && (!ok || !found.Open) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("alert stayed open after the entry was removed: %+v", stats)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func TestLocalRestrictionAppliesBeforeAndWithoutTheProvider(t *testing.T) {
	bound := fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	kit.SimKnob(t, "cloudflare", "fail", map[string]int{"status": 503, "count": 200})
	ip := address()
	started := time.Now()
	restriction, applied := kit.WafApply(t, ip, 5*time.Minute, id)
	if took := time.Since(started); took > 2*time.Second {
		t.Fatalf("operator call waited %s for the provider", took)
	}
	action := single(t, applied)
	var page struct {
		Items []struct {
			ID      string `json:"id"`
			Kind    string `json:"kind"`
			Subject string `json:"subject"`
			State   string `json:"state"`
			Route   string `json:"route"`
		} `json:"items"`
	}
	kit.JSON(t, bound.Admin("GET", "/internal/v1/enforcement/restrictions", nil), &page)
	if len(page.Items) != 1 || page.Items[0].ID != applied.LocalID || page.Items[0].Subject != ip || page.Items[0].State != "active" || page.Items[0].Route != "/search" {
		t.Fatalf("local restriction is not active: %+v", page.Items)
	}
	pending := kit.WafAction1(t, action)
	if pending.State != "pending" && pending.State != "submitted" {
		t.Fatalf("child state while the provider fails: %+v", pending)
	}
	if pending.ParentID != applied.LocalID || pending.ConnectorID != id || pending.Provider != "cloudflare" || pending.RouteID != "search-v1" {
		t.Fatalf("child is not bound to the parent restriction: %+v", pending)
	}
	if code := kit.WafRevoke(t, restriction, "False alarm, customer verified"); code != "" {
		t.Fatalf("revoke failed: %s", code)
	}
	kit.WafState(t, action, "revoked", 30*time.Second)
	members(t, "cloudflare", ip, 0)
	kit.JSON(t, bound.Admin("GET", "/internal/v1/enforcement/restrictions", nil), &page)
	if len(page.Items) != 1 || page.Items[0].State != "revoked" {
		t.Fatalf("local restriction was not revoked: %+v", page.Items)
	}
}

func TestRouteViolationsPlanOneChildPerAutomatedConnectorOnly(t *testing.T) {
	bound := fresh(t, "cloudflare", "aws_waf", "fortigate")
	automated := map[string]any{"enabled": true, "max_new_per_minute": 30}
	cloudflare := connect(t, "cloudflare", "live", automated)
	aws := connect(t, "aws_waf", "live", automated)
	manual := connect(t, "fastly_edge_acl", "live", map[string]any{"enabled": false})
	network := connect(t, "fortigate", "live", automated)
	ip := own(t, bound)
	if reply := bound.Admin("PUT", "/internal/v1/enforcement/evidence", map[string]any{"ip": ip, "dedicated": true, "ttl_seconds": 600, "note": "Analyst confirmed the abuse"}); reply.Status != 200 {
		t.Fatalf("evidence was not stored: %d %s", reply.Status, reply.Body)
	}
	strike(t, bound, 5)
	blocked := bound.Visit(&kit.Visitor{}, "/search?q=book", true)
	rec := bound.Record(blocked.Header.Get("X-Request-Id"))
	if blocked.Status != 403 || rec.Origin != "active_restriction" {
		t.Fatalf("address was not restricted locally: %d %+v", blocked.Status, rec)
	}
	var page struct {
		Items []struct {
			ID        string    `json:"id"`
			Kind      string    `json:"kind"`
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"items"`
	}
	kit.JSON(t, bound.Admin("GET", "/internal/v1/enforcement/restrictions", nil), &page)
	parent := ""
	var expires time.Time
	for _, item := range page.Items {
		if item.Kind == "ip" {
			parent, expires = item.ID, item.ExpiresAt
		}
	}
	if parent == "" {
		t.Fatalf("no address restriction recorded: %+v", page.Items)
	}
	deadline := time.Now().Add(15 * time.Second)
	var children []kit.WafAction
	for {
		children = kit.WafActions(t, parent)
		if len(children) >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	seen := map[string]kit.WafAction{}
	for _, child := range children {
		seen[child.ConnectorID] = child
	}
	if len(children) != 2 || seen[cloudflare].ActionID == "" || seen[aws].ActionID == "" {
		t.Fatalf("expected one child for each automated route-scoped connector, got %+v (manual %s, network-wide %s)", children, manual, network)
	}
	for _, child := range children {
		if child.Address != ip || !child.ExpiresAt.Equal(expires) || child.ReasonCode != "REPEATED_ATTACKS" || child.RouteID != "search-v1" {
			t.Fatalf("child does not carry the parent scope and expiry: %+v", child)
		}
		kit.WafState(t, child.ActionID, "confirmed", 30*time.Second)
	}
	members(t, "cloudflare", ip, 1)
	members(t, "aws_waf", ip, 1)
	for i := range 4 {
		bound.Visit(&kit.Visitor{}, attack(100+i), false)
	}
	if again := kit.WafActions(t, parent); len(again) != 2 {
		t.Fatalf("repeated reports opened more children: %+v", again)
	}
	if reply := bound.Admin("POST", "/internal/v1/enforcement/restrictions/"+parent+"/revoke", map[string]string{"reason": "False alarm, customer verified"}); reply.Status != 200 {
		t.Fatalf("local revoke failed: %d %s", reply.Status, reply.Body)
	}
	for _, child := range children {
		done := kit.WafState(t, child.ActionID, "revoked", 30*time.Second)
		if done.RevokeReason != "False alarm, customer verified" {
			t.Fatalf("revoke reason was not carried to the child: %+v", done)
		}
	}
	settle(t, "cloudflare", ip, 0, 20*time.Second)
	settle(t, "aws_waf", ip, 0, 20*time.Second)
}

func TestAutomationHonoursExceptionsAndThePerMinuteLimit(t *testing.T) {
	bound := fresh(t, "cloudflare", "aws_waf")
	ip := own(t, bound)
	excepted := connect(t, "cloudflare", "live", map[string]any{"enabled": true, "max_new_per_minute": 30, "exceptions": []string{ip + "/32"}})
	limited := connect(t, "aws_waf", "live", map[string]any{"enabled": true, "max_new_per_minute": 1})
	if reply := bound.Admin("PUT", "/internal/v1/enforcement/evidence", map[string]any{"ip": ip, "dedicated": true, "ttl_seconds": 600, "note": "Analyst confirmed the abuse"}); reply.Status != 200 {
		t.Fatalf("evidence was not stored: %d %s", reply.Status, reply.Body)
	}
	before := planned(t, bound)
	strike(t, bound, 5)
	parent := ""
	var page struct {
		Items []struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		} `json:"items"`
	}
	kit.JSON(t, bound.Admin("GET", "/internal/v1/enforcement/restrictions", nil), &page)
	for _, item := range page.Items {
		if item.Kind == "ip" {
			parent = item.ID
		}
	}
	if parent == "" {
		t.Fatalf("no address restriction recorded: %+v", page.Items)
	}
	time.Sleep(time.Second)
	children := kit.WafActions(t, parent)
	if len(children) != 1 || children[0].ConnectorID != limited {
		t.Fatalf("exception was ignored or the limited connector got no child: %+v (excepted connector %s)", children, excepted)
	}
	kit.WafState(t, children[0].ActionID, "confirmed", 30*time.Second)
	members(t, "cloudflare", ip, 0)
	if after := planned(t, bound); after != before+1 {
		t.Fatalf("planned external action counter moved from %d to %d, want one more", before, after)
	}
}

func TestQueueMetricsAreVisibleOnEveryWorker(t *testing.T) {
	fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	kit.SimKnob(t, "cloudflare", "delay", map[string]bool{"hold": true})
	_, applied := kit.WafApply(t, address(), 5*time.Minute, id)
	action := single(t, applied)
	kit.WafState(t, action, "submitted", 20*time.Second)
	stats := kit.WafStatus(t)
	if stats.Verifications < 1 || stats.Halt != "" || len(stats.Depth) == 0 {
		t.Fatalf("queue statistics do not show the pending verification: %+v", stats)
	}
	for index := range kit.WorkerURLs(t) {
		body := string(kit.WorkerCall(t, index, "GET", "/metrics").Body)
		for _, name := range []string{"waf_worker_queue_depth", "waf_worker_pending_adds", "waf_worker_pending_removals", "waf_worker_pending_verifications 1", "waf_worker_oldest_job_age_seconds", "waf_worker_overdue_removals 0", "waf_worker_paused_connectors 0", "waf_worker_halted 0"} {
			if !strings.Contains(body, name) {
				t.Fatalf("worker %d metrics miss %q:\n%s", index+1, name, body)
			}
		}
	}
	kit.SimKnob(t, "cloudflare", "delay", map[string]bool{"release": true})
	kit.WafState(t, action, "confirmed", 30*time.Second)
}

func planned(t *testing.T, bound *kit.Lab) int {
	t.Helper()
	for _, line := range strings.Split(bound.Metrics(), "\n") {
		if value, found := strings.CutPrefix(line, "waf_enforcement_external_actions_planned_total "); found {
			count, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				t.Fatalf("planned counter is not a number: %q", line)
			}
			return count
		}
	}
	t.Fatal("planned external action counter is missing")
	return 0
}

package stage09

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"wafcore/tests/kit"
)

type report struct {
	Report struct {
		Reachable   bool     `json:"reachable"`
		Authorized  bool     `json:"authorized"`
		Granted     []string `json:"granted"`
		Missing     []string `json:"missing"`
		ScopeOK     bool     `json:"scope_ok"`
		ScopeIssues []struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		} `json:"scope_issues"`
		Quota *struct {
			Used  int `json:"used"`
			Limit int `json:"limit"`
		} `json:"quota"`
		Capabilities struct {
			NotifyOnly     bool `json:"notify_only"`
			PublishList    bool `json:"publish_list"`
			ReadMembership bool `json:"read_membership"`
			Block          bool `json:"block"`
			Remove         bool `json:"remove"`
			RouteScope     bool `json:"route_scope"`
			IPv4           bool `json:"ipv4"`
			IPv6           bool `json:"ipv6"`
			Limits         []struct {
				Code string `json:"code"`
			} `json:"limits"`
		} `json:"capabilities"`
		CheckedAt time.Time `json:"checked_at"`
	} `json:"report"`
}

func probe(t *testing.T, id, provider, mode string) (report, string) {
	t.Helper()
	result, code := kit.WafCommand(t, "connector.test", map[string]any{"config": kit.WafConfig(t, id, provider, mode)})
	var out report
	if code == "" {
		if err := json.Unmarshal(result, &out); err != nil {
			t.Fatalf("test report is not valid JSON: %v %s", err, result)
		}
	}
	return out, code
}

func TestCloudflareSetupReportShowsPermissionsQuotaAndScope(t *testing.T) {
	fresh(t, "cloudflare")
	id := connector("cloudflare")
	out, code := probe(t, id, "cloudflare", "live")
	if code != "" || !out.Report.Reachable || !out.Report.Authorized || !out.Report.ScopeOK || len(out.Report.Missing) != 0 || len(out.Report.Granted) == 0 {
		t.Fatalf("healthy connection was not reported as usable: %q %+v", code, out.Report)
	}
	if out.Report.Quota == nil || out.Report.Quota.Limit <= 0 || out.Report.CheckedAt.IsZero() {
		t.Fatalf("quota or check time missing: %+v", out.Report)
	}
	caps := out.Report.Capabilities
	if !caps.Block || !caps.Remove || !caps.ReadMembership || !caps.RouteScope || !caps.IPv4 || !caps.IPv6 || caps.NotifyOnly || len(caps.Limits) == 0 {
		t.Fatalf("capabilities are incomplete: %+v", caps)
	}
	if state := kit.SimState(t, "cloudflare"); state.Writes != 0 || len(state.Members) != 0 {
		t.Fatalf("connection test wrote to the provider: %+v", state)
	}
	kit.SimKnob(t, "cloudflare", "scope", map[string]string{"host": "lab.example.com", "method": "GET", "path": "/"})
	wide, code := probe(t, id, "cloudflare", "live")
	if code != "" || wide.Report.ScopeOK || len(wide.Report.ScopeIssues) == 0 {
		t.Fatalf("a rule that is wider than the route was accepted: %q %+v", code, wide.Report)
	}
	kit.SimKnob(t, "cloudflare", "revoke", nil)
	denied, code := probe(t, id, "cloudflare", "live")
	if code == "" && denied.Report.Authorized {
		t.Fatalf("revoked token was reported as authorised: %+v", denied.Report)
	}
}

func TestCloudflareDelayedBulkWriteIsSerialisedPerAccount(t *testing.T) {
	fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	kit.SimKnob(t, "cloudflare", "delay", map[string]bool{"hold": true})
	first, second := address(), address()
	_, one := kit.WafApply(t, first, 5*time.Minute, id)
	held := kit.WafState(t, single(t, one), "submitted", 20*time.Second)
	if held.VerificationLevel != "accepted" || held.RemoteRef != "" || held.CheckedAt != nil {
		t.Fatalf("an unfinished bulk operation counts as membership: %+v", held)
	}
	_, two := kit.WafApply(t, second, 5*time.Minute, id)
	time.Sleep(3 * time.Second)
	waiting := kit.WafAction1(t, single(t, two))
	if waiting.State != "pending" {
		t.Fatalf("second write started while the first bulk operation was open: %+v", waiting)
	}
	if writes := kit.SimState(t, "cloudflare").Writes; writes != 1 {
		t.Fatalf("%d writes reached the account during an open bulk operation", writes)
	}
	kit.SimKnob(t, "cloudflare", "delay", map[string]bool{"release": true})
	kit.WafState(t, single(t, one), "confirmed", 40*time.Second)
	kit.WafState(t, single(t, two), "confirmed", 40*time.Second)
	members(t, "cloudflare", first, 1)
	members(t, "cloudflare", second, 1)
	if writes := kit.SimState(t, "cloudflare").Writes; writes != 2 {
		t.Fatalf("expected two writes in total, got %d", writes)
	}
}

func TestCloudflareRateLimitWaitsForRetryAfter(t *testing.T) {
	fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	kit.SimKnob(t, "cloudflare", "fail", map[string]int{"status": 429, "retry_after": 5, "count": 1})
	ip := address()
	started := time.Now()
	_, applied := kit.WafApply(t, ip, 5*time.Minute, id)
	action := single(t, applied)
	time.Sleep(2500 * time.Millisecond)
	early := kit.WafAction1(t, action)
	if early.State != "pending" || kit.SimState(t, "cloudflare").Writes != 0 {
		t.Fatalf("the write was retried before Retry-After elapsed: %+v", early)
	}
	done := kit.WafState(t, action, "confirmed", 60*time.Second)
	if waited := time.Since(started); waited < 5*time.Second {
		t.Fatalf("confirmed after %s, before the provider's Retry-After of 5s", waited)
	}
	if done.ErrorCode != "" {
		t.Fatalf("a recovered action still shows an error: %+v", done)
	}
	members(t, "cloudflare", ip, 1)
}

func TestCloudflareCustomerEntryIsNeverOwnedOrDeleted(t *testing.T) {
	fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	ip := address()
	kit.SimKnob(t, "cloudflare", "seed", map[string]string{"address": ip})
	restriction, applied := kit.WafApply(t, ip, 5*time.Minute, id)
	action := single(t, applied)
	done := kit.WafState(t, action, "confirmed", 30*time.Second)
	if done.Owned || !done.Foreign {
		t.Fatalf("customer entry was adopted: %+v", done)
	}
	found := members(t, "cloudflare", ip, 1)
	if found[0].Owner == "ours" {
		t.Fatalf("customer entry was rewritten as ours: %+v", found[0])
	}
	if writes := kit.SimState(t, "cloudflare").Writes; writes != 0 {
		t.Fatalf("a write was sent although the address was already listed: %d", writes)
	}
	if code := kit.WafRevoke(t, restriction, "Operator ended the restriction"); code != "" {
		t.Fatalf("revoke failed: %s", code)
	}
	kit.WafState(t, action, "revoked", 30*time.Second)
	time.Sleep(2 * time.Second)
	members(t, "cloudflare", ip, 1)
	if writes := kit.SimState(t, "cloudflare").Writes; writes != 0 {
		t.Fatalf("the customer entry was deleted: %d writes", writes)
	}
}

func TestCloudflareWiderCustomerRangeIsLeftAlone(t *testing.T) {
	fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	kit.SimKnob(t, "cloudflare", "seed", map[string]string{"cidr": "198.51.100.0/24"})
	restriction, applied := kit.WafApply(t, "198.51.100.77", 5*time.Minute, id)
	action := single(t, applied)
	done := kit.WafAwait(t, action, "a settled state", 30*time.Second, func(a kit.WafAction) bool { return a.State == "confirmed" || a.State == "failed" })
	if done.Owned && len(kit.SimState(t, "cloudflare").Members) != 2 {
		t.Fatalf("ownership claimed without an own entry: %+v", done)
	}
	kit.WafRevoke(t, restriction, "Operator ended the restriction")
	kit.WafAwait(t, action, "an ended state", 30*time.Second, func(a kit.WafAction) bool { return a.State == "revoked" || a.State == "failed" })
	time.Sleep(time.Second)
	kept := false
	for _, member := range kit.SimState(t, "cloudflare").Members {
		if strings.HasPrefix(member.Address, "198.51.100.0") {
			kept = true
		}
	}
	if !kept {
		t.Fatal("the customer's wider range was removed")
	}
}

func TestAwsLostResponseAndLockConflictKeepTheCustomerSet(t *testing.T) {
	fresh(t, "aws_waf")
	id := connect(t, "aws_waf", "live", nil)
	customer := "192.0.2.10"
	kit.SimKnob(t, "aws_waf", "seed", map[string]string{"address": customer})
	kit.SimKnob(t, "aws_waf", "fail", map[string]int{"status": 409, "count": 1})
	first := address()
	_, one := kit.WafApply(t, first, 5*time.Minute, id)
	kit.WafState(t, single(t, one), "confirmed", 40*time.Second)
	members(t, "aws_waf", first, 1)
	members(t, "aws_waf", customer, 1)
	kit.SimKnob(t, "aws_waf", "drop", nil)
	second := address()
	_, two := kit.WafApply(t, second, 5*time.Minute, id)
	done := kit.WafState(t, single(t, two), "confirmed", 40*time.Second)
	if done.VerificationLevel != "membership_checked" {
		t.Fatalf("lost response was not verified by reading the set: %+v", done)
	}
	members(t, "aws_waf", second, 1)
	members(t, "aws_waf", first, 1)
	members(t, "aws_waf", customer, 1)
	if total := len(kit.SimState(t, "aws_waf").Members); total != 3 {
		t.Fatalf("the full-list write changed the set size to %d, want 3", total)
	}
}

func TestAwsRateLimitAndCustomerMember(t *testing.T) {
	fresh(t, "aws_waf")
	id := connect(t, "aws_waf", "live", nil)
	kit.SimKnob(t, "aws_waf", "fail", map[string]int{"status": 429, "count": 1})
	ip := address()
	_, applied := kit.WafApply(t, ip, 5*time.Minute, id)
	kit.WafState(t, single(t, applied), "confirmed", 60*time.Second)
	members(t, "aws_waf", ip, 1)
	listed := "192.0.2.44"
	kit.SimKnob(t, "aws_waf", "seed", map[string]string{"address": listed})
	restriction, again := kit.WafApply(t, listed, 5*time.Minute, id)
	action := single(t, again)
	done := kit.WafState(t, action, "confirmed", 30*time.Second)
	if done.Owned || !done.Foreign {
		t.Fatalf("an address the customer already listed was adopted: %+v", done)
	}
	if code := kit.WafRevoke(t, restriction, "Operator ended the restriction"); code != "" {
		t.Fatalf("revoke failed: %s", code)
	}
	kit.WafState(t, action, "revoked", 30*time.Second)
	time.Sleep(2 * time.Second)
	members(t, "aws_waf", listed, 1)
	members(t, "aws_waf", ip, 1)
}

func TestAwsIPv6NeedsItsOwnSet(t *testing.T) {
	fresh(t, "aws_waf")
	id := connect(t, "aws_waf", "live", nil)
	_, applied := kit.WafApply(t, "2001:db8::25", 5*time.Minute, id)
	action := single(t, applied)
	done := kit.WafAwait(t, action, "a refusal", 30*time.Second, func(a kit.WafAction) bool { return a.State == "failed" })
	if done.ErrorCode == "" || done.Owned {
		t.Fatalf("an IPv6 address was written to an IPv4 set: %+v", done)
	}
	if state := kit.SimState(t, "aws_waf"); state.Writes != 0 {
		t.Fatalf("the set was updated %d times for an unsupported family", state.Writes)
	}
}

func TestSecondReasonKeepsTheMembershipUntilTheLastOneEnds(t *testing.T) {
	fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	ip := address()
	_, first := kit.WafApply(t, ip, 6*time.Second, id)
	old := single(t, first)
	kit.WafState(t, old, "confirmed", 5*time.Second)
	kit.SimKnob(t, "cloudflare", "fail", map[string]int{"status": 503, "count": 200})
	kit.WafAwait(t, old, "the first reason to pass its end time with the entry still listed", 40*time.Second, func(a kit.WafAction) bool { return a.Overdue })
	members(t, "cloudflare", ip, 1)
	restriction, second := kit.WafApply(t, ip, 5*time.Minute, id)
	current := single(t, second)
	if current == old || second.LocalID == first.LocalID {
		t.Fatalf("a new restriction reused the ended one: %+v %+v", first, second)
	}
	kit.SimKnob(t, "cloudflare", "fail", map[string]int{"status": 503, "count": 1})
	done := kit.WafState(t, current, "confirmed", 90*time.Second)
	if !done.Owned || done.VerificationLevel != "membership_checked" {
		t.Fatalf("the second reason is not backed by a verified membership: %+v", done)
	}
	kit.WafAwait(t, old, "the first reason to end", 60*time.Second, func(a kit.WafAction) bool { return a.State == "expired" && !a.Overdue })
	time.Sleep(3 * time.Second)
	members(t, "cloudflare", ip, 1)
	if still := kit.WafAction1(t, current); still.State != "confirmed" || !still.Owned {
		t.Fatalf("ending the first reason removed the membership of the second: %+v", still)
	}
	if code := kit.WafRevoke(t, restriction, "Operator ended the restriction"); code != "" {
		t.Fatalf("revoke failed: %s", code)
	}
	kit.WafState(t, current, "revoked", 30*time.Second)
	settle(t, "cloudflare", ip, 0, 30*time.Second)
}

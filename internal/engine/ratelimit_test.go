package engine

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/policy"
	"wafcore/internal/ratelimit"
	"wafcore/internal/starter"
)

type rateTime struct {
	mu sync.Mutex
	at time.Time
}

func (c *rateTime) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *rateTime) Advance(d time.Duration) {
	c.mu.Lock()
	c.at = c.at.Add(d)
	c.mu.Unlock()
}

type rateSpy struct {
	next ratelimit.Limiter
	mu   sync.Mutex
	keys []string
}

func (s *rateSpy) Take(ctx context.Context, key string, rule ratelimit.Rule, now time.Time) ratelimit.Result {
	s.mu.Lock()
	s.keys = append(s.keys, key)
	s.mu.Unlock()
	return s.next.Take(ctx, key, rule, now)
}

func (s *rateSpy) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.keys...)
}

func rateBundle(t testing.TB, limits map[string]policy.RateLimit) *policy.Bundle {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	left := len(limits)
	for i := range bundle.Routes {
		if limit, ok := limits[bundle.Routes[i].ID]; ok {
			bundle.Routes[i].RateLimit = &limit
			left--
		}
	}
	if left != 0 {
		t.Fatalf("starter policy lacks a route named in %v", limits)
	}
	return bundle
}

func rateCompile(t testing.TB, bundle *policy.Bundle) *Snapshot {
	t.Helper()
	snap, err := Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snap.Close)
	return snap
}

func rateSnapshot(t testing.TB, limits map[string]policy.RateLimit) (*Snapshot, *rateTime, *rateSpy) {
	t.Helper()
	snap := rateCompile(t, rateBundle(t, limits))
	clock := &rateTime{at: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)}
	spy := &rateSpy{next: ratelimit.New(ratelimit.Config{Local: ratelimit.NewMemory(1024)})}
	snap.Limit(spy, clock.Now)
	return snap, clock, spy
}

func rateFrom(address, session string) *Request {
	req := request("GET", "/search", "q=pen")
	req.RemoteAddr, req.Session = address, session
	return req
}

func rateLimitedDecision(d Decision, retry int) bool {
	return d.Mode == ModeEnforce && d.Action == ActionRateLimit && d.WouldAction == ActionRateLimit && d.Origin == OriginQuota &&
		d.ClientStatus == 429 && d.RetryAfterSeconds == retry && d.ReasonCode == ReasonRateLimit && d.RuleID == RuleRateLimit &&
		d.Severity == SeverityLow && d.Field == "" && d.RouteID == "search-v1" && decisionID.MatchString(d.DecisionID)
}

func TestRateLimitAnswersWithRetryAfterUntilTheWindowFreesASlot(t *testing.T) {
	snap, clock, _ := rateSnapshot(t, map[string]policy.RateLimit{"search-v1": {Requests: 2, WindowSeconds: 30, Key: policy.RateKeyAddress}})
	for index := range 2 {
		if d := snap.Decide(rateFrom("192.0.2.25", "")); d.Action != ActionAllow || d.WouldAction != ActionAllow || d.ReasonCode != ReasonOK || d.RetryAfterSeconds != 0 {
			t.Fatalf("request %d inside the limit: %+v", index+1, d)
		}
	}
	over := snap.Decide(rateFrom("192.0.2.25", ""))
	if !rateLimitedDecision(over, 30) {
		t.Fatalf("request over the limit: %+v", over)
	}
	encoded, err := json.Marshal(over)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{`"action":"rate_limit"`, `"would_action":"rate_limit"`, `"origin":"quota"`, `"client_status":429`, `"retry_after_seconds":30`, `"rule_id":"route-rate-limit-v1"`} {
		if !strings.Contains(string(encoded), part) {
			t.Fatalf("decision lacks %s: %s", part, encoded)
		}
	}
	clock.Advance(12*time.Second + 500*time.Millisecond)
	if later := snap.Decide(rateFrom("192.0.2.25", "")); !rateLimitedDecision(later, 18) {
		t.Fatalf("12.5 seconds later: %+v, want 18 seconds to wait", later)
	}
	clock.Advance(17*time.Second + 499*time.Millisecond)
	if edge := snap.Decide(rateFrom("192.0.2.25", "")); !rateLimitedDecision(edge, 1) {
		t.Fatalf("one millisecond before the window ends: %+v", edge)
	}
	clock.Advance(time.Millisecond)
	if fresh := snap.Decide(rateFrom("192.0.2.25", "")); fresh.Action != ActionAllow || fresh.ClientStatus != 0 {
		t.Fatalf("after the window: %+v", fresh)
	}
}

func TestRateLimitInObserveModeOnlyReports(t *testing.T) {
	snap, _, _ := rateSnapshot(t, map[string]policy.RateLimit{"feedback-v1": {Requests: 1, WindowSeconds: 60, Key: policy.RateKeyAddress}})
	good := func() Decision {
		return snap.Decide(post("/feedback", "application/json", `{"rating":5,"comment":"good"}`))
	}
	if first := good(); first.Mode != ModeObserve || first.Action != ActionAllow || first.WouldAction != ActionAllow {
		t.Fatalf("first request: %+v", first)
	}
	second := good()
	if second.Mode != ModeObserve || second.Action != ActionAllow || second.WouldAction != ActionRateLimit || second.Origin != OriginQuota ||
		second.ReasonCode != ReasonRateLimit || second.RuleID != RuleRateLimit || second.ClientStatus != 0 || second.RetryAfterSeconds != 0 {
		t.Fatalf("observed request over the limit: %+v", second)
	}
	encoded, _ := json.Marshal(second)
	if strings.Contains(string(encoded), "client_status") || strings.Contains(string(encoded), "retry_after_seconds") {
		t.Fatalf("an allowed decision carries refusal fields: %s", encoded)
	}
	bad := snap.Decide(post("/feedback", "application/json", `{"rating":9}`))
	if bad.Action != ActionAllow || bad.WouldAction != ActionBlock || bad.Origin != OriginValidation {
		t.Fatalf("observed invalid request over the limit: %+v", bad)
	}
}

func TestOtherRefusalsOutrankTheRateLimitAndStillTakeASlot(t *testing.T) {
	snap, _, spy := rateSnapshot(t, map[string]policy.RateLimit{"search-v1": {Requests: 2, WindowSeconds: 60, Key: policy.RateKeyAddress}})
	invalid := snap.Decide(request("GET", "/search", "q=pen&page=0"))
	if invalid.Action != ActionBlock || invalid.Origin != OriginValidation || invalid.ClientStatus != 400 {
		t.Fatalf("invalid request inside the limit: %+v", invalid)
	}
	attack := snap.Decide(request("GET", "/search", "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"))
	if attack.Action != ActionBlock || attack.Origin != OriginSecurity || attack.ClientStatus != 403 {
		t.Fatalf("attack inside the limit: %+v", attack)
	}
	if over := snap.Decide(request("GET", "/search", "q=pen")); !rateLimitedDecision(over, 60) {
		t.Fatalf("conforming request after two refused ones: %+v", over)
	}
	again := snap.Decide(request("GET", "/search", "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"))
	if again.Action != ActionBlock || again.Origin != OriginSecurity || again.ClientStatus != 403 || again.RetryAfterSeconds != 0 || again.RuleID == RuleRateLimit {
		t.Fatalf("attack over the limit lost its security refusal: %+v", again)
	}
	late := snap.Decide(request("GET", "/search", "q=pen&page=0"))
	if late.Action != ActionBlock || late.Origin != OriginValidation || late.RetryAfterSeconds != 0 {
		t.Fatalf("invalid request over the limit lost its validation refusal: %+v", late)
	}
	if taken := len(spy.seen()); taken != 5 {
		t.Fatalf("%d slots were requested for five requests on the route", taken)
	}
}

func TestRequestsOutsideALimitedRouteTakeNoSlot(t *testing.T) {
	snap, _, spy := rateSnapshot(t, map[string]policy.RateLimit{"search-v1": {Requests: 1, WindowSeconds: 60, Key: policy.RateKeyAddress}})
	if snap.RateLimited() != 2 {
		t.Fatalf("%d routes carry a limit, want 2 (search-v1 added by the test plus limited-v1 from the starter)", snap.RateLimited())
	}
	for _, req := range []*Request{request("GET", "/management", ""), request("DELETE", "/search", "q=pen"), request("GET", "/catalog.json", ""), request("GET", "/search/../search", "q=pen")} {
		for range 3 {
			if d := snap.Decide(req); d.Origin == OriginQuota {
				t.Fatalf("%s %s was rate limited: %+v", req.Method, req.RawPath, d)
			}
		}
	}
	if keys := spy.seen(); len(keys) != 0 {
		t.Fatalf("requests outside the limited route took slots: %v", keys)
	}
}

func TestRateLimitKeys(t *testing.T) {
	byAddress := policy.RateLimit{Requests: 1, WindowSeconds: 60, Key: policy.RateKeyAddress}
	t.Run("addresses are counted apart", func(t *testing.T) {
		snap, _, _ := rateSnapshot(t, map[string]policy.RateLimit{"search-v1": byAddress})
		if !snap.allows(rateFrom("192.0.2.1", "")) || !snap.allows(rateFrom("192.0.2.2", "")) {
			t.Fatal("two addresses shared one slot")
		}
		if snap.allows(rateFrom("192.0.2.1", "")) {
			t.Fatal("the first address got a second slot")
		}
	})
	t.Run("an address written as IPv4 in IPv6 is the same sender", func(t *testing.T) {
		snap, _, _ := rateSnapshot(t, map[string]policy.RateLimit{"search-v1": byAddress})
		if !snap.allows(rateFrom("192.0.2.1", "")) || snap.allows(rateFrom("::ffff:192.0.2.1", "")) {
			t.Fatal("the mapped form of an address got its own slot")
		}
	})
	t.Run("IPv6 senders are counted by their /64 network", func(t *testing.T) {
		snap, _, spy := rateSnapshot(t, map[string]policy.RateLimit{"search-v1": byAddress})
		if !snap.allows(rateFrom("2001:db8:1:2::1", "")) || snap.allows(rateFrom("2001:db8:1:2:ffff::9", "")) {
			t.Fatal("two addresses of one /64 network were counted apart")
		}
		if !snap.allows(rateFrom("2001:db8:1:3::1", "")) {
			t.Fatal("another /64 network shared the slot")
		}
		if keys := spy.seen(); !strings.HasSuffix(keys[0], "|search-v1|a|2001:db8:1:2::/64") {
			t.Fatalf("key of an IPv6 sender: %q", keys[0])
		}
	})
	t.Run("senders without a usable address share one count", func(t *testing.T) {
		snap, _, spy := rateSnapshot(t, map[string]policy.RateLimit{"search-v1": byAddress})
		if !snap.allows(rateFrom("", "")) || snap.allows(rateFrom("not-an-address", "")) {
			t.Fatal("unidentified senders were counted apart")
		}
		if !snap.allows(rateFrom("192.0.2.1", "")) {
			t.Fatal("an identified sender shared the slot of unidentified ones")
		}
		if keys := spy.seen(); !strings.HasSuffix(keys[0], "|search-v1|u|") || keys[0] != keys[1] {
			t.Fatalf("keys of unidentified senders: %q", keys)
		}
	})
	t.Run("the address key ignores the session", func(t *testing.T) {
		snap, _, _ := rateSnapshot(t, map[string]policy.RateLimit{"search-v1": byAddress})
		if !snap.allows(rateFrom("192.0.2.1", strings.Repeat("a", 64))) || snap.allows(rateFrom("192.0.2.1", strings.Repeat("b", 64))) {
			t.Fatal("a new session bought a new slot on an address limit")
		}
	})
	t.Run("the session key counts sessions apart and falls back to the address", func(t *testing.T) {
		snap, _, spy := rateSnapshot(t, map[string]policy.RateLimit{"search-v1": {Requests: 1, WindowSeconds: 60, Key: policy.RateKeySession}})
		first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
		if !snap.allows(rateFrom("192.0.2.1", first)) || !snap.allows(rateFrom("192.0.2.1", second)) {
			t.Fatal("two sessions behind one address shared one slot")
		}
		if snap.allows(rateFrom("198.51.100.7", first)) {
			t.Fatal("a session got a second slot from another address")
		}
		if !snap.allows(rateFrom("192.0.2.1", "")) || snap.allows(rateFrom("192.0.2.1", "")) {
			t.Fatal("requests without a session were not counted by address")
		}
		keys := spy.seen()
		if !strings.HasSuffix(keys[0], "|search-v1|s|"+first) || !strings.HasSuffix(keys[3], "|search-v1|a|192.0.2.1") {
			t.Fatalf("keys: %q", keys)
		}
	})
	t.Run("keys carry the tenant, the environment, the site and the route", func(t *testing.T) {
		snap, _, spy := rateSnapshot(t, map[string]policy.RateLimit{"search-v1": byAddress})
		snap.allows(rateFrom("192.0.2.1", ""))
		scope := snap.Scope()
		if want := ratelimit.Key(ratelimit.Prefix(scope.Tenant, scope.Environment, scope.Site, "search-v1"), "a", "192.0.2.1"); spy.seen()[0] != want {
			t.Fatalf("key %q, want %q", spy.seen()[0], want)
		}
	})
}

func (s *Snapshot) allows(req *Request) bool {
	return s.Decide(req).Action == ActionAllow
}

func TestTwoAgentsAndTwoPolicyVersionsShareOneCount(t *testing.T) {
	limits := map[string]policy.RateLimit{"search-v1": {Requests: 3, WindowSeconds: 60, Key: policy.RateKeyAddress}}
	clock := &rateTime{at: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)}
	store := ratelimit.NewMemory(1024)
	agents := make([]*Snapshot, 2)
	for index := range agents {
		agents[index] = rateCompile(t, rateBundle(t, limits))
		agents[index].Limit(ratelimit.New(ratelimit.Config{Shared: store, Local: ratelimit.NewMemory(64)}), clock.Now)
	}
	allowed := 0
	for index := range 8 {
		if agents[index%2].allows(rateFrom("192.0.2.25", "")) {
			allowed++
		}
	}
	if allowed != 3 {
		t.Fatalf("two agents allowed %d requests, want 3", allowed)
	}
	next := rateBundle(t, limits)
	next.Version = "starter-next"
	published := rateCompile(t, next)
	published.Limit(ratelimit.New(ratelimit.Config{Shared: store, Local: ratelimit.NewMemory(64)}), clock.Now)
	if d := published.Decide(rateFrom("192.0.2.25", "")); d.Action != ActionRateLimit || d.PolicyVersion != "starter-next" {
		t.Fatalf("a new policy version reset the count: %+v", d)
	}
}

func TestSnapshotWithoutALimiterNeverRateLimits(t *testing.T) {
	limits := map[string]policy.RateLimit{"search-v1": {Requests: 1, WindowSeconds: 60, Key: policy.RateKeyAddress}}
	snap := rateCompile(t, rateBundle(t, limits))
	for range 5 {
		if d := snap.Decide(rateFrom("192.0.2.25", "")); d.Action != ActionAllow {
			t.Fatalf("a snapshot without a limiter refused: %+v", d)
		}
	}
	clock := &rateTime{at: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)}
	snap.Limit(ratelimit.New(ratelimit.Config{}), clock.Now)
	if !snap.allows(rateFrom("192.0.2.25", "")) || snap.allows(rateFrom("192.0.2.25", "")) {
		t.Fatal("an attached limiter did not count")
	}
	snap.Limit(nil, nil)
	if !snap.allows(rateFrom("192.0.2.25", "")) {
		t.Fatal("a detached limiter still refused")
	}
	var none *Snapshot
	none.Limit(ratelimit.New(ratelimit.Config{}), nil)
}

func TestDecidingTheSameRequestAgainTakesNoSecondSlot(t *testing.T) {
	snap, _, spy := rateSnapshot(t, map[string]policy.RateLimit{"search-v1": {Requests: 1, WindowSeconds: 60, Key: policy.RateKeyAddress}})
	req := rateFrom("192.0.2.25", "")
	if !snap.allows(req) {
		t.Fatal("first decision was refused")
	}
	held := *req
	if !snap.allows(&held) || !snap.allows(req) {
		t.Fatal("a repeated decision for the same request was rate limited")
	}
	if taken := len(spy.seen()); taken != 1 {
		t.Fatalf("%d slots were requested for one request", taken)
	}
	if snap.allows(rateFrom("192.0.2.25", "")) {
		t.Fatal("the next request was not counted")
	}
}

func TestCompileRejectsARateLimitOutsideItsBounds(t *testing.T) {
	for name, limit := range map[string]policy.RateLimit{
		"no requests":       {Requests: 0, WindowSeconds: 60, Key: policy.RateKeyAddress},
		"too many requests": {Requests: policy.MaxRateRequests + 1, WindowSeconds: 60, Key: policy.RateKeyAddress},
		"no window":         {Requests: 10, WindowSeconds: 0, Key: policy.RateKeyAddress},
		"window over a day": {Requests: 10, WindowSeconds: policy.MaxRateWindow + 1, Key: policy.RateKeyAddress},
		"unknown key":       {Requests: 10, WindowSeconds: 60, Key: "header"},
		"missing key":       {Requests: 10, WindowSeconds: 60},
	} {
		bundle := rateBundle(t, map[string]policy.RateLimit{"search-v1": limit})
		if snap, err := Compile(bundle); err == nil {
			snap.Close()
			t.Errorf("%s: the policy compiled", name)
		} else if !strings.Contains(err.Error(), "search-v1") || !strings.Contains(err.Error(), "rate limit") {
			t.Errorf("%s: error does not name the route and the rate limit: %v", name, err)
		}
	}
	widest := policy.RateLimit{Requests: policy.MaxRateRequests, WindowSeconds: policy.MaxRateWindow, Key: policy.RateKeySession}
	snap := rateCompile(t, rateBundle(t, map[string]policy.RateLimit{"search-v1": widest}))
	clock := &rateTime{at: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)}
	snap.Limit(ratelimit.New(ratelimit.Config{}), clock.Now)
	if !snap.allows(rateFrom("192.0.2.25", "")) {
		t.Fatal("the widest limit refused its first request")
	}
}

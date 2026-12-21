package engine

import (
	"context"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"wafcore/internal/policy"
	"wafcore/internal/ratelimit"
)

const (
	ActionRateLimit = "rate_limit"
	OriginQuota     = "quota"
	ReasonRateLimit = "RATE_LIMITED"
	RuleRateLimit   = "route-rate-limit-v1"

	rateBySession = "s"
	rateByAddress = "a"
	rateByNobody  = "u"
)

type Limiter = ratelimit.Limiter

type rateRule struct {
	rule    ratelimit.Rule
	prefix  string
	session bool
}

type limiting struct {
	limiter ratelimit.Limiter
	now     func() time.Time
}

type rateBinding struct {
	routes int
	bound  atomic.Pointer[limiting]
}

func newRateRule(scope policy.Scope, def policy.Route) *rateRule {
	if def.RateLimit == nil {
		return nil
	}
	return &rateRule{
		rule:    ratelimit.Rule{Limit: def.RateLimit.Requests, Window: time.Duration(def.RateLimit.WindowSeconds) * time.Second},
		prefix:  ratelimit.Prefix(scope.Tenant, scope.Environment, scope.Site, def.ID),
		session: def.RateLimit.Key == policy.RateKeySession,
	}
}

func (s *Snapshot) Limit(limiter Limiter, now func() time.Time) {
	if s == nil {
		return
	}
	if limiter == nil {
		s.limits.bound.Store(nil)
		return
	}
	if now == nil {
		now = time.Now
	}
	s.limits.bound.Store(&limiting{limiter: limiter, now: now})
}

func (s *Snapshot) RateLimited() int {
	return s.limits.routes
}

func rateSubject(address string) (string, string) {
	parsed, err := netip.ParseAddr(address)
	if err != nil {
		return rateByNobody, ""
	}
	parsed = parsed.Unmap().WithZone("")
	if parsed.Is4() {
		return rateByAddress, parsed.String()
	}
	prefix, err := parsed.Prefix(64)
	if err != nil {
		return rateByNobody, ""
	}
	return rateByAddress, prefix.String()
}

func (r *rateRule) key(req *Request) string {
	if r.session && req.Session != "" {
		return ratelimit.Key(r.prefix, rateBySession, req.Session)
	}
	kind, subject := rateSubject(req.RemoteAddr)
	return ratelimit.Key(r.prefix, kind, subject)
}

func (s *Snapshot) Decide(req *Request) Decision {
	d := s.inspect(req)
	if s.limits.routes == 0 || req.counted {
		return d
	}
	r := s.byID[d.RouteID]
	if r == nil || r.limit == nil {
		return d
	}
	bound := s.limits.bound.Load()
	if bound == nil {
		return d
	}
	req.counted = true
	taken := bound.limiter.Take(context.Background(), r.limit.key(req), r.limit.rule, bound.now())
	if taken.Allowed || d.WouldAction != ActionAllow {
		return d
	}
	d.WouldAction = ActionRateLimit
	d.Origin, d.Severity, d.ReasonCode = OriginQuota, SeverityLow, ReasonRateLimit
	d.RuleID, d.Field, d.Family = RuleRateLimit, "", ""
	if d.Mode == ModeObserve {
		return d
	}
	d.Action = ActionRateLimit
	d.ClientStatus = http.StatusTooManyRequests
	d.RetryAfterSeconds = ratelimit.Seconds(taken.RetryAfter)
	d.Upload = nil
	return d
}

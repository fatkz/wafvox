package usagewire

import (
	"errors"
	"regexp"
	"time"
)

const (
	Path          = "/agent/v1/usage"
	MaxBatch      = 60
	MaxRoutes     = 200
	MaxBody       = 1 << 20
	MaxAge        = 72 * time.Hour
	MaxFuture     = 2 * time.Minute
	OtherRoute    = "other"
	LatencyLayout = "latency-v1"
	LatencyCells  = 33
)

type Counts struct {
	Allowed            uint64 `json:"allowed"`
	Observed           uint64 `json:"observed"`
	BlockedValidation  uint64 `json:"blocked_validation"`
	BlockedSecurity    uint64 `json:"blocked_security"`
	BlockedPolicy      uint64 `json:"blocked_policy"`
	BlockedRestriction uint64 `json:"blocked_restriction"`
	Unavailable        uint64 `json:"unavailable"`
	Forwarded          uint64 `json:"forwarded"`
	OriginFailed       uint64 `json:"origin_failed"`
	ResponseHeld       uint64 `json:"response_held"`
	Deferred           uint64 `json:"deferred_forwards"`
}

type Route struct {
	RouteID string `json:"route_id"`
	Counts
}

type Histogram struct {
	Layout string   `json:"layout"`
	Cells  []uint64 `json:"cells"`
	SumNS  uint64   `json:"sum_ns"`
}

type Dropped struct {
	Events  uint64 `json:"events"`
	Samples uint64 `json:"samples"`
}

type Minute struct {
	Epoch         string    `json:"epoch"`
	Seq           uint64    `json:"seq"`
	Minute        time.Time `json:"minute"`
	PolicyVersion string    `json:"policy_version"`
	Totals        Counts    `json:"totals"`
	Decisions     uint64    `json:"decisions"`
	Routes        []Route   `json:"routes"`
	Engine        Histogram `json:"engine"`
	Total         Histogram `json:"total"`
	Upstream      Histogram `json:"upstream"`
	Dropped       Dropped   `json:"dropped"`
}

type Batch struct {
	Minutes []Minute `json:"minutes"`
}

type Gap struct {
	Epoch string `json:"epoch"`
	From  uint64 `json:"from"`
	To    uint64 `json:"to"`
}

type Reply struct {
	Accepted   int   `json:"accepted"`
	Duplicates int   `json:"duplicates"`
	Gaps       []Gap `json:"gaps"`
}

var (
	ErrInvalid = errors.New("usage record is invalid")
	epoch      = regexp.MustCompile(`^ep_[0-9A-HJKMNP-TV-Z]{26}$`)
	routeID    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	version    = regexp.MustCompile(`^[A-Za-z0-9._-]{0,100}$`)
)

func (c Counts) Requests() uint64 {
	return c.Allowed + c.Observed + c.Blocked() + c.Unavailable
}

func (c Counts) Blocked() uint64 {
	return c.BlockedValidation + c.BlockedSecurity + c.BlockedPolicy + c.BlockedRestriction
}

func (c Counts) Add(other Counts) Counts {
	return Counts{
		Allowed: c.Allowed + other.Allowed, Observed: c.Observed + other.Observed,
		BlockedValidation: c.BlockedValidation + other.BlockedValidation, BlockedSecurity: c.BlockedSecurity + other.BlockedSecurity,
		BlockedPolicy: c.BlockedPolicy + other.BlockedPolicy, BlockedRestriction: c.BlockedRestriction + other.BlockedRestriction,
		Unavailable: c.Unavailable + other.Unavailable, Forwarded: c.Forwarded + other.Forwarded,
		OriginFailed: c.OriginFailed + other.OriginFailed, ResponseHeld: c.ResponseHeld + other.ResponseHeld, Deferred: c.Deferred + other.Deferred,
	}
}

func (c Counts) OriginAttempts() uint64 {
	return c.Forwarded + c.Deferred
}

func (c Counts) consistent() bool {
	return c.Forwarded <= c.Allowed+c.Observed && c.OriginFailed <= c.Forwarded && c.ResponseHeld <= c.Forwarded
}

func (h Histogram) Count() uint64 {
	var total uint64
	for _, cell := range h.Cells {
		total += cell
	}
	return total
}

func (h Histogram) valid() bool {
	if len(h.Cells) == 0 {
		return h.Layout == "" && h.SumNS == 0
	}
	return h.Layout == LatencyLayout && len(h.Cells) == LatencyCells
}

func (m Minute) Validate() error {
	if !epoch.MatchString(m.Epoch) || m.Seq == 0 || m.Minute.IsZero() || !m.Minute.Equal(m.Minute.Truncate(time.Minute)) || !version.MatchString(m.PolicyVersion) {
		return ErrInvalid
	}
	if len(m.Routes) > MaxRoutes || !m.Totals.consistent() || !m.Engine.valid() || !m.Total.valid() || !m.Upstream.valid() {
		return ErrInvalid
	}
	if m.Totals.Requests() == 0 && m.Totals.Deferred == 0 && m.Decisions == 0 {
		return ErrInvalid
	}
	var sum Counts
	seen := make(map[string]struct{}, len(m.Routes))
	for _, route := range m.Routes {
		if !routeID.MatchString(route.RouteID) || !route.Counts.consistent() || route.Counts.Requests() == 0 && route.Counts.Deferred == 0 {
			return ErrInvalid
		}
		if _, twice := seen[route.RouteID]; twice {
			return ErrInvalid
		}
		seen[route.RouteID] = struct{}{}
		sum = sum.Add(route.Counts)
	}
	if sum != m.Totals {
		return ErrInvalid
	}
	if total := m.Total.Count(); total != 0 && total != m.Totals.Requests() {
		return ErrInvalid
	}
	if upstream := m.Upstream.Count(); upstream != 0 && upstream != m.Totals.Forwarded {
		return ErrInvalid
	}
	return nil
}

func (m Minute) Fresh(now time.Time) bool {
	return !m.Minute.After(now.Add(MaxFuture)) && !m.Minute.Before(now.Add(-MaxAge))
}

func (b Batch) Validate() error {
	if len(b.Minutes) == 0 || len(b.Minutes) > MaxBatch {
		return ErrInvalid
	}
	type key struct {
		epoch string
		seq   uint64
	}
	seen := make(map[key]struct{}, len(b.Minutes))
	for _, minute := range b.Minutes {
		if err := minute.Validate(); err != nil {
			return err
		}
		k := key{minute.Epoch, minute.Seq}
		if _, twice := seen[k]; twice {
			return ErrInvalid
		}
		seen[k] = struct{}{}
	}
	return nil
}

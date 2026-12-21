package usage

import (
	"net/netip"
	"regexp"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MaxEventBatch = 500

	perMillion      = 1_000_000
	eventTextLimit  = 4096
	eventOverhead   = 512
	eventBodyBudget = 960 << 10
	eventFuture     = 5 * time.Minute
	longestEventAge = 7 * 24 * time.Hour
)

type Event struct {
	RequestID     string    `json:"request_id"`
	DecisionID    string    `json:"decision_id"`
	RouteID       string    `json:"route_id"`
	PolicyVersion string    `json:"policy_version"`
	Mode          string    `json:"mode"`
	Action        string    `json:"action"`
	WouldAction   string    `json:"would_action"`
	Origin        string    `json:"origin"`
	Severity      string    `json:"severity"`
	ReasonCode    string    `json:"reason_code"`
	RuleID        string    `json:"rule_id"`
	Field         string    `json:"field"`
	HTTPStatus    int       `json:"http_status"`
	ClientAddress string    `json:"client_address"`
	SessionRef    string    `json:"session_ref"`
	SubjectRef    string    `json:"subject_ref"`
	At            time.Time `json:"at"`
}

var (
	eventID     = regexp.MustCompile(`^[a-zA-Z0-9_-]{12,80}$`)
	eventRef    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	eventOrigin = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	eventReason = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
)

func plain(value string, least, most int) bool {
	count := utf8.RuneCountInString(value)
	if count < least || count > most {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

func oneOf(value string, allowed ...string) bool {
	for _, item := range allowed {
		if value == item {
			return true
		}
	}
	return false
}

func acceptable(e *Event, now time.Time) bool {
	if !eventID.MatchString(e.RequestID) || !eventID.MatchString(e.DecisionID) || !plain(e.RouteID, 1, 100) || !plain(e.PolicyVersion, 0, 100) {
		return false
	}
	if !oneOf(e.Mode, "observe", "enforce") || !oneOf(e.Action, "allow", "block", "rate_limit") || !oneOf(e.WouldAction, "allow", "block", "rate_limit") {
		return false
	}
	if !eventOrigin.MatchString(e.Origin) || !oneOf(e.Severity, "NONE", "LOW", "MEDIUM", "HIGH") || !eventReason.MatchString(e.ReasonCode) {
		return false
	}
	if !plain(e.RuleID, 0, 200) || !plain(e.Field, 0, 200) || e.HTTPStatus < 100 || e.HTTPStatus > 599 {
		return false
	}
	if e.SessionRef != "" && !eventRef.MatchString(e.SessionRef) || e.SubjectRef != "" && !eventRef.MatchString(e.SubjectRef) {
		return false
	}
	if e.ClientAddress != "" {
		if address, err := netip.ParseAddr(e.ClientAddress); err != nil || address.Zone() != "" {
			return false
		}
	}
	return !e.At.IsZero() && !e.At.After(now.Add(eventFuture))
}

type eventConfig struct {
	capacity int
	maxAge   time.Duration
	allowed  int
	now      func() time.Time
	random   func() uint32
}

type eventCounts struct {
	forgotten uint64
	offered   uint64
	accepted  uint64
	refused   uint64
	expired   uint64
	invalid   uint64
	discarded uint64
}

type slot struct {
	turn  atomic.Uint64
	route *Route
	event Event
}

type tally struct {
	n atomic.Uint64
	_ [120]byte
}

type Events struct {
	slots    []slot
	mask     uint64
	capacity int64
	allowed  uint64
	maxAge   time.Duration
	now      func() time.Time
	random   func() uint32
	orphan   Route
	_        [128]byte
	tail     atomic.Uint64
	_        [120]byte
	head     atomic.Uint64
	_        [120]byte
	refused  [stripes]tally
	expired  atomic.Uint64
	invalid  atomic.Uint64
	lapsed   atomic.Uint64
	cutoff   atomic.Uint64
	disowned atomic.Uint64
	taken    uint64
	spare    Event
	spareAt  uint64
	spared   bool
}

func newEvents(cfg eventConfig) *Events {
	capacity := 2
	for capacity < cfg.capacity {
		capacity *= 2
	}
	q := &Events{
		slots: make([]slot, capacity), mask: uint64(capacity - 1), capacity: int64(capacity),
		allowed: uint64(cfg.allowed), maxAge: cfg.maxAge, now: cfg.now, random: cfg.random,
	}
	for i := range q.slots {
		q.slots[i].turn.Store(uint64(i))
	}
	return q
}

func (q *Events) Wants(o Observation) bool {
	switch o.Class {
	case Observed, BlockedValidation, BlockedSecurity, BlockedPolicy, BlockedRestriction, RateLimited:
		return true
	case Allowed:
	default:
		return false
	}
	if o.OriginFailed || o.ResponseHeld {
		return true
	}
	if q.allowed == 0 {
		return false
	}
	return q.allowed >= perMillion || uint64(q.random())*perMillion>>32 < q.allowed
}

func (e *Event) text() int {
	return len(e.RequestID) + len(e.DecisionID) + len(e.RouteID) + len(e.PolicyVersion) + len(e.Mode) + len(e.Action) + len(e.WouldAction) +
		len(e.Origin) + len(e.Severity) + len(e.ReasonCode) + len(e.RuleID) + len(e.Field) + len(e.ClientAddress) + len(e.SessionRef) + len(e.SubjectRef)
}

func (q *Events) Offer(r *Route, e *Event) bool {
	if r == nil {
		r = &q.orphan
	}
	position := q.tail.Load()
	free := q.capacity - int64(position-q.head.Load())
	if r.queued.Load() >= free || e.text() > eventTextLimit {
		q.refused[r.stripe%stripes].n.Add(1)
		return false
	}
	if r.queued.Add(1) > free {
		r.queued.Add(-1)
		q.refused[r.stripe%stripes].n.Add(1)
		return false
	}
	for {
		s := &q.slots[position&q.mask]
		switch ahead := int64(s.turn.Load() - position); {
		case ahead == 0:
			if q.tail.CompareAndSwap(position, position+1) {
				s.route, s.event = r, *e
				s.turn.Store(position + 1)
				return true
			}
			position = q.tail.Load()
		case ahead < 0:
			r.queued.Add(-1)
			q.refused[r.stripe%stripes].n.Add(1)
			return false
		default:
			position = q.tail.Load()
		}
	}
}

func (q *Events) pop(into *Event) bool {
	position := q.head.Load()
	s := &q.slots[position&q.mask]
	if int64(s.turn.Load()-(position+1)) < 0 {
		return false
	}
	*into = s.event
	r := s.route
	s.route, s.event = nil, Event{}
	s.turn.Store(position + q.mask + 1)
	q.head.Store(position + 1)
	r.queued.Add(-1)
	return true
}

func (q *Events) take(dst []Event, limit int) []Event {
	now := q.now()
	used := 0
	q.taken = q.cutoff.Load()
	var e Event
	for len(dst) < limit {
		position := q.spareAt
		if q.spared {
			e, q.spare, q.spared = q.spare, Event{}, false
		} else {
			position = q.head.Load()
			if !q.pop(&e) {
				break
			}
		}
		if position < q.taken {
			q.disowned.Add(1)
			continue
		}
		if !acceptable(&e, now) {
			q.invalid.Add(1)
			continue
		}
		if now.Sub(e.At) > q.maxAge {
			q.expired.Add(1)
			continue
		}
		cost := 6*e.text() + eventOverhead
		if len(dst) > 0 && used+cost > eventBodyBudget {
			q.spare, q.spareAt, q.spared = e, position, true
			break
		}
		dst = append(dst, e)
		used += cost
	}
	return dst
}

func (q *Events) forget() {
	q.cutoff.Store(q.tail.Load())
}

func (q *Events) fresh(batch []Event) []Event {
	if q.cutoff.Load() != q.taken {
		q.disowned.Add(uint64(len(batch)))
		clear(batch)
		return batch[:0]
	}
	now := q.now()
	kept := batch[:0]
	for _, e := range batch {
		if now.Sub(e.At) > q.maxAge {
			q.expired.Add(1)
			continue
		}
		kept = append(kept, e)
	}
	clear(batch[len(kept):])
	return kept
}

func (q *Events) discard(batch []Event) {
	q.lapsed.Add(uint64(len(batch)))
	clear(batch)
}

func (q *Events) Depth() int {
	depth := int64(q.tail.Load() - q.head.Load())
	if depth < 0 {
		return 0
	}
	return int(depth)
}

func (q *Events) Capacity() int {
	return int(q.capacity)
}

func (q *Events) counts() eventCounts {
	c := eventCounts{accepted: q.tail.Load(), expired: q.expired.Load(), invalid: q.invalid.Load(), discarded: q.lapsed.Load(), forgotten: q.disowned.Load()}
	for i := range q.refused {
		c.refused += q.refused[i].n.Load()
	}
	c.offered = c.accepted + c.refused
	return c
}

func (q *Events) lost() uint64 {
	c := q.counts()
	return c.refused + c.expired + c.invalid + c.discarded
}

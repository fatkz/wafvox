package usage

import (
	"maps"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wafcore/internal/telemetry"
	"wafcore/internal/usagewire"
)

type Class uint8

const (
	Allowed Class = iota
	Observed
	BlockedValidation
	BlockedSecurity
	BlockedPolicy
	BlockedRestriction
	Unavailable
	RateLimited
	classes
)

const MaxKnownRoutes = 4096

const (
	flagForwarded = 1 << iota
	flagFailed
	flagHeld
	flagSets
)

const (
	stateNone = iota
	stateForwarded
	stateFailed
	stateHeld
	stateFailedHeld
	states
)

const (
	cellAllowed     = 0
	cellObserved    = cellAllowed + states
	cellBlocked     = cellObserved + states
	cellUnavailable = cellBlocked + 4
	cellDeferred    = cellUnavailable + 1
	routeCells      = cellDeferred + 1
)

const stripes = 8

var (
	cellOf   = cellTable()
	forwards = forwardTable()
	bounds   = latencyBounds()
)

func cellTable() [classes][flagSets]uint8 {
	state := [flagSets]uint8{stateNone, stateForwarded, stateFailed, stateFailed, stateHeld, stateHeld, stateFailedHeld, stateFailedHeld}
	var table [classes][flagSets]uint8
	for flags := range flagSets {
		table[Allowed][flags] = cellAllowed + state[flags]
		table[Observed][flags] = cellObserved + state[flags]
		table[BlockedValidation][flags] = cellBlocked
		table[BlockedSecurity][flags] = cellBlocked + 1
		table[BlockedPolicy][flags] = cellBlocked + 2
		table[BlockedRestriction][flags] = cellBlocked + 3
		table[Unavailable][flags] = cellUnavailable
		table[RateLimited][flags] = cellBlocked + 2
	}
	return table
}

func forwardTable() [routeCells]bool {
	var table [routeCells]bool
	for cell := range cellBlocked {
		table[cell] = cell%states != stateNone
	}
	return table
}

func latencyBounds() [usagewire.LatencyCells - 1]int64 {
	var out [usagewire.LatencyCells - 1]int64
	if len(telemetry.LatencyBounds) != len(out) {
		panic("usage: the shared latency layout does not have the cells the wire contract names")
	}
	for i, bound := range telemetry.LatencyBounds {
		out[i] = int64(bound * float64(time.Second))
	}
	return out
}

func bucket(ns int64) int {
	low, high := 0, len(bounds)
	for low < high {
		mid := int(uint(low+high) >> 1)
		if ns <= bounds[mid] {
			high = mid
		} else {
			low = mid + 1
		}
	}
	return low
}

type lane struct {
	inflight atomic.Int64
	cells    [routeCells]atomic.Uint64
}

type Route struct {
	id     string
	stripe uint32
	queued atomic.Int64
	lanes  [2]lane
	_      [80]byte
}

func (r *Route) ID() string {
	if r == nil {
		return ""
	}
	return r.id
}

type Table struct {
	version string
	routes  map[string]*Route
}

func (t *Table) Route(id string) *Route {
	if t == nil {
		return nil
	}
	return t.routes[id]
}

func (t *Table) Version() string {
	if t == nil {
		return ""
	}
	return t.version
}

type Observation struct {
	Route        *Route
	Class        Class
	Forwarded    bool
	OriginFailed bool
	ResponseHeld bool
	Engine       time.Duration
	Total        time.Duration
	Upstream     time.Duration
}

type histogram struct {
	cells [usagewire.LatencyCells]atomic.Uint64
	sum   atomic.Uint64
}

func (h *histogram) add(d time.Duration) {
	ns := int64(d)
	if ns < 0 {
		ns = 0
	}
	h.cells[bucket(ns)].Add(1)
	h.sum.Add(uint64(ns))
}

type shard struct {
	total    histogram
	engine   histogram
	upstream histogram
	_        [80]byte
}

type window struct {
	shards    [stripes]shard
	decisions atomic.Uint64
	_         [120]byte
}

type Meter struct {
	turn    atomic.Uint64
	table   atomic.Pointer[Table]
	other   *Route
	_       [104]byte
	windows [2]window

	sealing sync.Mutex
	mu      sync.Mutex
	routes  []*Route
	known   map[string]*Route
}

func NewMeter() *Meter {
	other := &Route{id: usagewire.OtherRoute}
	m := &Meter{other: other, routes: []*Route{other}, known: map[string]*Route{other.id: other}}
	m.table.Store(&Table{routes: maps.Clone(m.known)})
	return m
}

func validRoute(id string) bool {
	if len(id) == 0 || len(id) > 100 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case i > 0 && (c == '.' || c == '_' || c == '-'):
		default:
			return false
		}
	}
	return true
}

func validVersion(version string) bool {
	if len(version) > 100 {
		return false
	}
	for i := 0; i < len(version); i++ {
		c := version[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func (m *Meter) Bind(version string, routeIDs []string) *Table {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range routeIDs {
		if _, seen := m.known[id]; seen || len(m.routes) > MaxKnownRoutes || !validRoute(id) {
			continue
		}
		r := &Route{id: strings.Clone(id), stripe: uint32(len(m.routes)) % stripes}
		m.known[r.id] = r
		m.routes = append(m.routes, r)
	}
	table := &Table{version: version, routes: maps.Clone(m.known)}
	m.table.Store(table)
	return table
}

func (m *Meter) Table() *Table {
	return m.table.Load()
}

func (m *Meter) enter(r *Route) uint64 {
	for {
		turn := m.turn.Load()
		side := turn & 1
		r.lanes[side].inflight.Add(1)
		if m.turn.Load() == turn {
			return side
		}
		r.lanes[side].inflight.Add(-1)
	}
}

func (m *Meter) Observe(o Observation) {
	if o.Class >= classes {
		return
	}
	r := o.Route
	if r == nil {
		r = m.other
	}
	flags := 0
	if o.Forwarded {
		flags |= flagForwarded
	}
	if o.OriginFailed {
		flags |= flagFailed
	}
	if o.ResponseHeld {
		flags |= flagHeld
	}
	cell := cellOf[o.Class][flags]
	side := m.enter(r)
	counted := &r.lanes[side]
	counted.cells[cell].Add(1)
	timed := &m.windows[side].shards[r.stripe%stripes]
	timed.total.add(o.Total)
	if o.Engine > 0 {
		timed.engine.add(o.Engine)
	}
	if forwards[cell] {
		timed.upstream.add(o.Upstream)
	}
	counted.inflight.Add(-1)
}

func (m *Meter) Deferred(routeID string) {
	r := m.table.Load().Route(routeID)
	if r == nil {
		r = m.other
	}
	side := m.enter(r)
	r.lanes[side].cells[cellDeferred].Add(1)
	r.lanes[side].inflight.Add(-1)
}

func (m *Meter) Decision() {
	side := m.enter(m.other)
	m.windows[side].decisions.Add(1)
	m.other.lanes[side].inflight.Add(-1)
}

func (l *lane) drain() (usagewire.Counts, bool) {
	var cells [routeCells]uint64
	busy := false
	for i := range l.cells {
		if l.cells[i].Load() != 0 {
			cells[i] = l.cells[i].Swap(0)
			busy = true
		}
	}
	if !busy {
		return usagewire.Counts{}, false
	}
	c := usagewire.Counts{
		BlockedValidation: cells[cellBlocked], BlockedSecurity: cells[cellBlocked+1], BlockedPolicy: cells[cellBlocked+2],
		BlockedRestriction: cells[cellBlocked+3], Unavailable: cells[cellUnavailable], Deferred: cells[cellDeferred],
	}
	for state := range states {
		passed := cells[cellAllowed+state] + cells[cellObserved+state]
		c.Allowed += cells[cellAllowed+state]
		c.Observed += cells[cellObserved+state]
		if state != stateNone {
			c.Forwarded += passed
		}
		if state == stateFailed || state == stateFailedHeld {
			c.OriginFailed += passed
		}
		if state == stateHeld || state == stateFailedHeld {
			c.ResponseHeld += passed
		}
	}
	return c, true
}

func (w *window) collect(pick func(*shard) *histogram) usagewire.Histogram {
	out := usagewire.Histogram{Layout: usagewire.LatencyLayout, Cells: make([]uint64, usagewire.LatencyCells)}
	var count uint64
	for i := range w.shards {
		h := pick(&w.shards[i])
		for cell := range h.cells {
			if h.cells[cell].Load() != 0 {
				n := h.cells[cell].Swap(0)
				out.Cells[cell] += n
				count += n
			}
		}
		out.SumNS += h.sum.Swap(0)
	}
	if count == 0 {
		return usagewire.Histogram{}
	}
	return out
}

func fold(routes []usagewire.Route) []usagewire.Route {
	if len(routes) > usagewire.MaxRoutes {
		var rest usagewire.Counts
		named := routes[:0]
		for _, route := range routes {
			if route.RouteID == usagewire.OtherRoute {
				rest = route.Counts
				continue
			}
			named = append(named, route)
		}
		sort.Slice(named, func(i, j int) bool {
			a, b := named[i].Requests()+named[i].Deferred, named[j].Requests()+named[j].Deferred
			if a != b {
				return a > b
			}
			return named[i].RouteID < named[j].RouteID
		})
		for _, route := range named[usagewire.MaxRoutes-1:] {
			rest = rest.Add(route.Counts)
		}
		routes = append(named[:usagewire.MaxRoutes-1], usagewire.Route{RouteID: usagewire.OtherRoute, Counts: rest})
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].RouteID < routes[j].RouteID })
	return routes
}

func (m *Meter) Seal(minute time.Time) (usagewire.Minute, bool) {
	m.sealing.Lock()
	defer m.sealing.Unlock()
	side := (m.turn.Add(1) - 1) & 1
	m.mu.Lock()
	routes := m.routes
	m.mu.Unlock()
	for _, r := range routes {
		for spins := 0; r.lanes[side].inflight.Load() != 0; spins++ {
			switch {
			case spins < 64:
				runtime.Gosched()
			case spins < 1024:
				time.Sleep(20 * time.Microsecond)
			default:
				time.Sleep(time.Millisecond)
			}
		}
	}
	out := usagewire.Minute{Minute: minute.UTC().Truncate(time.Minute)}
	for _, r := range routes {
		c, busy := r.lanes[side].drain()
		if !busy {
			continue
		}
		out.Routes = append(out.Routes, usagewire.Route{RouteID: r.id, Counts: c})
		out.Totals = out.Totals.Add(c)
	}
	closed := &m.windows[side]
	out.Decisions = closed.decisions.Swap(0)
	out.Total = closed.collect(func(s *shard) *histogram { return &s.total })
	out.Engine = closed.collect(func(s *shard) *histogram { return &s.engine })
	out.Upstream = closed.collect(func(s *shard) *histogram { return &s.upstream })
	if out.Totals.Requests() == 0 && out.Totals.Deferred == 0 && out.Decisions == 0 {
		return usagewire.Minute{}, false
	}
	out.Routes = fold(out.Routes)
	if version := m.table.Load().Version(); validVersion(version) {
		out.PolicyVersion = version
	}
	return out, true
}

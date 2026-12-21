package usage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"wafcore/internal/usagewire"
)

const (
	DefaultSpoolBytes = 32 << 20
	MinSpoolBytes     = 4 << 20
	MaxSpoolBytes     = 256 << 20
	DefaultEventQueue = 4096
	MaxEventQueue     = 1 << 16
	DefaultEventAge   = 10 * time.Minute

	defaultInterval      = 5 * time.Second
	defaultMaxPause      = 5 * time.Minute
	defaultEventInterval = 2 * time.Second
	defaultIdle          = 30 * time.Second
	defaultParked        = time.Hour
	longestHold          = 15 * time.Minute
	backlogLimit         = 60
)

var ErrRejected = errors.New("batch was refused by the control plane")

type Busy struct {
	RetryAfter time.Duration
}

func (Busy) Error() string {
	return "control plane asked to retry later"
}

type Config struct {
	Dir               string
	Send              func(ctx context.Context, batch usagewire.Batch) (usagewire.Reply, error)
	SendEvents        func(ctx context.Context, batch []Event) error
	Now               func() time.Time
	Random            func() uint32
	Log               io.Writer
	Identity          func() string
	DroppedSamples    func() uint64
	SpoolBytes        int64
	Interval          time.Duration
	MaxPause          time.Duration
	EventQueue        int
	EventInterval     time.Duration
	EventAge          time.Duration
	AllowedPerMillion int
}

type Stats struct {
	Epoch             string `json:"epoch"`
	Sealed            uint64 `json:"sealed"`
	Spooled           uint64 `json:"spooled"`
	Pending           int    `json:"pending"`
	Retained          int    `json:"retained"`
	SpoolBytes        int64  `json:"spool_bytes"`
	Sent              uint64 `json:"sent"`
	Duplicates        uint64 `json:"duplicates"`
	Resent            uint64 `json:"resent"`
	GapsUnfilled      uint64 `json:"gaps_unfilled"`
	Parked            uint64 `json:"parked"`
	DroppedMinutes    uint64 `json:"dropped_minutes"`
	DroppedSpoolBytes uint64 `json:"dropped_spool_bytes"`
	Damaged           uint64 `json:"damaged"`
	UncleanStarts     uint64 `json:"unclean_starts"`
	IdentityChanges   uint64 `json:"identity_changes"`
	ForgottenMinutes  uint64 `json:"forgotten_minutes"`
	EventsForgotten   uint64 `json:"events_forgotten"`
	WriteFailures     uint64 `json:"write_failures"`
	SendFailures      uint64 `json:"send_failures"`
	EventQueueDepth   int    `json:"event_queue_depth"`
	EventsOffered     uint64 `json:"events_offered"`
	EventsAccepted    uint64 `json:"events_accepted"`
	EventsDropped     uint64 `json:"events_dropped"`
	EventsSent        uint64 `json:"events_sent"`
	EventsExpired     uint64 `json:"events_expired"`
	EventsInvalid     uint64 `json:"events_invalid"`
	EventsDiscarded   uint64 `json:"events_discarded"`
	EventSendFailures uint64 `json:"event_send_failures"`
}

type Collector struct {
	Meter  *Meter
	Events *Events

	send          func(ctx context.Context, batch usagewire.Batch) (usagewire.Reply, error)
	sendEvents    func(ctx context.Context, batch []Event) error
	now           func() time.Time
	random        func() uint32
	samples       func() uint64
	identity      func() string
	interval      time.Duration
	maxPause      time.Duration
	eventInterval time.Duration
	tick          time.Duration
	idle          time.Duration
	parked        time.Duration
	spool         *spool
	wake          chan struct{}
	running       atomic.Bool
	closed        atomic.Bool

	cutMu           sync.Mutex
	window          time.Time
	backlog         []usagewire.Minute
	lostReported    uint64
	samplesReported uint64

	sendMu   sync.Mutex
	limit    int
	failures int
	gapMark  uint64
	epoch    string
	paused   bool

	eventMu sync.Mutex
	batch   []Event
	carried []Event

	logMu sync.Mutex
	log   io.Writer

	sealed        atomic.Uint64
	spooled       atomic.Uint64
	sent          atomic.Uint64
	duplicates    atomic.Uint64
	resent        atomic.Uint64
	unfilled      atomic.Uint64
	setAside      atomic.Uint64
	changes       atomic.Uint64
	forgotten     atomic.Uint64
	lostMinutes   atomic.Uint64
	writeFailures atomic.Uint64
	sendFailures  atomic.Uint64
	eventsSent    atomic.Uint64
	eventFailures atomic.Uint64
}

func New(cfg Config) (*Collector, error) {
	if cfg.Dir == "" {
		return nil, errors.New("usage needs a spool directory")
	}
	if cfg.Send == nil || cfg.SendEvents == nil {
		return nil, errors.New("usage needs a sender for minutes and a sender for events")
	}
	if cfg.Interval == 0 {
		cfg.Interval = defaultInterval
	}
	if cfg.MaxPause == 0 {
		cfg.MaxPause = max(defaultMaxPause, cfg.Interval)
	}
	if cfg.EventInterval == 0 {
		cfg.EventInterval = defaultEventInterval
	}
	if cfg.Interval < 0 || cfg.EventInterval < 0 || cfg.MaxPause < cfg.Interval {
		return nil, errors.New("usage intervals are invalid")
	}
	if cfg.SpoolBytes == 0 {
		cfg.SpoolBytes = DefaultSpoolBytes
	}
	if cfg.SpoolBytes < MinSpoolBytes || cfg.SpoolBytes > MaxSpoolBytes {
		return nil, fmt.Errorf("usage spool size must be between %d and %d bytes", MinSpoolBytes, MaxSpoolBytes)
	}
	if cfg.EventQueue == 0 {
		cfg.EventQueue = DefaultEventQueue
	}
	if cfg.EventQueue < 0 || cfg.EventQueue > MaxEventQueue {
		return nil, fmt.Errorf("event queue must hold between 1 and %d events", MaxEventQueue)
	}
	if cfg.EventAge == 0 {
		cfg.EventAge = DefaultEventAge
	}
	if cfg.EventAge < 0 || cfg.EventAge > longestEventAge {
		return nil, errors.New("event age limit must not exceed seven days")
	}
	if cfg.AllowedPerMillion < 0 || cfg.AllowedPerMillion > perMillion {
		return nil, errors.New("share of allowed requests must be between 0 and 1000000")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Random == nil {
		cfg.Random = rand.Uint32
	}
	held, err := openSpool(spoolConfig{dir: cfg.Dir, maxBytes: cfg.SpoolBytes, segmentBytes: cfg.SpoolBytes / 16, maxAge: usagewire.MaxAge, now: cfg.Now, guard: true})
	if err != nil {
		return nil, errors.New("usage spool could not be opened")
	}
	c := &Collector{
		Meter:  NewMeter(),
		Events: newEvents(eventConfig{capacity: cfg.EventQueue, maxAge: cfg.EventAge, allowed: cfg.AllowedPerMillion, now: cfg.Now, random: cfg.Random}),
		send:   cfg.Send, sendEvents: cfg.SendEvents, now: cfg.Now, random: cfg.Random, samples: cfg.DroppedSamples, identity: cfg.Identity,
		interval: cfg.Interval, maxPause: cfg.MaxPause, eventInterval: cfg.EventInterval,
		tick: time.Second, idle: defaultIdle, parked: defaultParked,
		spool: held, wake: make(chan struct{}, 1), log: cfg.Log,
		window: cfg.Now().UTC().Truncate(time.Minute), limit: usagewire.MaxBatch,
		batch: make([]Event, 0, MaxEventBatch),
	}
	if c.samples != nil {
		c.samplesReported = c.samples()
	}
	status := held.status()
	c.logf("usage: spool opened, pending=%d retained=%d bytes=%d damaged=%d", status.pending, status.retained, status.bytes, status.damaged)
	if status.unclean {
		c.logf("usage: previous run did not stop cleanly, burned=1 unclean_starts=%d", status.uncleanStarts)
	}
	return c, nil
}

type identityKey struct{}

func IdentityFrom(ctx context.Context) string {
	id, _ := ctx.Value(identityKey{}).(string)
	return id
}

func (c *Collector) as(ctx context.Context, id string) context.Context {
	if c.identity == nil {
		return ctx
	}
	return context.WithValue(ctx, identityKey{}, id)
}

func (c *Collector) rebind() (string, bool) {
	if c.identity == nil {
		return "", true
	}
	id := c.identity()
	if id == "" {
		return "", false
	}
	switched, pending, err := c.spool.bind(id)
	if switched {
		forgotten := pending + len(c.backlog)
		c.backlog = nil
		if _, open := c.Meter.Seal(c.window); open {
			forgotten++
		}
		c.Events.forget()
		c.lostReported = c.Events.lost()
		if c.samples != nil {
			c.samplesReported = c.samples()
		}
		c.changes.Add(1)
		c.forgotten.Add(uint64(forgotten))
		c.logf("usage: agent identity changed, forgotten_minutes=%d", forgotten)
	}
	if err != nil {
		c.writeFailures.Add(1)
		c.logf("usage: identity could not be recorded, backlog=%d", len(c.backlog))
	}
	return id, switched || err == nil
}

func (c *Collector) check() (string, bool) {
	c.cutMu.Lock()
	defer c.cutMu.Unlock()
	return c.rebind()
}

func (c *Collector) Rebind() {
	c.check()
}

func pause(base, longest time.Duration, failures int, random uint32) time.Duration {
	wait := base
	for i := 1; i < failures && wait < longest; i++ {
		wait *= 2
	}
	if wait > longest {
		wait = longest
	}
	half := wait / 2
	high, low := bits.Mul64(uint64(wait-half), uint64(random))
	jitter, _ := bits.Div64(high, low, math.MaxUint32)
	return half + time.Duration(jitter)
}

func class(err error) string {
	var busy Busy
	switch {
	case errors.Is(err, ErrRejected):
		return "rejected"
	case errors.As(err, &busy):
		return "busy"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	return "unavailable"
}

func rest(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (c *Collector) logf(format string, args ...any) {
	if c.log == nil {
		return
	}
	c.logMu.Lock()
	defer c.logMu.Unlock()
	fmt.Fprintf(c.log, format+"\n", args...)
}

func (c *Collector) retry(floor time.Duration) time.Duration {
	c.failures++
	wait := pause(c.interval, c.maxPause, c.failures, c.random())
	if floor > longestHold {
		floor = longestHold
	}
	if floor > wait {
		wait = floor
	}
	return wait
}

func (c *Collector) store() int {
	stored := 0
	for len(c.backlog) > 0 {
		_, err := c.spool.add(c.backlog[0])
		if errors.Is(err, errRecord) {
			c.lostMinutes.Add(1)
			c.backlog = c.backlog[1:]
			c.logf("usage: minute refused by the spool, lost=1")
			continue
		}
		if err != nil {
			c.writeFailures.Add(1)
			c.logf("usage: spool write failed, backlog=%d", len(c.backlog))
			break
		}
		c.spooled.Add(1)
		c.backlog = c.backlog[1:]
		stored++
	}
	if over := len(c.backlog) - backlogLimit; over > 0 {
		c.lostMinutes.Add(uint64(over))
		c.backlog = append(c.backlog[:0], c.backlog[over:]...)
		c.logf("usage: minutes dropped before reaching the spool, lost=%d", over)
	}
	return stored
}

func (c *Collector) roll(force bool) time.Duration {
	c.cutMu.Lock()
	now := c.now().UTC()
	current := now.Truncate(time.Minute)
	stored := 0
	if force || !current.Equal(c.window) {
		c.rebind()
		if minute, ok := c.Meter.Seal(c.window); ok {
			if lost := c.Events.lost(); lost > c.lostReported {
				minute.Dropped.Events = lost - c.lostReported
				c.lostReported = lost
				c.logf("usage: events dropped, events=%d", minute.Dropped.Events)
			}
			if c.samples != nil {
				dropped := c.samples()
				if dropped > c.samplesReported {
					minute.Dropped.Samples = dropped - c.samplesReported
				}
				c.samplesReported = dropped
			}
			c.sealed.Add(1)
			c.backlog = append(c.backlog, minute)
		}
		c.window = current
		stored = c.store()
	}
	until := c.window.Add(time.Minute).Sub(now)
	c.cutMu.Unlock()
	if stored > 0 {
		select {
		case c.wake <- struct{}{}:
		default:
		}
	}
	return until
}

func (c *Collector) ready() (string, string, bool) {
	c.cutMu.Lock()
	defer c.cutMu.Unlock()
	id, ok := c.rebind()
	if len(c.backlog) > 0 {
		c.store()
	}
	return id, c.spool.current(), ok
}

func (c *Collector) answered(batch []usagewire.Minute, reply usagewire.Reply, err error) (time.Duration, bool) {
	c.cutMu.Lock()
	defer c.cutMu.Unlock()
	if c.spool.current() != batch[0].Epoch {
		return 0, false
	}
	if err != nil {
		return c.refused(batch, err), true
	}
	return c.settle(batch, reply), true
}

func (c *Collector) settle(batch []usagewire.Minute, reply usagewire.Reply) time.Duration {
	epoch := batch[0].Epoch
	missed := func(seq uint64) bool {
		for _, gap := range reply.Gaps {
			if gap.Epoch == epoch && gap.From <= seq && seq <= gap.To {
				return true
			}
		}
		return false
	}
	accepted := make([]uint64, 0, len(batch))
	held := 0
	for _, minute := range batch {
		if missed(minute.Seq) {
			held++
			continue
		}
		accepted = append(accepted, minute.Seq)
	}
	if reply.Accepted < 0 || reply.Duplicates < 0 || reply.Accepted+reply.Duplicates+held < len(batch) {
		c.sendFailures.Add(1)
		wait := c.retry(0)
		c.logf("usage: send failed, class=incomplete minutes=%d retry_in=%s", len(batch), wait.Round(time.Millisecond))
		return wait
	}
	done := c.spool.settle(accepted)
	fresh := min(reply.Accepted, done)
	c.sent.Add(uint64(fresh))
	c.duplicates.Add(uint64(done - fresh))
	if done == len(batch) && c.limit < usagewire.MaxBatch {
		c.limit = min(c.limit*2, usagewire.MaxBatch)
	}
	ranges, again, last := 0, held, c.spool.issued()
	var gone uint64
	for _, gap := range reply.Gaps {
		if gap.Epoch != epoch || gap.From == 0 || gap.From > gap.To {
			continue
		}
		ranges++
		from, to := gap.From, min(gap.To, last)
		if from > to {
			continue
		}
		again += c.spool.reopen(from, to)
		if from <= c.gapMark {
			from = c.gapMark + 1
		}
		if from <= to {
			gone += to - from + 1 - uint64(c.spool.held(from, to))
			c.gapMark = to
		}
	}
	if ranges > 0 {
		c.resent.Add(uint64(again))
		c.unfilled.Add(gone)
		c.logf("usage: gap reported, ranges=%d queued=%d unavailable=%d", ranges, again, gone)
	}
	if held > 0 {
		c.sendFailures.Add(1)
		wait := c.retry(0)
		c.logf("usage: send failed, class=gap minutes=%d retry_in=%s", held, wait.Round(time.Millisecond))
		return wait
	}
	c.failures = 0
	return 0
}

func (c *Collector) refused(batch []usagewire.Minute, err error) time.Duration {
	c.sendFailures.Add(1)
	var wait time.Duration
	var busy Busy
	switch {
	case errors.Is(err, ErrRejected):
		c.failures, wait = 0, c.interval
		if len(batch) == 1 {
			c.spool.park(batch[0].Seq, c.now().Add(c.parked))
			c.setAside.Add(1)
		} else {
			c.limit = len(batch) / 2
		}
	case errors.As(err, &busy):
		wait = c.retry(busy.RetryAfter)
	default:
		wait = c.retry(0)
	}
	c.logf("usage: send failed, class=%s minutes=%d retry_in=%s", class(err), len(batch), wait.Round(time.Millisecond))
	return wait
}

func (c *Collector) deliver(ctx context.Context) time.Duration {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	for ctx.Err() == nil {
		id, epoch, ok := c.ready()
		if !ok {
			if !c.paused {
				c.paused = true
				c.logf("usage: sending paused, class=identity")
			}
			return c.interval
		}
		c.paused = false
		if epoch != c.epoch {
			c.epoch, c.gapMark, c.limit, c.failures = epoch, 0, usagewire.MaxBatch, 0
		}
		batch := c.spool.next(c.limit, usagewire.MaxBody)
		if len(batch) == 0 {
			return 0
		}
		reply, err := c.send(c.as(ctx, id), usagewire.Batch{Minutes: batch})
		if wait, current := c.answered(batch, reply, err); current && wait > 0 {
			return wait
		}
	}
	return 0
}

func (c *Collector) post(ctx context.Context, batch []Event, patient bool) bool {
	failures := 0
	for {
		id, ok := c.check()
		batch = c.Events.fresh(batch)
		if len(batch) == 0 {
			return true
		}
		if !ok {
			if !patient || !rest(ctx, c.interval) {
				c.carried = batch
				return false
			}
			continue
		}
		err := c.sendEvents(c.as(ctx, id), batch)
		if err == nil {
			c.eventsSent.Add(uint64(len(batch)))
			clear(batch)
			return true
		}
		if errors.Is(err, ErrRejected) {
			c.logf("usage: event batch refused, class=rejected events=%d", len(batch))
			c.Events.discard(batch)
			return true
		}
		c.eventFailures.Add(1)
		failures++
		wait := pause(c.interval, c.maxPause, failures, c.random())
		var busy Busy
		if errors.As(err, &busy) {
			wait = max(wait, min(busy.RetryAfter, longestHold))
		}
		c.logf("usage: event send failed, class=%s events=%d retry_in=%s", class(err), len(batch), wait.Round(time.Millisecond))
		if !patient {
			c.Events.discard(batch)
			return false
		}
		if !rest(ctx, wait) {
			c.carried = batch
			return false
		}
	}
}

func (c *Collector) forward(ctx context.Context, patient bool) {
	c.eventMu.Lock()
	defer c.eventMu.Unlock()
	for ctx.Err() == nil {
		batch := c.carried
		c.carried = nil
		if len(batch) == 0 {
			batch = c.Events.take(c.batch[:0], MaxEventBatch)
		}
		if len(batch) == 0 || !c.post(ctx, batch, patient) {
			return
		}
	}
}

func (c *Collector) Run(ctx context.Context) {
	if !c.running.CompareAndSwap(false, true) {
		return
	}
	defer c.running.Store(false)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for {
			wait := c.roll(false)
			if wait > c.tick {
				wait = c.tick
			}
			if wait < time.Millisecond {
				wait = time.Millisecond
			}
			if !rest(ctx, wait) {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		idle := time.NewTimer(c.idle)
		defer idle.Stop()
		for {
			if wait := c.deliver(ctx); wait > 0 {
				if !rest(ctx, wait) {
					return
				}
				continue
			}
			idle.Reset(c.idle)
			select {
			case <-ctx.Done():
				return
			case <-c.wake:
			case <-idle.C:
			}
		}
	}()
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(c.eventInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				c.forward(ctx, true)
			}
		}
	}()
	wg.Wait()
}

func (c *Collector) Cut() {
	c.roll(true)
}

func (c *Collector) Flush(ctx context.Context) {
	c.roll(true)
	c.deliver(ctx)
	c.forward(ctx, false)
}

func (c *Collector) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	c.roll(true)
	c.cutMu.Lock()
	unsaved := len(c.backlog)
	c.cutMu.Unlock()
	var err error
	if unsaved > 0 || c.spool.finish() != nil {
		err = errors.New("usage did not stop cleanly")
		c.logf("usage: stop is not clean, unsaved=%d", unsaved)
	}
	if closing := c.spool.close(); err == nil {
		err = closing
	}
	return err
}

func (c *Collector) Stats() Stats {
	held, events := c.spool.status(), c.Events.counts()
	return Stats{
		Epoch: held.epoch, Sealed: c.sealed.Load(), Spooled: c.spooled.Load(), Pending: held.pending, Retained: held.retained, SpoolBytes: held.bytes,
		Sent: c.sent.Load(), Duplicates: c.duplicates.Load(), Resent: c.resent.Load(), GapsUnfilled: c.unfilled.Load(), Parked: c.setAside.Load(),
		DroppedMinutes: held.droppedMinutes + c.lostMinutes.Load(), DroppedSpoolBytes: held.droppedBytes, Damaged: held.damaged,
		UncleanStarts: held.uncleanStarts, IdentityChanges: c.changes.Load(), ForgottenMinutes: c.forgotten.Load(), EventsForgotten: events.forgotten,
		WriteFailures: c.writeFailures.Load(), SendFailures: c.sendFailures.Load(),
		EventQueueDepth: c.Events.Depth(), EventsOffered: events.offered, EventsAccepted: events.accepted, EventsDropped: events.refused,
		EventsSent: c.eventsSent.Load(), EventsExpired: events.expired, EventsInvalid: events.invalid, EventsDiscarded: events.discarded,
		EventSendFailures: c.eventFailures.Load(),
	}
}

func (c *Collector) WriteMetrics(w io.Writer) {
	s := c.Stats()
	for _, item := range []struct {
		label string
		count uint64
	}{
		{"sealed", s.Sealed}, {"spooled", s.Spooled}, {"sent", s.Sent}, {"duplicate", s.Duplicates}, {"resent", s.Resent},
		{"set_aside", s.Parked}, {"dropped", s.DroppedMinutes}, {"damaged", s.Damaged}, {"gap_unfilled", s.GapsUnfilled},
		{"forgotten", s.ForgottenMinutes},
	} {
		fmt.Fprintf(w, "waf_usage_minutes_total{result=%q} %d\n", item.label, item.count)
	}
	fmt.Fprintf(w, "waf_usage_unclean_starts_total %d\nwaf_usage_identity_changes_total %d\n", s.UncleanStarts, s.IdentityChanges)
	fmt.Fprintf(w, "waf_usage_spool_pending_minutes %d\nwaf_usage_spool_retained_minutes %d\nwaf_usage_spool_bytes %d\n", s.Pending, s.Retained, s.SpoolBytes)
	fmt.Fprintf(w, "waf_usage_spool_dropped_bytes_total %d\nwaf_usage_spool_write_failures_total %d\nwaf_usage_send_failures_total %d\n", s.DroppedSpoolBytes, s.WriteFailures, s.SendFailures)
	for _, item := range []struct {
		label string
		count uint64
	}{
		{"offered", s.EventsOffered}, {"accepted", s.EventsAccepted}, {"dropped", s.EventsDropped}, {"sent", s.EventsSent},
		{"expired", s.EventsExpired}, {"invalid", s.EventsInvalid}, {"discarded", s.EventsDiscarded}, {"forgotten", s.EventsForgotten},
	} {
		fmt.Fprintf(w, "waf_events_total{result=%q} %d\n", item.label, item.count)
	}
	fmt.Fprintf(w, "waf_event_queue_depth %d\nwaf_event_send_failures_total %d\n", s.EventQueueDepth, s.EventSendFailures)
}

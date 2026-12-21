package olap

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const (
	AlertStalled        = "stalled"
	AlertRecovered      = "recovered"
	AlertDropping       = "dropping"
	AlertDeadLetter     = "dead_letter"
	AlertDeadLetterFull = "dead_letter_full"
	AlertCorrupt        = "corrupt"

	StateIdle       = "idle"
	StateDelivering = "delivering"
	StateRetrying   = "retrying"
	StateStalled    = "stalled"
	StateHeld       = "held"

	StatusName     = "status.json"
	maxRecordBytes = 256 << 10
)

type Inserter interface {
	Insert(ctx context.Context, table string, rows [][]byte) error
}

type Alert struct {
	Kind   string
	Detail string
	At     time.Time
}

type Config struct {
	Dir          string
	Client       Inserter
	MaxDiskBytes int64
	SegmentBytes int64
	MemoryBytes  int64
	BatchRows    int
	BatchBytes   int64
	Linger       time.Duration
	Idle         time.Duration
	RetryMin     time.Duration
	RetryMax     time.Duration
	LateAfter    time.Duration
	StallAfter   time.Duration
	AlertEvery   time.Duration
	StatusEvery  time.Duration
	DeadMaxBytes int64
	RecentIDs    int
	Now          func() time.Time
	Alert        func(Alert)
	Logger       *slog.Logger
	sync         func(*os.File) error
}

type Stats struct {
	State         string `json:"state"`
	Enqueued      int64  `json:"enqueued"`
	Duplicates    int64  `json:"duplicates"`
	Invalid       int64  `json:"invalid"`
	DroppedMemory int64  `json:"dropped_memory"`
	DroppedDisk   int64  `json:"dropped_disk"`
	Written       int64  `json:"written"`
	Delivered     int64  `json:"delivered"`
	Retries       int64  `json:"retries"`
	DeadLettered  int64  `json:"dead_lettered"`
	Corrupt       int64  `json:"corrupt"`
	Late          int64  `json:"late"`
	BufferedBytes int64  `json:"buffered_bytes"`
	PendingBytes  int64  `json:"pending_bytes"`
	DiskBytes     int64  `json:"disk_bytes"`
	DeadBytes     int64  `json:"dead_letter_bytes"`
	LastDelivery  string `json:"last_delivery,omitempty"`
	LastFailure   string `json:"last_failure,omitempty"`
	LastError     string `json:"last_error,omitempty"`
	UpdatedAt     string `json:"updated_at"`
}

type buffered struct {
	id    string
	frame []byte
	late  bool
}

type Sink struct {
	cfg  Config
	disk *disk
	dead *deadLetters

	mu          sync.Mutex
	buffer      []buffered
	bufferBytes int64
	recent      map[string]struct{}
	ring        []string
	ringAt      int
	alerts      map[string]time.Time
	state       string
	lastOK      time.Time
	lastFail    time.Time
	lastError   string
	progress    time.Time
	stalled     bool
	buried      map[string]struct{}

	enqueued, duplicates, invalid, droppedMemory, droppedDisk atomic.Int64
	written, delivered, retries, deadLettered, late           atomic.Int64
	reported                                                  int64

	wake  chan struct{}
	ready chan struct{}
}

func pick[T int | int64 | time.Duration](value, fallback T) T {
	if value <= 0 {
		return fallback
	}
	return value
}

func Open(cfg Config) (*Sink, error) {
	if cfg.Dir == "" || cfg.Client == nil {
		return nil, errors.New("analytics sink needs a queue directory and a client")
	}
	cfg.MaxDiskBytes = pick(cfg.MaxDiskBytes, 1<<30)
	cfg.SegmentBytes = min(pick(cfg.SegmentBytes, 8<<20), max(cfg.MaxDiskBytes/4, 1))
	cfg.MemoryBytes = pick(cfg.MemoryBytes, 32<<20)
	cfg.BatchRows = pick(cfg.BatchRows, 5000)
	cfg.BatchBytes = pick(cfg.BatchBytes, 8<<20)
	cfg.Linger = pick(cfg.Linger, 2*time.Second)
	cfg.Idle = pick(cfg.Idle, time.Second)
	cfg.RetryMin = pick(cfg.RetryMin, 500*time.Millisecond)
	cfg.RetryMax = max(pick(cfg.RetryMax, 30*time.Second), cfg.RetryMin)
	cfg.LateAfter = pick(cfg.LateAfter, 10*time.Minute)
	cfg.StallAfter = pick(cfg.StallAfter, 5*time.Minute)
	cfg.AlertEvery = pick(cfg.AlertEvery, time.Minute)
	cfg.StatusEvery = pick(cfg.StatusEvery, 10*time.Second)
	cfg.DeadMaxBytes = pick(cfg.DeadMaxBytes, 64<<20)
	cfg.RecentIDs = pick(cfg.RecentIDs, 65536)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.sync == nil {
		cfg.sync = syncFile
	}
	queue, err := openDisk(cfg.Dir, cfg.SegmentBytes, cfg.MaxDiskBytes, cfg.sync)
	if err != nil {
		return nil, err
	}
	dead, err := openDead(cfg.Dir, cfg.DeadMaxBytes, cfg.sync)
	if err != nil {
		queue.close()
		return nil, err
	}
	return &Sink{
		cfg: cfg, disk: queue, dead: dead, recent: map[string]struct{}{}, alerts: map[string]time.Time{}, buried: map[string]struct{}{},
		state: StateIdle, progress: cfg.Now(), wake: make(chan struct{}, 1), ready: make(chan struct{}, 1),
	}, nil
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *Sink) Events(batch []Event) {
	items := make([]buffered, 0, len(batch))
	for _, event := range batch {
		item, ok := event.prepare(s.cfg.LateAfter)
		if !ok {
			s.invalid.Add(1)
			continue
		}
		items = append(items, item)
	}
	s.offer(items)
}

func (s *Sink) Minutes(batch []Minute) {
	items := make([]buffered, 0, len(batch))
	for _, minute := range batch {
		item, ok := minute.prepare(s.cfg.LateAfter)
		if !ok {
			s.invalid.Add(1)
			continue
		}
		items = append(items, item)
	}
	s.offer(items)
}

func (s *Sink) offer(items []buffered) {
	if len(items) == 0 {
		return
	}
	dropped := 0
	s.mu.Lock()
	for _, item := range items {
		if _, seen := s.recent[item.id]; seen {
			s.duplicates.Add(1)
			continue
		}
		size := int64(len(item.frame))
		if s.bufferBytes+size > s.cfg.MemoryBytes {
			dropped++
			continue
		}
		s.remember(item.id)
		s.buffer = append(s.buffer, item)
		s.bufferBytes += size
		s.enqueued.Add(1)
		if item.late {
			s.late.Add(1)
		}
	}
	s.mu.Unlock()
	signal(s.wake)
	if dropped > 0 {
		s.droppedMemory.Add(int64(dropped))
		s.raise(AlertDropping, "memory buffer is full, new analytics records are refused")
	}
}

func (s *Sink) remember(id string) {
	if len(s.ring) < s.cfg.RecentIDs {
		s.ring = append(s.ring, id)
	} else {
		delete(s.recent, s.ring[s.ringAt])
		s.ring[s.ringAt] = id
		s.ringAt = (s.ringAt + 1) % len(s.ring)
	}
	s.recent[id] = struct{}{}
}

func (s *Sink) raise(kind, detail string) {
	now := s.cfg.Now()
	s.mu.Lock()
	last, seen := s.alerts[kind]
	quiet := seen && now.Sub(last) < s.cfg.AlertEvery && kind != AlertRecovered && kind != AlertStalled
	if !quiet {
		s.alerts[kind] = now
	}
	s.mu.Unlock()
	if quiet {
		return
	}
	s.cfg.Logger.Warn("analytics sink alert", "kind", kind, "detail", detail)
	if s.cfg.Alert != nil {
		go s.cfg.Alert(Alert{Kind: kind, Detail: detail, At: now})
	}
}

func (s *Sink) flush() {
	s.mu.Lock()
	items := s.buffer
	s.buffer = nil
	s.mu.Unlock()
	if len(items) == 0 {
		return
	}
	frames := make([][]byte, len(items))
	var total int64
	for index, item := range items {
		frames[index] = item.frame
		total += int64(len(item.frame))
	}
	stored, err := s.disk.append(frames)
	s.written.Add(int64(stored))
	s.mu.Lock()
	s.bufferBytes -= total
	for _, item := range items[stored:] {
		delete(s.recent, item.id)
	}
	s.mu.Unlock()
	if stored < len(items) {
		s.droppedDisk.Add(int64(len(items) - stored))
		detail := "queue disk bound is reached, new analytics records are refused"
		if err != nil {
			detail = "queue could not be written, analytics records are refused"
		}
		s.raise(AlertDropping, detail)
	}
	if stored > 0 {
		signal(s.ready)
	}
}

func (s *Sink) Run(ctx context.Context) {
	var group sync.WaitGroup
	group.Add(3)
	go func() {
		defer group.Done()
		for {
			select {
			case <-ctx.Done():
				s.flush()
				return
			case <-s.wake:
				s.flush()
			}
		}
	}()
	go func() {
		defer group.Done()
		s.ship(ctx)
	}()
	go func() {
		defer group.Done()
		ticker := time.NewTicker(s.cfg.StatusEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.persist()
			}
		}
	}()
	group.Wait()
	s.persist()
	s.disk.close()
}

func (s *Sink) pause(ctx context.Context, wait time.Duration, early bool) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	if early {
		select {
		case <-ctx.Done():
		case <-timer.C:
		case <-s.ready:
		}
		return
	}
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (s *Sink) backoff(attempt int) time.Duration {
	wait := s.cfg.RetryMin
	for step := 1; step < attempt && wait < s.cfg.RetryMax; step++ {
		wait *= 2
	}
	wait = min(wait, s.cfg.RetryMax)
	return wait - time.Duration(rand.Int64N(int64(wait)/5+1))
}

func (s *Sink) ship(ctx context.Context) {
	attempt := 0
	lingered := false
	for ctx.Err() == nil {
		records, next, err := s.disk.read(s.cfg.BatchRows, s.cfg.BatchBytes)
		if damaged := s.disk.damaged(); damaged > s.reported {
			s.reported = damaged
			s.raise(AlertCorrupt, "damaged records were found in the analytics queue and skipped")
		}
		if err != nil {
			attempt++
			s.failed(err)
			s.pause(ctx, s.backoff(attempt), false)
			continue
		}
		if len(records) == 0 {
			s.disk.ack(next)
			s.settle()
			lingered = false
			s.pause(ctx, s.cfg.Idle, true)
			continue
		}
		if len(records) < s.cfg.BatchRows && !lingered {
			lingered = true
			s.pause(ctx, s.cfg.Linger, false)
			continue
		}
		s.mark(StateDelivering)
		buried, err := s.deliverAll(ctx, records)
		if err == nil {
			err = s.disk.ack(next)
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			attempt++
			s.retries.Add(1)
			s.failed(err)
			s.pause(ctx, s.backoff(attempt), false)
			continue
		}
		attempt = 0
		lingered = false
		s.delivered.Add(int64(len(records) - buried))
		s.succeeded()
	}
}

func (s *Sink) deliverAll(ctx context.Context, records []record) (int, error) {
	groups := map[string][]record{}
	for _, item := range records {
		groups[item.table] = append(groups[item.table], item)
	}
	for _, table := range []string{TableEvents, TableMinutes} {
		if err := s.deliver(ctx, table, groups[table]); err != nil {
			return 0, err
		}
	}
	s.mu.Lock()
	buried := len(s.buried)
	s.buried = map[string]struct{}{}
	s.mu.Unlock()
	return buried, nil
}

func (s *Sink) deliver(ctx context.Context, table string, records []record) error {
	rows := make([][]byte, 0, len(records))
	live := make([]record, 0, len(records))
	s.mu.Lock()
	for _, item := range records {
		if _, gone := s.buried[item.id]; gone {
			continue
		}
		rows = append(rows, item.row)
		live = append(live, item)
	}
	s.mu.Unlock()
	if len(rows) == 0 {
		return nil
	}
	err := s.cfg.Client.Insert(ctx, table, rows)
	if err == nil {
		return nil
	}
	var refusal *Refusal
	if !errors.As(err, &refusal) || !refusal.Permanent {
		return err
	}
	if len(live) > 1 {
		half := len(live) / 2
		if err := s.deliver(ctx, table, live[:half]); err != nil {
			return err
		}
		return s.deliver(ctx, table, live[half:])
	}
	if err := s.dead.put(live[0], refusal, s.cfg.Now()); err != nil {
		if errors.Is(err, errDeadFull) {
			s.raise(AlertDeadLetterFull, "dead-letter store is full, delivery is held until it is emptied")
		}
		return err
	}
	s.mu.Lock()
	s.buried[live[0].id] = struct{}{}
	s.mu.Unlock()
	s.deadLettered.Add(1)
	s.raise(AlertDeadLetter, "clickhouse refused a record, it was moved to the dead-letter store")
	return nil
}

func (s *Sink) mark(state string) {
	s.mu.Lock()
	if !s.stalled || state == StateIdle {
		s.state = state
	}
	s.mu.Unlock()
}

func (s *Sink) settle() {
	now := s.cfg.Now()
	s.mu.Lock()
	recovered := s.stalled
	s.stalled, s.state, s.progress = false, StateIdle, now
	s.mu.Unlock()
	if recovered {
		s.raise(AlertRecovered, "analytics delivery has caught up")
	}
}

func (s *Sink) succeeded() {
	now := s.cfg.Now()
	s.mu.Lock()
	recovered := s.stalled
	s.stalled, s.state, s.progress, s.lastOK = false, StateDelivering, now, now
	s.mu.Unlock()
	if recovered {
		s.raise(AlertRecovered, "analytics delivery works again")
	}
}

func (s *Sink) failed(err error) {
	now := s.cfg.Now()
	text := err.Error()
	if len(text) > maxRefusalText {
		text = text[:maxRefusalText]
	}
	s.mu.Lock()
	s.lastFail, s.lastError = now, text
	s.state = StateRetrying
	if errors.Is(err, errDeadFull) {
		s.state = StateHeld
	}
	stalls := !s.stalled && now.Sub(s.progress) >= s.cfg.StallAfter
	if stalls {
		s.stalled = true
	}
	if s.stalled && s.state == StateRetrying {
		s.state = StateStalled
	}
	s.mu.Unlock()
	s.cfg.Logger.Debug("analytics delivery failed", "error", text)
	if stalls {
		s.raise(AlertStalled, "analytics delivery made no progress, records wait in the queue: "+text)
	}
}

func stampOrEmpty(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.UTC().Format(time.RFC3339)
}

func (s *Sink) Stats() Stats {
	s.mu.Lock()
	out := Stats{State: s.state, BufferedBytes: s.bufferBytes, LastDelivery: stampOrEmpty(s.lastOK), LastFailure: stampOrEmpty(s.lastFail), LastError: s.lastError}
	s.mu.Unlock()
	out.Enqueued, out.Duplicates, out.Invalid = s.enqueued.Load(), s.duplicates.Load(), s.invalid.Load()
	out.DroppedMemory, out.DroppedDisk, out.Written = s.droppedMemory.Load(), s.droppedDisk.Load(), s.written.Load()
	out.Delivered, out.Retries, out.DeadLettered, out.Late = s.delivered.Load(), s.retries.Load(), s.deadLettered.Load(), s.late.Load()
	out.Corrupt, out.PendingBytes, out.DiskBytes, out.DeadBytes = s.disk.damaged(), s.disk.pending(), s.disk.used(), s.dead.size()
	out.UpdatedAt = stampOrEmpty(s.cfg.Now())
	return out
}

func (s *Sink) persist() {
	data, err := json.Marshal(s.Stats())
	if err != nil {
		return
	}
	if err := writeAtomic(filepath.Join(s.cfg.Dir, StatusName), append(data, '\n'), s.cfg.sync); err != nil {
		s.cfg.Logger.Debug("analytics sink status could not be stored")
	}
}

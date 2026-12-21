package ai

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type BudgetConfig struct {
	MonthlyCapNanoUSD  int64
	LifetimeCapNanoUSD int64
	ReservationTTL     time.Duration
}

type ModelSpend struct {
	Requests             int64 `json:"requests"`
	InputTokens          int64 `json:"input_tokens"`
	CachedInputTokens    int64 `json:"cached_input_tokens"`
	OutputTokens         int64 `json:"output_tokens"`
	SpentNanoUSD         int64 `json:"spent_nano_usd"`
	UnreconciledRequests int64 `json:"unreconciled_requests"`
	UnreconciledNanoUSD  int64 `json:"unreconciled_nano_usd"`
}

type LedgerSnapshot struct {
	Month               string
	MonthUsedNanoUSD    int64
	LifetimeUsedNanoUSD int64
	ReservedNanoUSD     int64
	RemainingNanoUSD    int64
	Models              map[string]ModelSpend
}

type Reservation struct {
	ID      string
	Model   string
	NanoUSD int64
}

type ledgerTotals struct {
	SpentNanoUSD        int64 `json:"spent_nano_usd"`
	UnreconciledNanoUSD int64 `json:"unreconciled_nano_usd"`
}

func (t ledgerTotals) used() int64 {
	return t.SpentNanoUSD + t.UnreconciledNanoUSD
}

type ledgerReservation struct {
	Model     string    `json:"model"`
	NanoUSD   int64     `json:"nano_usd"`
	ExpiresAt time.Time `json:"expires_at"`
}

type ledgerFile struct {
	Version         int                          `json:"version"`
	Unit            string                       `json:"unit"`
	LifetimeUsedUSD string                       `json:"lifetime_used_usd"`
	Lifetime        ledgerTotals                 `json:"lifetime"`
	Months          map[string]ledgerTotals      `json:"months"`
	Reservations    map[string]ledgerReservation `json:"reservations"`
	Models          map[string]ModelSpend        `json:"models"`
	UpdatedAt       time.Time                    `json:"updated_at"`
}

type Ledger struct {
	mu    sync.Mutex
	path  string
	cfg   BudgetConfig
	clock Clock
}

const (
	ledgerVersion     = 1
	ledgerLockTimeout = 10 * time.Second
	ledgerLockStale   = 30 * time.Second
)

func OpenLedger(path string, cfg BudgetConfig, clock Clock) (*Ledger, error) {
	if path == "" {
		return nil, errors.New("spending ledger path is empty")
	}
	if cfg.MonthlyCapNanoUSD < 0 || cfg.LifetimeCapNanoUSD < 0 {
		return nil, errors.New("spending cap cannot be negative")
	}
	if clock == nil {
		clock = SystemClock()
	}
	if cfg.ReservationTTL <= 0 {
		cfg.ReservationTTL = 15 * time.Minute
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, errors.New("spending ledger directory could not be created")
	}
	ledger := &Ledger{path: path, cfg: cfg, clock: clock}
	if err := ledger.mutate(func(*ledgerFile) error { return nil }); err != nil {
		return nil, err
	}
	return ledger, nil
}

func FormatUSD(nano int64) string {
	sign := ""
	if nano < 0 {
		sign = "-"
		nano = -nano
	}
	return fmt.Sprintf("%s%d.%09d", sign, nano/1_000_000_000, nano%1_000_000_000)
}

func monthKey(t time.Time) string {
	return t.UTC().Format("2006-01")
}

func (l *Ledger) lock() (func(), error) {
	lockPath := l.path + ".lock"
	deadline := time.Now().Add(ledgerLockTimeout)
	for {
		file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = file.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, errors.New("spending ledger could not be locked")
		}
		if info, statErr := os.Stat(lockPath); statErr == nil && time.Since(info.ModTime()) > ledgerLockStale {
			_ = os.Remove(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			return nil, errors.New("spending ledger lock could not be acquired in time")
		}
		time.Sleep(time.Millisecond)
	}
}

func (l *Ledger) read() (*ledgerFile, error) {
	raw, err := os.ReadFile(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return &ledgerFile{Version: ledgerVersion}, nil
	}
	if err != nil {
		return nil, errors.New("spending ledger could not be read")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var file ledgerFile
	if err := decoder.Decode(&file); err != nil {
		return nil, errors.New("spending ledger is corrupt, external calls are halted")
	}
	if file.Version != ledgerVersion {
		return nil, errors.New("spending ledger version is not recognised")
	}
	if file.Lifetime.SpentNanoUSD < 0 || file.Lifetime.UnreconciledNanoUSD < 0 {
		return nil, errors.New("spending ledger is corrupt, external calls are halted")
	}
	return &file, nil
}

func (l *Ledger) write(file *ledgerFile) error {
	file.Version = ledgerVersion
	file.Unit = "nano_usd"
	file.LifetimeUsedUSD = FormatUSD(file.Lifetime.used())
	file.UpdatedAt = l.clock.Now().UTC()
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return errors.New("spending ledger could not be written")
	}
	tmp, err := os.CreateTemp(filepath.Dir(l.path), filepath.Base(l.path)+".tmp-*")
	if err != nil {
		return errors.New("spending ledger could not be written")
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		cleanup()
		return errors.New("spending ledger could not be written")
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return errors.New("spending ledger could not be written")
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return errors.New("spending ledger could not be written")
	}
	if err := os.Rename(tmpPath, l.path); err != nil {
		_ = os.Remove(tmpPath)
		return errors.New("spending ledger could not be written")
	}
	return nil
}

func (f *ledgerFile) normalize() {
	if f.Months == nil {
		f.Months = map[string]ledgerTotals{}
	}
	if f.Reservations == nil {
		f.Reservations = map[string]ledgerReservation{}
	}
	if f.Models == nil {
		f.Models = map[string]ModelSpend{}
	}
}

func (f *ledgerFile) reserved() int64 {
	var total int64
	for _, res := range f.Reservations {
		total += res.NanoUSD
	}
	return total
}

func (f *ledgerFile) addSpend(month, model string, usage Usage) {
	totals := f.Months[month]
	totals.SpentNanoUSD += usage.CostNanoUSD
	f.Months[month] = totals
	f.Lifetime.SpentNanoUSD += usage.CostNanoUSD
	spend := f.Models[model]
	spend.Requests++
	spend.InputTokens += usage.InputTokens
	spend.CachedInputTokens += usage.CachedInputTokens
	spend.OutputTokens += usage.OutputTokens
	spend.SpentNanoUSD += usage.CostNanoUSD
	f.Models[model] = spend
}

func (f *ledgerFile) addUnreconciled(month, model string, nano int64) {
	totals := f.Months[month]
	totals.UnreconciledNanoUSD += nano
	f.Months[month] = totals
	f.Lifetime.UnreconciledNanoUSD += nano
	spend := f.Models[model]
	spend.UnreconciledRequests++
	spend.UnreconciledNanoUSD += nano
	f.Models[model] = spend
}

func (l *Ledger) mutate(fn func(*ledgerFile) error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, err := l.lock()
	if err != nil {
		return err
	}
	defer unlock()
	file, err := l.read()
	if err != nil {
		return err
	}
	file.normalize()
	now := l.clock.Now()
	month := monthKey(now)
	for id, res := range file.Reservations {
		if !now.Before(res.ExpiresAt) {
			file.addUnreconciled(month, res.Model, res.NanoUSD)
			delete(file.Reservations, id)
		}
	}
	fnErr := fn(file)
	if err := l.write(file); err != nil {
		return err
	}
	return fnErr
}

func (l *Ledger) remaining(file *ledgerFile, month string) int64 {
	reserved := file.reserved()
	left := l.cfg.MonthlyCapNanoUSD - file.Months[month].used() - reserved
	if l.cfg.LifetimeCapNanoUSD > 0 {
		if lifetime := l.cfg.LifetimeCapNanoUSD - file.Lifetime.used() - reserved; lifetime < left {
			left = lifetime
		}
	}
	if left < 0 {
		left = 0
	}
	return left
}

func (l *Ledger) Reserve(model string, worstNanoUSD int64) (Reservation, error) {
	if model == "" {
		return Reservation{}, errors.New("a reservation requires a model name")
	}
	if worstNanoUSD <= 0 {
		return Reservation{}, errors.New("reservation amount must be positive")
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return Reservation{}, errors.New("reservation ID could not be generated")
	}
	res := Reservation{ID: hex.EncodeToString(buf[:]), Model: model, NanoUSD: worstNanoUSD}
	err := l.mutate(func(file *ledgerFile) error {
		now := l.clock.Now()
		if worstNanoUSD > l.remaining(file, monthKey(now)) {
			return ErrBudgetExceeded
		}
		file.Reservations[res.ID] = ledgerReservation{Model: model, NanoUSD: worstNanoUSD, ExpiresAt: now.Add(l.cfg.ReservationTTL).UTC()}
		return nil
	})
	if err != nil {
		return Reservation{}, err
	}
	return res, nil
}

func (l *Ledger) Commit(r Reservation, usage Usage) error {
	if usage.CostNanoUSD < 0 {
		return errors.New("usage amount cannot be negative")
	}
	return l.mutate(func(file *ledgerFile) error {
		model := r.Model
		if model == "" {
			model = usage.Model
		}
		month := monthKey(l.clock.Now())
		_, known := file.Reservations[r.ID]
		delete(file.Reservations, r.ID)
		file.addSpend(month, model, usage)
		if !known {
			return errors.New("reservation record not found, usage was still added to spending")
		}
		return nil
	})
}

func (l *Ledger) CommitWorstCase(r Reservation) error {
	return l.mutate(func(file *ledgerFile) error {
		res, known := file.Reservations[r.ID]
		if !known {
			return errors.New("reservation record not found")
		}
		delete(file.Reservations, r.ID)
		file.addUnreconciled(monthKey(l.clock.Now()), res.Model, res.NanoUSD)
		return nil
	})
}

func (l *Ledger) Release(r Reservation) error {
	return l.mutate(func(file *ledgerFile) error {
		delete(file.Reservations, r.ID)
		return nil
	})
}

func (l *Ledger) Snapshot() (LedgerSnapshot, error) {
	var snap LedgerSnapshot
	err := l.mutate(func(file *ledgerFile) error {
		month := monthKey(l.clock.Now())
		snap = LedgerSnapshot{
			Month:               month,
			MonthUsedNanoUSD:    file.Months[month].used(),
			LifetimeUsedNanoUSD: file.Lifetime.used(),
			ReservedNanoUSD:     file.reserved(),
			RemainingNanoUSD:    l.remaining(file, month),
			Models:              map[string]ModelSpend{},
		}
		for name, spend := range file.Models {
			snap.Models[name] = spend
		}
		return nil
	})
	return snap, err
}

package quarantine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	StateQueued     = "queued"
	StateProcessing = "processing"
	StateForwarded  = "forwarded"
	StateRejected   = "rejected"
	StateFailed     = "failed"
	StateExpired    = "expired"

	ReasonExpired = "JOB_EXPIRED"

	MaxTTL           = time.Hour
	DefaultRetention = 10 * time.Minute
	DefaultMaxJobs   = 64
	DefaultMaxBytes  = 256 << 20
)

var (
	ErrFull      = errors.New("quarantine is full")
	ErrNotQueued = errors.New("job is not waiting on this agent")
)

type Job struct {
	ID           string    `json:"job_id"`
	Route        string    `json:"route"`
	State        string    `json:"state"`
	Reason       string    `json:"reason,omitempty"`
	OriginStatus int       `json:"origin_status,omitempty"`
	Size         int64     `json:"size"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	DropAt       time.Time `json:"drop_at"`
	OwnerDigest  string    `json:"owner_digest"`
}

type Meta interface {
	Save(ctx context.Context, scope string, job Job, until time.Time) error
	Load(ctx context.Context, scope, id string) (Job, bool, error)
	Delete(ctx context.Context, scope, id string) error
}

type Config struct {
	Dir       string
	Scope     string
	Meta      Meta
	Now       func() time.Time
	Retention time.Duration
	MaxJobs   int
	MaxBytes  int64
}

type held struct {
	job  Job
	path string
}

type Store struct {
	cfg   Config
	mu    sync.Mutex
	local map[string]*held
	jobs  int
	bytes int64
}

func Open(cfg Config) (*Store, error) {
	if !filepath.IsAbs(cfg.Dir) {
		return nil, errors.New("quarantine directory must be an absolute path")
	}
	if cfg.Scope == "" || cfg.Meta == nil {
		return nil, errors.New("quarantine scope and job store are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Retention <= 0 {
		cfg.Retention = DefaultRetention
	}
	if cfg.MaxJobs <= 0 {
		cfg.MaxJobs = DefaultMaxJobs
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = DefaultMaxBytes
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(cfg.Dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(cfg.Dir, entry.Name())); err != nil {
			return nil, err
		}
	}
	return &Store{cfg: cfg, local: map[string]*held{}}, nil
}

func token(size int) (string, error) {
	raw := make([]byte, size)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func (s *Store) digest(owner string) string {
	sum := sha256.Sum256([]byte(s.cfg.Scope + "\x00" + owner))
	return hex.EncodeToString(sum[:])
}

func (s *Store) Put(ctx context.Context, owner, route string, data []byte, ttl time.Duration) (Job, error) {
	if owner == "" || len(data) == 0 || ttl <= 0 || ttl > MaxTTL {
		return Job{}, errors.New("upload cannot be held: owner, content and a lifetime of at most one hour are required")
	}
	size := int64(len(data))
	s.mu.Lock()
	if s.jobs >= s.cfg.MaxJobs || s.bytes+size > s.cfg.MaxBytes {
		s.mu.Unlock()
		return Job{}, ErrFull
	}
	s.jobs++
	s.bytes += size
	s.mu.Unlock()
	release := func() {
		s.mu.Lock()
		s.jobs--
		s.bytes -= size
		s.mu.Unlock()
	}
	id, err := token(20)
	if err != nil {
		release()
		return Job{}, err
	}
	name, err := token(16)
	if err != nil {
		release()
		return Job{}, err
	}
	path := filepath.Join(s.cfg.Dir, name+".held")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		release()
		return Job{}, err
	}
	_, err = file.Write(data)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
		release()
		return Job{}, err
	}
	now := s.cfg.Now()
	job := Job{ID: "upl_" + id, Route: route, State: StateQueued, Size: size, CreatedAt: now, ExpiresAt: now.Add(ttl), OwnerDigest: s.digest(owner)}
	job.DropAt = job.ExpiresAt.Add(s.cfg.Retention)
	if err := s.cfg.Meta.Save(ctx, s.cfg.Scope, job, job.DropAt); err != nil {
		os.Remove(path)
		release()
		return Job{}, err
	}
	s.mu.Lock()
	s.local[job.ID] = &held{job: job, path: path}
	s.mu.Unlock()
	return job, nil
}

func (s *Store) Take(ctx context.Context, id string) ([]byte, Job, error) {
	s.mu.Lock()
	entry := s.local[id]
	if entry == nil || entry.job.State != StateQueued || !s.cfg.Now().Before(entry.job.ExpiresAt) {
		s.mu.Unlock()
		return nil, Job{}, ErrNotQueued
	}
	entry.job.State = StateProcessing
	job, path := entry.job, entry.path
	s.mu.Unlock()
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, Job{}, err
	}
	if err := s.cfg.Meta.Save(ctx, s.cfg.Scope, job, job.DropAt); err != nil {
		return nil, Job{}, err
	}
	return data, job, nil
}

func (s *Store) close(entry *held, state, reason string, status int) Job {
	if entry.path != "" {
		os.Remove(entry.path)
		entry.path = ""
		s.jobs--
		s.bytes -= entry.job.Size
	}
	entry.job.State, entry.job.Reason, entry.job.OriginStatus = state, reason, status
	entry.job.DropAt = s.cfg.Now().Add(s.cfg.Retention)
	return entry.job
}

func (s *Store) Finish(ctx context.Context, id, state, reason string, status int) error {
	if state != StateForwarded && state != StateRejected && state != StateFailed {
		return errors.New("unknown final state")
	}
	s.mu.Lock()
	entry := s.local[id]
	if entry == nil || entry.job.State != StateProcessing && entry.job.State != StateQueued {
		s.mu.Unlock()
		return ErrNotQueued
	}
	job := s.close(entry, state, reason, status)
	s.mu.Unlock()
	return s.cfg.Meta.Save(ctx, s.cfg.Scope, job, job.DropAt)
}

func (s *Store) Get(ctx context.Context, id, owner string) (Job, bool, error) {
	if owner == "" || len(id) != 44 {
		return Job{}, false, nil
	}
	job, found, err := s.cfg.Meta.Load(ctx, s.cfg.Scope, id)
	if err != nil || !found {
		return Job{}, false, err
	}
	now := s.cfg.Now()
	if subtle.ConstantTimeCompare([]byte(job.OwnerDigest), []byte(s.digest(owner))) != 1 || now.After(job.DropAt) {
		return Job{}, false, nil
	}
	if (job.State == StateQueued || job.State == StateProcessing) && !now.Before(job.ExpiresAt) {
		job.State, job.Reason = StateExpired, ReasonExpired
	}
	return job, true, nil
}

func (s *Store) Sweep(ctx context.Context) int {
	now := s.cfg.Now()
	removed := 0
	var changed []Job
	var dropped []string
	s.mu.Lock()
	for id, entry := range s.local {
		switch {
		case entry.path != "" && !now.Before(entry.job.ExpiresAt):
			changed = append(changed, s.close(entry, StateExpired, ReasonExpired, 0))
			removed++
		case entry.path == "" && now.After(entry.job.DropAt):
			delete(s.local, id)
			dropped = append(dropped, id)
		}
	}
	s.mu.Unlock()
	for _, job := range changed {
		s.cfg.Meta.Save(ctx, s.cfg.Scope, job, job.DropAt)
	}
	for _, id := range dropped {
		s.cfg.Meta.Delete(ctx, s.cfg.Scope, id)
	}
	return removed
}

func (s *Store) Files() int {
	entries, err := os.ReadDir(s.cfg.Dir)
	if err != nil {
		return -1
	}
	return len(entries)
}

func (s *Store) Stats() (int, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.jobs, s.bytes
}

type MemoryMeta struct {
	mu   sync.Mutex
	jobs map[string]Job
}

func NewMemoryMeta() *MemoryMeta {
	return &MemoryMeta{jobs: map[string]Job{}}
}

func (m *MemoryMeta) Save(_ context.Context, scope string, job Job, _ time.Time) error {
	m.mu.Lock()
	m.jobs[scope+"\x00"+job.ID] = job
	m.mu.Unlock()
	return nil
}

func (m *MemoryMeta) Load(_ context.Context, scope, id string) (Job, bool, error) {
	m.mu.Lock()
	job, found := m.jobs[scope+"\x00"+id]
	m.mu.Unlock()
	return job, found, nil
}

func (m *MemoryMeta) Delete(_ context.Context, scope, id string) error {
	m.mu.Lock()
	delete(m.jobs, scope+"\x00"+id)
	m.mu.Unlock()
	return nil
}

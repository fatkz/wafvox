package quarantine

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func open(t *testing.T, cfg Config) (*Store, *clock, string) {
	t.Helper()
	c := &clock{now: time.Date(2027, 4, 1, 9, 0, 0, 0, time.UTC)}
	dir := filepath.Join(t.TempDir(), "quarantine")
	cfg.Dir, cfg.Now = dir, c.Now
	if cfg.Meta == nil {
		cfg.Meta = NewMemoryMeta()
	}
	if cfg.Scope == "" {
		cfg.Scope = "demo/test"
	}
	store, err := Open(cfg)
	if err != nil {
		t.Fatalf("store could not be opened: %v", err)
	}
	return store, c, dir
}

func files(t *testing.T, dir string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("quarantine directory could not be read: %v", err)
	}
	return entries
}

func TestUploadIsHeldPrivatelyAndOnlyItsOwnerSeesTheJob(t *testing.T) {
	store, _, dir := open(t, Config{})
	ctx := context.Background()
	job, err := store.Put(ctx, "session:abc", "images-v1", []byte("file bytes"), 2*time.Minute)
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if len(job.ID) < 30 || !strings.HasPrefix(job.ID, "upl_") || job.State != StateQueued || job.Route != "images-v1" || !job.ExpiresAt.Equal(job.CreatedAt.Add(2*time.Minute)) {
		t.Fatalf("job record: %+v", job)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("quarantine directory is not private: %v %v", info, err)
	}
	held := files(t, dir)
	if len(held) != 1 || strings.Contains(held[0].Name(), job.ID) {
		t.Fatalf("held file is missing or named after the job id: %v", held)
	}
	if stat, _ := held[0].Info(); stat.Mode().Perm() != 0o600 {
		t.Fatalf("held file is not private: %v", stat.Mode())
	}
	seen, found, err := store.Get(ctx, job.ID, "session:abc")
	if err != nil || !found || seen.State != StateQueued || seen.ID != job.ID {
		t.Fatalf("owner cannot read the job: %+v %v %v", seen, found, err)
	}
	for _, owner := range []string{"session:abd", "", "address:203.0.113.9", "session:abc "} {
		if _, found, _ := store.Get(ctx, job.ID, owner); found {
			t.Fatalf("job is visible to %q", owner)
		}
	}
	if _, found, _ := store.Get(ctx, "upl_"+strings.Repeat("0", 40), "session:abc"); found {
		t.Fatal("unknown job id was found")
	}
	second, _ := store.Put(ctx, "session:abc", "images-v1", []byte("x"), time.Minute)
	if second.ID == job.ID {
		t.Fatal("job ids repeat")
	}
}

func TestProcessingReadsOnceAndFinishRemovesTheFile(t *testing.T) {
	store, _, dir := open(t, Config{})
	ctx := context.Background()
	content := bytes.Repeat([]byte("payload "), 100)
	job, _ := store.Put(ctx, "address:203.0.113.9", "images-v1", content, time.Minute)
	data, taken, err := store.Take(ctx, job.ID)
	if err != nil || !bytes.Equal(data, content) || taken.State != StateProcessing {
		t.Fatalf("take: %v %+v", err, taken)
	}
	if _, _, err := store.Take(ctx, job.ID); !errors.Is(err, ErrNotQueued) {
		t.Fatalf("a job was taken twice: %v", err)
	}
	if err := store.Finish(ctx, job.ID, StateForwarded, "", 201); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if left := files(t, dir); len(left) != 0 {
		t.Fatalf("finished job left its file: %v", left)
	}
	done, found, _ := store.Get(ctx, job.ID, "address:203.0.113.9")
	if !found || done.State != StateForwarded || done.OriginStatus != 201 || done.Reason != "" {
		t.Fatalf("finished job view: %+v", done)
	}
	if err := store.Finish(ctx, job.ID, StateRejected, "FILE_DECODE_FAILED", 0); !errors.Is(err, ErrNotQueued) {
		t.Fatalf("a finished job was finished again: %v", err)
	}
	refused, _ := store.Put(ctx, "address:203.0.113.9", "images-v1", content, time.Minute)
	store.Take(ctx, refused.ID)
	store.Finish(ctx, refused.ID, StateRejected, "FILE_DECODE_FAILED", 0)
	view, _, _ := store.Get(ctx, refused.ID, "address:203.0.113.9")
	if view.State != StateRejected || view.Reason != "FILE_DECODE_FAILED" || len(files(t, dir)) != 0 {
		t.Fatalf("rejected job view: %+v", view)
	}
	if err := store.Finish(ctx, refused.ID, "done", "", 0); err == nil {
		t.Fatal("an unknown final state was accepted")
	}
}

func TestExpiryRemovesHeldFilesAndJobsEventuallyDisappear(t *testing.T) {
	store, c, dir := open(t, Config{Retention: 5 * time.Minute})
	ctx := context.Background()
	waiting, _ := store.Put(ctx, "session:a", "images-v1", []byte("one"), time.Minute)
	running, _ := store.Put(ctx, "session:a", "images-v1", []byte("two"), time.Minute)
	store.Take(ctx, running.ID)
	c.add(61 * time.Second)
	if removed := store.Sweep(ctx); removed != 2 {
		t.Fatalf("sweep removed %d files, want 2", removed)
	}
	if left := files(t, dir); len(left) != 0 {
		t.Fatalf("expired files stayed: %v", left)
	}
	for _, id := range []string{waiting.ID, running.ID} {
		view, found, _ := store.Get(ctx, id, "session:a")
		if !found || view.State != StateExpired || view.Reason != "JOB_EXPIRED" {
			t.Fatalf("expired job view: %+v %v", view, found)
		}
	}
	if _, _, err := store.Take(ctx, waiting.ID); !errors.Is(err, ErrNotQueued) {
		t.Fatalf("an expired job was taken: %v", err)
	}
	if err := store.Finish(ctx, running.ID, StateForwarded, "", 201); !errors.Is(err, ErrNotQueued) {
		t.Fatalf("a late result replaced the expiry: %v", err)
	}
	c.add(6 * time.Minute)
	store.Sweep(ctx)
	if _, found, _ := store.Get(ctx, waiting.ID, "session:a"); found {
		t.Fatal("job record outlived its retention")
	}
}

func TestCapacityLimitsRefuseNewUploadsWithoutLosingHeldOnes(t *testing.T) {
	store, _, dir := open(t, Config{MaxJobs: 2, MaxBytes: 10})
	ctx := context.Background()
	if _, err := store.Put(ctx, "session:a", "images-v1", []byte("123456"), time.Minute); err != nil {
		t.Fatalf("first upload: %v", err)
	}
	if _, err := store.Put(ctx, "session:a", "images-v1", []byte("12345"), time.Minute); !errors.Is(err, ErrFull) {
		t.Fatalf("byte limit was not applied: %v", err)
	}
	second, err := store.Put(ctx, "session:a", "images-v1", []byte("1234"), time.Minute)
	if err != nil {
		t.Fatalf("second upload: %v", err)
	}
	if _, err := store.Put(ctx, "session:a", "images-v1", []byte("1"), time.Minute); !errors.Is(err, ErrFull) {
		t.Fatalf("job limit was not applied: %v", err)
	}
	if len(files(t, dir)) != 2 {
		t.Fatalf("held files changed under pressure: %v", files(t, dir))
	}
	store.Take(ctx, second.ID)
	store.Finish(ctx, second.ID, StateForwarded, "", 200)
	if _, err := store.Put(ctx, "session:a", "images-v1", []byte("12"), time.Minute); err != nil {
		t.Fatalf("capacity was not released: %v", err)
	}
	jobs, size := store.Stats()
	if jobs != 2 || size != 8 || store.Files() != 2 {
		t.Fatalf("statistics: %d jobs %d bytes %d files", jobs, size, store.Files())
	}
	for _, bad := range []struct {
		owner string
		data  []byte
		ttl   time.Duration
	}{{"", []byte("x"), time.Minute}, {"session:a", nil, time.Minute}, {"session:a", []byte("x"), 0}, {"session:a", []byte("x"), 2 * time.Hour}} {
		if _, err := store.Put(ctx, bad.owner, "images-v1", bad.data, bad.ttl); err == nil {
			t.Fatalf("invalid upload was accepted: %+v", bad)
		}
	}
}

func TestStartupPurgesLeftoversFromAPreviousRun(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "quarantine")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "stale-upload"), []byte("old"), 0o600)
	os.Mkdir(filepath.Join(dir, "nested"), 0o700)
	store, err := Open(Config{Dir: dir, Scope: "demo/test", Meta: NewMemoryMeta(), Now: time.Now})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if left := files(t, dir); len(left) != 0 {
		t.Fatalf("leftovers survived the start: %v", left)
	}
	if jobs, size := store.Stats(); jobs != 0 || size != 0 {
		t.Fatalf("statistics after a clean start: %d %d", jobs, size)
	}
	if _, err := Open(Config{Dir: "relative/path", Scope: "demo/test", Meta: NewMemoryMeta(), Now: time.Now}); err == nil {
		t.Fatal("a relative directory was accepted")
	}
	loose := filepath.Join(t.TempDir(), "loose")
	os.MkdirAll(loose, 0o755)
	if _, err := Open(Config{Dir: loose, Scope: "demo/test", Meta: NewMemoryMeta(), Now: time.Now}); err != nil {
		t.Fatalf("an existing directory must be tightened, not refused: %v", err)
	}
	if info, _ := os.Stat(loose); info.Mode().Perm() != 0o700 {
		t.Fatalf("existing directory was not tightened: %v", info.Mode())
	}
}

func TestJobsAreSharedThroughTheMetaStoreButFilesStayLocal(t *testing.T) {
	meta := NewMemoryMeta()
	first, _, firstDir := open(t, Config{Meta: meta})
	second, _, secondDir := open(t, Config{Meta: meta})
	ctx := context.Background()
	job, _ := first.Put(ctx, "session:a", "images-v1", []byte("data"), time.Minute)
	view, found, err := second.Get(ctx, job.ID, "session:a")
	if err != nil || !found || view.State != StateQueued {
		t.Fatalf("another agent cannot answer the status query: %+v %v %v", view, found, err)
	}
	if _, _, err := second.Take(ctx, job.ID); !errors.Is(err, ErrNotQueued) {
		t.Fatalf("another agent processed a file it does not hold: %v", err)
	}
	if len(files(t, firstDir)) != 1 || len(files(t, secondDir)) != 0 {
		t.Fatal("the held file left the agent that received it")
	}
	first.Take(ctx, job.ID)
	first.Finish(ctx, job.ID, StateForwarded, "", 201)
	if view, _, _ := second.Get(ctx, job.ID, "session:a"); view.State != StateForwarded || view.OriginStatus != 201 {
		t.Fatalf("result is not visible on the other agent: %+v", view)
	}
	other, _, _ := open(t, Config{Meta: meta, Scope: "other/test"})
	if _, found, _ := other.Get(ctx, job.ID, "session:a"); found {
		t.Fatal("another tenant's agent can read the job")
	}
}

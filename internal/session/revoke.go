package session

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

var refShape = regexp.MustCompile(`^[a-f0-9]{64}$`)

type Revocations interface {
	Revoke(ctx context.Context, tenant, environment, ref string, until time.Time) error
	Listed(ctx context.Context, tenant, environment string, now time.Time) (map[string]time.Time, error)
	Changes(ctx context.Context, tenant, environment string) (<-chan struct{}, error)
}

func valid(tenant, environment, ref string) error {
	if tenant == "" || environment == "" || !refShape.MatchString(ref) {
		return errors.New("invalid scope or alias for session revocation")
	}
	return nil
}

type MemoryRevocations struct {
	mu      sync.Mutex
	items   map[string]map[string]time.Time
	waiters map[string][]chan struct{}
}

func NewMemoryRevocations() *MemoryRevocations {
	return &MemoryRevocations{items: map[string]map[string]time.Time{}, waiters: map[string][]chan struct{}{}}
}

func (m *MemoryRevocations) Revoke(_ context.Context, tenant, environment, ref string, until time.Time) error {
	if err := valid(tenant, environment, ref); err != nil {
		return err
	}
	key := tenant + "/" + environment
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.items[key] == nil {
		m.items[key] = map[string]time.Time{}
	}
	if until.After(m.items[key][ref]) {
		m.items[key][ref] = until
	}
	for _, waiter := range m.waiters[key] {
		select {
		case waiter <- struct{}{}:
		default:
		}
	}
	return nil
}

func (m *MemoryRevocations) Listed(_ context.Context, tenant, environment string, now time.Time) (map[string]time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]time.Time{}
	for ref, until := range m.items[tenant+"/"+environment] {
		if until.After(now) {
			out[ref] = until
		}
	}
	return out, nil
}

func (m *MemoryRevocations) Changes(ctx context.Context, tenant, environment string) (<-chan struct{}, error) {
	key := tenant + "/" + environment
	out := make(chan struct{}, 1)
	m.mu.Lock()
	m.waiters[key] = append(m.waiters[key], out)
	m.mu.Unlock()
	go func() {
		<-ctx.Done()
		m.mu.Lock()
		defer m.mu.Unlock()
		list := m.waiters[key]
		for index, waiter := range list {
			if waiter == out {
				m.waiters[key] = append(list[:index], list[index+1:]...)
				break
			}
		}
		close(out)
	}()
	return out, nil
}

type RedisRevocations struct {
	client redis.UniversalClient
}

func NewRedisRevocations(client redis.UniversalClient) *RedisRevocations {
	return &RedisRevocations{client: client}
}

func revokedKey(tenant, environment string) string {
	return "ses:{" + tenant + "/" + environment + "}:revoked"
}

var revokeScript = redis.NewScript(`
local current = redis.call('ZSCORE', KEYS[1], ARGV[1])
if not current or tonumber(current) < tonumber(ARGV[2]) then
  redis.call('ZADD', KEYS[1], ARGV[2], ARGV[1])
end
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[3])
redis.call('PEXPIRE', KEYS[1], 172800000)
redis.call('PUBLISH', KEYS[2], '1')
return 1
`)

func (r *RedisRevocations) Revoke(ctx context.Context, tenant, environment, ref string, until time.Time) error {
	if err := valid(tenant, environment, ref); err != nil {
		return err
	}
	key := revokedKey(tenant, environment)
	stale := until.Add(-48 * time.Hour).UnixMilli()
	return revokeScript.Run(ctx, r.client, []string{key, key + ":changes"}, ref, until.UnixMilli(), stale).Err()
}

func (r *RedisRevocations) Listed(ctx context.Context, tenant, environment string, now time.Time) (map[string]time.Time, error) {
	rows, err := r.client.ZRangeByScoreWithScores(ctx, revokedKey(tenant, environment), &redis.ZRangeBy{Min: "(" + strconv.FormatInt(now.UnixMilli(), 10), Max: "+inf"}).Result()
	if err != nil {
		return nil, err
	}
	out := make(map[string]time.Time, len(rows))
	for _, row := range rows {
		if ref, ok := row.Member.(string); ok {
			out[ref] = time.UnixMilli(int64(row.Score))
		}
	}
	return out, nil
}

func (r *RedisRevocations) Changes(ctx context.Context, tenant, environment string) (<-chan struct{}, error) {
	sub := r.client.Subscribe(ctx, revokedKey(tenant, environment)+":changes")
	if _, err := sub.Receive(ctx); err != nil {
		sub.Close()
		return nil, err
	}
	out := make(chan struct{}, 1)
	go func() {
		defer close(out)
		defer sub.Close()
		messages := sub.Channel()
		for {
			select {
			case <-ctx.Done():
				return
			case _, open := <-messages:
				if !open {
					return
				}
				select {
				case out <- struct{}{}:
				default:
				}
			}
		}
	}()
	return out, nil
}

type Denylist struct {
	current atomic.Pointer[map[string]int64]
	mu      sync.Mutex
}

func NewDenylist() *Denylist {
	d := &Denylist{}
	empty := map[string]int64{}
	d.current.Store(&empty)
	return d
}

func (d *Denylist) Revoked(ref string, now time.Time) bool {
	until, found := (*d.current.Load())[ref]
	return found && now.UnixMilli() < until
}

func (d *Denylist) Add(ref string, until time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	old := *d.current.Load()
	next := make(map[string]int64, len(old)+1)
	for key, value := range old {
		next[key] = value
	}
	if until.UnixMilli() > next[ref] {
		next[ref] = until.UnixMilli()
	}
	d.current.Store(&next)
}

func (d *Denylist) replace(items map[string]time.Time) {
	next := make(map[string]int64, len(items))
	for ref, until := range items {
		next[ref] = until.UnixMilli()
	}
	d.mu.Lock()
	d.current.Store(&next)
	d.mu.Unlock()
}

func (d *Denylist) Refresh(ctx context.Context, store Revocations, tenant, environment string, now time.Time) error {
	items, err := store.Listed(ctx, tenant, environment, now)
	if err != nil {
		return err
	}
	d.replace(items)
	return nil
}

func (d *Denylist) Run(ctx context.Context, store Revocations, tenant, environment string, every time.Duration, now func() time.Time) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	var changes <-chan struct{}
	for {
		if changes == nil {
			if opened, err := store.Changes(ctx, tenant, environment); err == nil {
				changes = opened
			}
		}
		limited, cancel := context.WithTimeout(ctx, 2*time.Second)
		d.Refresh(limited, store, tenant, environment, now())
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case _, open := <-changes:
			if !open {
				changes = nil
			}
		}
	}
}

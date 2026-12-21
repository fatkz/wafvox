package guard

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

type Evidence struct {
	IP        string    `json:"ip"`
	Dedicated bool      `json:"dedicated"`
	Note      string    `json:"note"`
	By        string    `json:"by"`
	At        time.Time `json:"at"`
	Until     time.Time `json:"until"`
}

type EvidenceStore interface {
	Put(ctx context.Context, tenant, environment string, item Evidence) error
	Get(ctx context.Context, tenant, environment, ip string, now time.Time) (Evidence, bool, error)
	Delete(ctx context.Context, tenant, environment, ip string) error
	List(ctx context.Context, tenant, environment string, now time.Time) ([]Evidence, error)
}

func (e Evidence) valid() error {
	addr, err := netip.ParseAddr(e.IP)
	if err != nil || addr.Zone() != "" || addr.String() != e.IP {
		return errors.New("invalid evidence address")
	}
	if len(e.Note) < 5 || len(e.Note) > 250 || e.By == "" || len(e.By) > 128 {
		return errors.New("invalid evidence note or recorder")
	}
	if !e.Until.After(e.At) || e.Until.Sub(e.At) > 7*24*time.Hour {
		return errors.New("invalid evidence duration")
	}
	return nil
}

type MemoryEvidence struct {
	mu    sync.Mutex
	items map[string]Evidence
}

func NewMemoryEvidence() *MemoryEvidence {
	return &MemoryEvidence{items: map[string]Evidence{}}
}

func (m *MemoryEvidence) Put(_ context.Context, tenant, environment string, item Evidence) error {
	if err := item.valid(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[tenant+"/"+environment+"/"+item.IP] = item
	return nil
}

func (m *MemoryEvidence) Get(_ context.Context, tenant, environment, ip string, now time.Time) (Evidence, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := m.items[tenant+"/"+environment+"/"+ip]
	if !ok || !now.Before(item.Until) {
		return Evidence{}, false, nil
	}
	return item, true, nil
}

func (m *MemoryEvidence) Delete(_ context.Context, tenant, environment, ip string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.items, tenant+"/"+environment+"/"+ip)
	return nil
}

func (m *MemoryEvidence) List(_ context.Context, tenant, environment string, now time.Time) ([]Evidence, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Evidence{}
	prefix := tenant + "/" + environment + "/"
	for key, item := range m.items {
		if len(key) > len(prefix) && key[:len(prefix)] == prefix && now.Before(item.Until) {
			out = append(out, item)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out, nil
}

type RedisEvidence struct {
	client redis.UniversalClient
}

func NewRedisEvidence(client redis.UniversalClient) *RedisEvidence {
	return &RedisEvidence{client: client}
}

func evidenceKey(tenant, environment string) string {
	return "enf:{" + tenant + "/" + environment + "}:evidence"
}

func (r *RedisEvidence) Put(ctx context.Context, tenant, environment string, item Evidence) error {
	if err := item.valid(); err != nil {
		return err
	}
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	key := evidenceKey(tenant, environment)
	pipe := r.client.TxPipeline()
	pipe.HSet(ctx, key, item.IP, data)
	pipe.Expire(ctx, key, 14*24*time.Hour)
	_, err = pipe.Exec(ctx)
	return err
}

func (r *RedisEvidence) Get(ctx context.Context, tenant, environment, ip string, now time.Time) (Evidence, bool, error) {
	data, err := r.client.HGet(ctx, evidenceKey(tenant, environment), ip).Bytes()
	if errors.Is(err, redis.Nil) {
		return Evidence{}, false, nil
	}
	if err != nil {
		return Evidence{}, false, err
	}
	var item Evidence
	if err := json.Unmarshal(data, &item); err != nil {
		return Evidence{}, false, err
	}
	if !now.Before(item.Until) {
		return Evidence{}, false, nil
	}
	return item, true, nil
}

func (r *RedisEvidence) Delete(ctx context.Context, tenant, environment, ip string) error {
	return r.client.HDel(ctx, evidenceKey(tenant, environment), ip).Err()
}

func (r *RedisEvidence) List(ctx context.Context, tenant, environment string, now time.Time) ([]Evidence, error) {
	rows, err := r.client.HGetAll(ctx, evidenceKey(tenant, environment)).Result()
	if err != nil {
		return nil, err
	}
	out := []Evidence{}
	for _, data := range rows {
		var item Evidence
		if json.Unmarshal([]byte(data), &item) == nil && now.Before(item.Until) {
			out = append(out, item)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out, nil
}

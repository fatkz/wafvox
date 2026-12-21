package registry

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"wafcore/internal/ids"
	"wafcore/internal/waf"
)

type Automation struct {
	Enabled         bool     `json:"enabled"`
	MaxNewPerMinute int      `json:"max_new_per_minute,omitempty"`
	Exceptions      []string `json:"exceptions,omitempty"`
	Severity        string   `json:"severity,omitempty"`
	WindowSeconds   int      `json:"window_seconds,omitempty"`
	Threshold       int      `json:"threshold,omitempty"`
	DistinctSignals int      `json:"distinct_signals,omitempty"`
	TTLSeconds      int      `json:"ttl_seconds,omitempty"`
}

type Entry struct {
	Config       waf.Config       `json:"config"`
	Automation   Automation       `json:"automation"`
	Account      string           `json:"account,omitempty"`
	Capabilities waf.Capabilities `json:"capabilities"`
	Endpoint     string           `json:"endpoint,omitempty"`
	UpdatedAt    time.Time        `json:"updated_at"`
}

func (e Entry) Validate() error {
	if err := e.Config.Validate(); err != nil {
		return err
	}
	if e.Automation.MaxNewPerMinute < 0 || e.Automation.MaxNewPerMinute > 60 || len(e.Automation.Exceptions) > 256 || !e.Automation.valid() {
		return errors.New("automation limit is invalid")
	}
	for _, item := range e.Automation.Exceptions {
		if _, err := netip.ParsePrefix(item); err != nil {
			if _, err := netip.ParseAddr(item); err != nil {
				return errors.New("automation exception is invalid")
			}
		}
	}
	return nil
}

func (e Entry) Excepted(ip netip.Addr) bool {
	for _, item := range e.Automation.Exceptions {
		if prefix, err := netip.ParsePrefix(item); err == nil && prefix.Contains(ip) {
			return true
		}
		if addr, err := netip.ParseAddr(item); err == nil && addr == ip {
			return true
		}
	}
	return false
}

func (e Entry) Covers(host, method, path string) bool {
	return e.Config.Scope.Host == host && e.Config.Scope.Method == method && e.Config.Scope.Path == path
}

type Store interface {
	Put(ctx context.Context, tenant, environment string, entry Entry) error
	Remove(ctx context.Context, tenant, environment, id string) error
	Get(ctx context.Context, tenant, environment, id string) (Entry, bool, error)
	List(ctx context.Context, tenant, environment string) ([]Entry, error)
	Admit(ctx context.Context, tenant, environment, id string, limit int, now time.Time) (bool, error)
	Call(ctx context.Context, tenant, environment, kind string, payload any, timeout time.Duration) (json.RawMessage, string, error)
	Serve(ctx context.Context, tenant, environment string, wait time.Duration, handle Handler) (bool, error)
}

type Handler func(ctx context.Context, kind string, payload json.RawMessage) (any, string)

var ErrNoWorker = errors.New("WAF worker did not respond")

type request struct {
	ID       string          `json:"id"`
	Kind     string          `json:"kind"`
	Payload  json.RawMessage `json:"payload"`
	Deadline int64           `json:"deadline"`
}

type response struct {
	Code   string          `json:"code,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

func sorted(items []Entry) []Entry {
	sort.Slice(items, func(i, j int) bool { return items[i].Config.ID < items[j].Config.ID })
	return items
}

type MemoryStore struct {
	mu      sync.Mutex
	entries map[string]map[string]Entry
	queues  map[string]chan request
	answers map[string]chan response
	admits  map[string]int
	marks   map[string][]Mark
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{entries: map[string]map[string]Entry{}, queues: map[string]chan request{}, answers: map[string]chan response{}, admits: map[string]int{}}
}

func (m *MemoryStore) Admit(_ context.Context, tenant, environment, id string, limit int, now time.Time) (bool, error) {
	if limit <= 0 {
		return true, nil
	}
	key := tenant + "/" + environment + "/" + id + "/" + strconv.FormatInt(now.Unix()/60, 10)
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.admits) > 4096 {
		m.admits = map[string]int{}
	}
	m.admits[key]++
	return m.admits[key] <= limit, nil
}

func (m *MemoryStore) queue(key string) chan request {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.queues[key] == nil {
		m.queues[key] = make(chan request, 64)
	}
	return m.queues[key]
}

func (m *MemoryStore) Put(_ context.Context, tenant, environment string, entry Entry) error {
	if err := entry.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenant + "/" + environment
	if m.entries[key] == nil {
		m.entries[key] = map[string]Entry{}
	}
	m.entries[key][entry.Config.ID] = entry
	return nil
}

func (m *MemoryStore) Remove(_ context.Context, tenant, environment, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries[tenant+"/"+environment], id)
	return nil
}

func (m *MemoryStore) Get(_ context.Context, tenant, environment, id string) (Entry, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.entries[tenant+"/"+environment][id]
	return entry, ok, nil
}

func (m *MemoryStore) List(_ context.Context, tenant, environment string) ([]Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Entry{}
	for _, entry := range m.entries[tenant+"/"+environment] {
		out = append(out, entry)
	}
	return sorted(out), nil
}

func (m *MemoryStore) Call(ctx context.Context, tenant, environment, kind string, payload any, timeout time.Duration) (json.RawMessage, string, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, "", err
	}
	req := request{ID: ids.New("rpc_"), Kind: kind, Payload: data, Deadline: time.Now().Add(timeout).UnixMilli()}
	answer := make(chan response, 1)
	m.mu.Lock()
	m.answers[req.ID] = answer
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.answers, req.ID)
		m.mu.Unlock()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case m.queue(tenant + "/" + environment) <- req:
	case <-timer.C:
		return nil, "", ErrNoWorker
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
	select {
	case out := <-answer:
		return out.Result, out.Code, nil
	case <-timer.C:
		return nil, "", ErrNoWorker
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
}

func (m *MemoryStore) Serve(ctx context.Context, tenant, environment string, wait time.Duration, handle Handler) (bool, error) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case req := <-m.queue(tenant + "/" + environment):
		if time.Now().UnixMilli() > req.Deadline {
			return true, nil
		}
		result, code := handle(ctx, req.Kind, req.Payload)
		data, err := json.Marshal(result)
		if err != nil {
			code, data = "RESULT_INVALID", nil
		}
		m.mu.Lock()
		answer := m.answers[req.ID]
		m.mu.Unlock()
		if answer != nil {
			answer <- response{Code: code, Result: data}
		}
		return true, nil
	case <-timer.C:
		return false, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

type RedisStore struct {
	client redis.UniversalClient
}

func NewRedisStore(client redis.UniversalClient) *RedisStore {
	return &RedisStore{client: client}
}

func prefix(tenant, environment string) string {
	return "wc:{" + tenant + "/" + environment + "}:"
}

func (r *RedisStore) Put(ctx context.Context, tenant, environment string, entry Entry) error {
	if err := entry.Validate(); err != nil {
		return err
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	return r.client.HSet(ctx, prefix(tenant, environment)+"connectors", entry.Config.ID, data).Err()
}

func (r *RedisStore) Remove(ctx context.Context, tenant, environment, id string) error {
	return r.client.HDel(ctx, prefix(tenant, environment)+"connectors", id).Err()
}

func (r *RedisStore) Get(ctx context.Context, tenant, environment, id string) (Entry, bool, error) {
	data, err := r.client.HGet(ctx, prefix(tenant, environment)+"connectors", id).Bytes()
	if errors.Is(err, redis.Nil) {
		return Entry{}, false, nil
	}
	if err != nil {
		return Entry{}, false, err
	}
	var entry Entry
	if err := json.Unmarshal(data, &entry); err != nil {
		return Entry{}, false, err
	}
	return entry, true, nil
}

func (r *RedisStore) List(ctx context.Context, tenant, environment string) ([]Entry, error) {
	rows, err := r.client.HGetAll(ctx, prefix(tenant, environment)+"connectors").Result()
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(rows))
	for _, data := range rows {
		var entry Entry
		if json.Unmarshal([]byte(data), &entry) == nil {
			out = append(out, entry)
		}
	}
	return sorted(out), nil
}

var admitScript = redis.NewScript(`
local n = redis.call('INCR', KEYS[1])
if n == 1 then
  redis.call('EXPIRE', KEYS[1], 180)
end
return n
`)

func (r *RedisStore) Admit(ctx context.Context, tenant, environment, id string, limit int, now time.Time) (bool, error) {
	if limit <= 0 {
		return true, nil
	}
	count, err := admitScript.Run(ctx, r.client, []string{prefix(tenant, environment) + "rate:" + id + ":" + strconv.FormatInt(now.Unix()/60, 10)}).Int()
	if err != nil {
		return false, err
	}
	return count <= limit, nil
}

func (r *RedisStore) Call(ctx context.Context, tenant, environment, kind string, payload any, timeout time.Duration) (json.RawMessage, string, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, "", err
	}
	req := request{ID: ids.New("rpc_"), Kind: kind, Payload: data, Deadline: time.Now().Add(timeout).UnixMilli()}
	encoded, err := json.Marshal(req)
	if err != nil {
		return nil, "", err
	}
	p := prefix(tenant, environment)
	pipe := r.client.TxPipeline()
	pipe.LPush(ctx, p+"rpc", encoded)
	pipe.LTrim(ctx, p+"rpc", 0, 255)
	pipe.Expire(ctx, p+"rpc", 10*time.Minute)
	if _, err := pipe.Exec(ctx); err != nil {
		return nil, "", err
	}
	reply, err := r.client.BLPop(ctx, timeout, p+"rpc:"+req.ID).Result()
	if errors.Is(err, redis.Nil) {
		return nil, "", ErrNoWorker
	}
	if err != nil {
		return nil, "", err
	}
	var out response
	if len(reply) != 2 || json.Unmarshal([]byte(reply[1]), &out) != nil {
		return nil, "", errors.New("WAF worker response could not be read")
	}
	return out.Result, out.Code, nil
}

func (r *RedisStore) Serve(ctx context.Context, tenant, environment string, wait time.Duration, handle Handler) (bool, error) {
	p := prefix(tenant, environment)
	reply, err := r.client.BRPop(ctx, wait, p+"rpc").Result()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var req request
	if len(reply) != 2 || json.Unmarshal([]byte(reply[1]), &req) != nil || time.Now().UnixMilli() > req.Deadline {
		return true, nil
	}
	result, code := handle(ctx, req.Kind, req.Payload)
	data, err := json.Marshal(result)
	if err != nil {
		code, data = "RESULT_INVALID", nil
	}
	encoded, _ := json.Marshal(response{Code: code, Result: data})
	pipe := r.client.TxPipeline()
	pipe.LPush(ctx, p+"rpc:"+req.ID, encoded)
	pipe.Expire(ctx, p+"rpc:"+req.ID, time.Minute)
	_, err = pipe.Exec(ctx)
	return true, err
}

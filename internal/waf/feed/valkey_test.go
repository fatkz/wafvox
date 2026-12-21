//go:build valkey

package feed_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"wafcore/internal/waf"
	"wafcore/internal/waf/feed"
	"wafcore/internal/waf/feed/storetest"
)

func valkey(t testing.TB) *redis.Client {
	t.Helper()
	addr := os.Getenv("REDIS_ADDR")
	if addr == "" {
		t.Fatalf("REDIS_ADDR environment variable is not set")
	}
	secret, err := os.ReadFile(filepath.Join(os.Getenv("SECRETS_DIR"), "redis_password"))
	if err != nil {
		t.Fatalf("Valkey password could not be read: %v", err)
	}
	client := redis.NewClient(&redis.Options{Addr: addr, Password: strings.TrimSpace(string(secret))})
	t.Cleanup(func() { client.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.Ping(ctx).Err(); err != nil {
		t.Fatalf("Valkey connection could not be established: %v", err)
	}
	return client
}

type registry struct {
	mu    sync.Mutex
	names []string
}

func (r *registry) unique(prefix string) string {
	name := unique(prefix)
	r.mu.Lock()
	r.names = append(r.names, name)
	r.mu.Unlock()
	return name
}

func (r *registry) sweep(t testing.TB, client *redis.Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	r.mu.Lock()
	mine := make(map[string]bool, len(r.names))
	for _, name := range r.names {
		mine[name] = true
	}
	r.mu.Unlock()
	var cursor uint64
	removed := 0
	for {
		keys, next, err := client.Scan(ctx, cursor, "wf:{*", 1000).Result()
		if err != nil {
			t.Fatalf("test keys could not be scanned: %v", err)
		}
		var doomed []string
		for _, key := range keys {
			end := strings.IndexByte(key, '}')
			if end < 0 {
				continue
			}
			for name := range mine {
				if strings.Contains(key[:end], name) {
					doomed = append(doomed, key)
					break
				}
			}
		}
		if len(doomed) > 0 {
			if err := client.Unlink(ctx, doomed...).Err(); err != nil {
				t.Fatalf("test keys could not be deleted: %v", err)
			}
			removed += len(doomed)
		}
		if cursor = next; cursor == 0 {
			break
		}
	}
	if removed == 0 {
		t.Errorf("no test key was created on Valkey")
	}
}

func TestValkeyStore(t *testing.T) {
	client := valkey(t)
	names := &registry{}
	t.Cleanup(func() { names.sweep(t, client) })
	storetest.Run(t, storetest.Harness{
		Store:  feed.NewRedisStore(client),
		Unique: names.unique,
		Reopen: func() feed.Store { return feed.NewRedisStore(valkey(t)) },
	})
}

func TestValkeyKeysExpireOnlyAsGarbageCollection(t *testing.T) {
	client := valkey(t)
	names := &registry{}
	t.Cleanup(func() { names.sweep(t, client) })
	tenant, environment := names.unique("tenant"), names.unique("environment")
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	pub := feed.New(feed.NewRedisStore(client), tenant, environment, func() time.Time { return now })
	ctx := context.Background()
	addr := netip.MustParseAddr("192.0.2.25")
	if _, err := pub.Put(ctx, "block_list", addr, "wafvox:demo/test act_1"); err != nil {
		t.Fatalf("address could not be published: %v", err)
	}
	if _, err := pub.Drop(ctx, "block_list", addr); err != nil {
		t.Fatalf("address could not be removed: %v", err)
	}
	store := feed.NewRedisStore(client)
	if err := store.Fetched(ctx, feed.Space{Tenant: tenant, Environment: environment}, "block_list", waf.FeedFetch{Device: "fw-ist-1", Version: 2, At: now}); err != nil {
		t.Fatalf("download could not be recorded: %v", err)
	}
	keys, err := client.Keys(ctx, "wf:{"+tenant+"/"+environment+"}:*").Result()
	if err != nil || len(keys) != 3 {
		t.Fatalf("the three expected keys are missing: %v error=%v", keys, err)
	}
	for _, key := range keys {
		ttl, err := client.TTL(ctx, key).Result()
		if err != nil || ttl < 399*24*time.Hour || ttl > 400*24*time.Hour {
			t.Fatalf("time to live for %s is %s, error=%v", key, ttl, err)
		}
	}
}

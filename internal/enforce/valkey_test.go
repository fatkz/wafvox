//go:build valkey

package enforce_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"wafcore/internal/enforce"
	"wafcore/internal/enforce/storetest"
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
		keys, next, err := client.Scan(ctx, cursor, "enf:{*", 1000).Result()
		if err != nil {
			t.Fatalf("test keys could not be scanned: %v", err)
		}
		var doomed []string
		for _, key := range keys {
			end := strings.IndexByte(key, '}')
			if end < 0 {
				continue
			}
			for _, part := range strings.Split(key[len("enf:{"):end], "/") {
				if mine[part] {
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
		t.Errorf("no test keys were created on Valkey")
	}
}

func TestValkeyStore(t *testing.T) {
	client := valkey(t)
	names := &registry{}
	t.Cleanup(func() { names.sweep(t, client) })
	storetest.Run(t, storetest.Harness{
		Store:  enforce.NewRedisStore(client),
		Unique: names.unique,
		Reopen: func() enforce.Store { return enforce.NewRedisStore(valkey(t)) },
	})
}

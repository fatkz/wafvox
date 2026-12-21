package kit

import (
	"bytes"
	"context"
	"crypto/tls"
	"path/filepath"
	"strings"
	"testing"

	"github.com/redis/go-redis/v9"

	"wafcore/internal/tlsx"
)

func Identity(t testing.TB, serverName, role string) *tls.Config {
	t.Helper()
	cfg, err := tlsx.Client(filepath.Join(Env(t, "SECRETS_DIR"), "identities", role), serverName, true)
	Infra(t, err, role+" identity")
	return cfg
}

func APIURLs(t testing.TB) []string {
	t.Helper()
	return strings.Split(Env(t, "AGENT_API_URLS"), ",")
}

func API(t testing.TB, role, base, method, path string, body []byte) Reply {
	t.Helper()
	cfg := TLS(t, "agent", false)
	if role != "" {
		cfg = Identity(t, "agent", role)
	}
	var reader *bytes.Reader
	req := Request(t, method, base+path, nil)
	if body != nil {
		reader = bytes.NewReader(body)
		req = Request(t, method, base+path, reader)
		req.Header.Set("Content-Type", "application/json")
	}
	return Do(t, Client(cfg), req)
}

func Admin(t testing.TB, index int, method, path string, body []byte) Reply {
	t.Helper()
	bases := adminURLs(t)
	req := Request(t, method, bases[index%len(bases)]+path, nil)
	if body != nil {
		req = Request(t, method, bases[index%len(bases)]+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	return Do(t, adminClient(t), req)
}

func Redis(t testing.TB) *redis.Client {
	t.Helper()
	client := redis.NewClient(&redis.Options{Addr: Env(t, "REDIS_ADDR"), Password: Secret(t, "redis_password")})
	t.Cleanup(func() { client.Close() })
	Infra(t, client.Ping(context.Background()).Err(), "state store")
	return client
}

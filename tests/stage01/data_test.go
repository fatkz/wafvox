package stage01

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/redis/go-redis/v9"

	"wafcore/internal/store"
	"wafcore/tests/kit"
)

func appConn(t *testing.T) (*pgx.Conn, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	conn, err := store.Connect(ctx, store.Config{Host: kit.Env(t, "PGHOST"), Database: kit.Env(t, "PGDATABASE"), User: store.AppRole, Password: kit.Secret(t, "app_password")})
	kit.Infra(t, err, "database connection")
	t.Cleanup(func() { conn.Close(context.Background()) })
	return conn, ctx
}

func sqlState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func TestMigrationsAreRecordedInOrder(t *testing.T) {
	conn, ctx := appConn(t)
	rows, err := conn.Query(ctx, "SELECT version, name, checksum FROM waf.schema_migrations ORDER BY version")
	if err != nil {
		t.Fatalf("could not read the migration records: %v", err)
	}
	defer rows.Close()
	want := 1
	digest := regexp.MustCompile(`^[a-f0-9]{64}$`)
	for rows.Next() {
		var version int
		var name, checksum string
		if err := rows.Scan(&version, &name, &checksum); err != nil {
			t.Fatalf("could not read the migration row: %v", err)
		}
		if version != want || name == "" || !digest.MatchString(checksum) {
			t.Fatalf("unexpected migration record: %d %q %q", version, name, checksum)
		}
		want++
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("could not read the migration records: %v", err)
	}
	if want == 1 {
		t.Fatal("no migration has been applied")
	}
}

func TestInstallationIdentityIsSingleRow(t *testing.T) {
	conn, ctx := appConn(t)
	var count int
	var id string
	if err := conn.QueryRow(ctx, "SELECT count(*), coalesce(min(install_id::text), '') FROM waf.installation").Scan(&count, &id); err != nil {
		t.Fatalf("could not read the installation identity: %v", err)
	}
	if count != 1 || len(id) != 36 {
		t.Fatalf("unexpected installation identity: %d %q", count, id)
	}
}

func TestApplicationRoleIsRestricted(t *testing.T) {
	conn, ctx := appConn(t)
	var super, createRole, createDB, bypass, replication bool
	if err := conn.QueryRow(ctx, "SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolreplication FROM pg_roles WHERE rolname = current_user").Scan(&super, &createRole, &createDB, &bypass, &replication); err != nil {
		t.Fatalf("could not read the role attributes: %v", err)
	}
	if super || createRole || createDB || bypass || replication {
		t.Fatalf("application role is over-privileged: %v %v %v %v %v", super, createRole, createDB, bypass, replication)
	}
	denied := []string{
		"CREATE TABLE waf.forbidden (id int)",
		"CREATE TABLE public.forbidden (id int)",
		"INSERT INTO waf.installation DEFAULT VALUES",
		"UPDATE waf.installation SET created_at = now()",
		"DELETE FROM waf.schema_migrations",
		"DROP TABLE waf.installation",
	}
	for _, statement := range denied {
		_, err := conn.Exec(ctx, statement)
		if state := sqlState(err); state != "42501" {
			t.Errorf("expected a permission denial for %q, got %q (%v)", statement, state, err)
		}
	}
}

func redisClient(t *testing.T, password string) (*redis.Client, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	client := redis.NewClient(&redis.Options{Addr: kit.Env(t, "REDIS_ADDR"), Password: password, DialTimeout: 5 * time.Second, MaxRetries: -1, DisableIdentity: true})
	t.Cleanup(func() { client.Close() })
	return client, ctx
}

func TestStateStoreRejectsUnauthenticatedCommands(t *testing.T) {
	client, ctx := redisClient(t, "")
	err := client.Get(ctx, "anything").Err()
	if err == nil || !strings.Contains(err.Error(), "NOAUTH") {
		t.Fatalf("unauthenticated command was not rejected: %v", err)
	}
}

func TestStateStoreAcceptsPasswordAndPersists(t *testing.T) {
	client, ctx := redisClient(t, kit.Secret(t, "redis_password"))
	kit.Infra(t, client.Ping(ctx).Err(), "state store")
	values, err := client.ConfigGet(ctx, "appendonly").Result()
	kit.Infra(t, err, "state store setting")
	if values["appendonly"] != "yes" {
		t.Fatalf("append-only log is off: %v", values)
	}
	policy, err := client.ConfigGet(ctx, "maxmemory-policy").Result()
	kit.Infra(t, err, "state store setting")
	if policy["maxmemory-policy"] != "noeviction" {
		t.Fatalf("memory policy allows counter loss: %v", policy)
	}
}

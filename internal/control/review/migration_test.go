package review

import (
	"bytes"
	"context"
	"encoding/hex"
	"io/fs"
	"log/slog"
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/migrations"
)

const checkViolation = "23514"

func connectionMigration(t *testing.T) string {
	t.Helper()
	text, err := fs.ReadFile(migrations.FS, "0023_ai_connections.sql")
	if err != nil {
		t.Fatalf("migration could not be read: %v", err)
	}
	return string(text)
}

func TestConnectionMigrationChangesNothingOutsideItsSchema(t *testing.T) {
	text := connectionMigration(t)
	for _, needed := range []string{
		"CREATE TABLE waf.ai_connections", "ENABLE ROW LEVEL SECURITY", "CREATE POLICY tenant ON waf.ai_connections TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org())",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON waf.ai_connections TO waf_app", "'local', 'celeris', 'openai_compatible'",
	} {
		if !strings.Contains(text, needed) {
			t.Errorf("the migration should contain %q", needed)
		}
	}
	if forbidden := regexp.MustCompile(`(?i)\b(ROLE|DATABASE|EXTENSION|TABLESPACE|DROP TABLE|TRUNCATE|DELETE FROM|UPDATE waf)\b`).FindString(text); forbidden != "" {
		t.Errorf("the migration must not change cluster-wide state or existing rows: %q", forbidden)
	}
	if strings.Count(text, "sealed_key") < 3 || strings.Contains(strings.ToLower(text), "api_key text") {
		t.Error("the key must only be stored as a sealed value")
	}
}

func (f *fixture) raw(org, query string, args ...any) string {
	f.t.Helper()
	out := ""
	ctx := context.Background()
	err := f.app.Tx(ctx, org, "", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var text string
			if err := rows.Scan(&text); err != nil {
				return err
			}
			out += text + "\n"
		}
		return rows.Err()
	})
	if err != nil {
		f.t.Fatalf("query failed: %v", err)
	}
	return out
}

func TestPostgresConnectionMigrationConstraintsAndSealedColumn(t *testing.T) {
	f := postgresFixture(t)
	ctx := context.Background()
	for provider, want := range map[string]string{"local": "", "celeris": "", "openai_compatible": "", "azure": checkViolation, "": checkViolation} {
		if _, code := f.exec(f.orgA, `INSERT INTO waf.ai_settings (org_id, provider, limits) VALUES ($1, $2, '{}'::jsonb)
			ON CONFLICT (org_id) DO UPDATE SET provider = excluded.provider`, f.orgA, provider); code != want {
			t.Errorf("provider %q in the settings ended with state %q, expected %q", provider, code, want)
		}
	}
	refused := map[string]string{
		"a built-in connection without a key": `INSERT INTO waf.ai_connections (org_id, kind, updated_at) VALUES ($1, 'celeris', now())`,
		"a built-in connection with an address": `INSERT INTO waf.ai_connections (org_id, kind, address, sealed_key, key_updated_at, updated_at)
			VALUES ($1, 'celeris', 'https://elsewhere.example.net', decode(repeat('5a', 40), 'hex'), now(), now())`,
		"a custom endpoint over plain http": `INSERT INTO waf.ai_connections (org_id, kind, address, decision_model, draft_model, updated_at)
			VALUES ($1, 'openai_compatible', 'http://models.example.net/v1', 'm', 'm', now())`,
		"a custom endpoint without a model": `INSERT INTO waf.ai_connections (org_id, kind, address, updated_at) VALUES ($1, 'openai_compatible', 'https://models.example.net/v1', now())`,
		"an unknown kind":                   `INSERT INTO waf.ai_connections (org_id, kind, updated_at) VALUES ($1, 'azure', now())`,
		"a value too short to be sealed": `INSERT INTO waf.ai_connections (org_id, kind, address, decision_model, draft_model, sealed_key, key_updated_at, updated_at)
			VALUES ($1, 'openai_compatible', 'https://models.example.net/v1', 'm', 'm', decode('00', 'hex'), now(), now())`,
		"a key without its change time": `INSERT INTO waf.ai_connections (org_id, kind, address, decision_model, draft_model, sealed_key, updated_at)
			VALUES ($1, 'openai_compatible', 'https://models.example.net/v1', 'm', 'm', decode(repeat('5a', 40), 'hex'), now())`,
		"a negative price": `INSERT INTO waf.ai_connections (org_id, kind, address, decision_model, draft_model, input_price_nano, updated_at)
			VALUES ($1, 'openai_compatible', 'https://models.example.net/v1', 'm', 'm', -1, now())`,
	}
	for name, query := range refused {
		if _, code := f.exec(f.orgA, query, f.orgA); code != checkViolation {
			t.Errorf("%s ended with state %q, expected a refusal by a check constraint", name, code)
		}
	}
	if f.rows(f.orgA, "ai_connections") != 0 {
		t.Fatal("a refused row was stored")
	}
	secret := keyOf("q")
	outbound, err := NewOutbound(nil, &lookup{answers: map[string][][]netip.Addr{}, asked: map[string]int{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	logs := &lockedBuffer{}
	svc, err := New(Deps{
		Store: f.store, SealKey: bytes.Repeat([]byte{7}, 32), Outbound: outbound, Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Connect: func(ConnectionSpec) (Connected, error) { return Connected{}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	view, err := svc.SaveConnection(ctx, f.actorA, ProviderCompatible, ConnectionInput{Address: ptr("https://" + publicAddress + ":8443/v1"), DecisionModel: ptr("judge-small"), APIKey: ptr(secret)})
	if err != nil || !view.KeyStored || view.Revision != 1 {
		t.Fatalf("connection through the service on PostgreSQL: %+v %v", view, err)
	}
	stored := f.raw(f.orgA, "SELECT row_to_json(c)::text FROM waf.ai_connections c") + f.raw(f.orgA, "SELECT encode(sealed_key, 'escape') FROM waf.ai_connections") +
		f.raw(f.orgA, "SELECT row_to_json(a)::text FROM waf.audit_log a WHERE action LIKE 'ai.connection%'") + logs.String()
	if strings.Contains(stored, secret) || strings.Contains(stored, hex.EncodeToString([]byte(secret))) || !strings.Contains(stored, `"key": "replaced"`) && !strings.Contains(stored, `"key":"replaced"`) {
		t.Fatalf("the database must hold a sealed value and an audit entry without the key: %s", stored)
	}
	if size := strings.TrimSpace(f.raw(f.orgA, "SELECT octet_length(sealed_key)::text FROM waf.ai_connections")); size != "61" {
		t.Fatalf("the sealed column should be nonce, ciphertext and tag of the %d byte key, got %s bytes", len(secret), size)
	}
	if f.rows(f.orgB, "ai_connections") != 0 || f.raw(f.orgB, "SELECT row_to_json(a)::text FROM waf.audit_log a WHERE action LIKE 'ai.connection%'") != "" {
		t.Fatal("another organisation sees the connection or its audit entry")
	}
	if _, err := svc.SaveConnection(ctx, &core.Actor{Kind: "user", UserID: f.actorB.UserID, OrgID: f.orgB, Role: core.RoleAnalyst}, ProviderCompatible, ConnectionInput{}); CodeOf(err) != "PERMISSION_DENIED" {
		t.Fatalf("a reader changed a connection: %v", err)
	}
	read, err := svc.Connections(ctx, &core.Actor{Kind: "user", UserID: f.actorA.UserID, OrgID: f.orgA, Role: core.RoleAnalyst})
	if err != nil || read.Editable || len(read.Items) != 2 || !read.Items[1].KeyStored {
		t.Fatalf("a reader should see the stored state: %+v %v", read, err)
	}
	removed, err := svc.RemoveConnectionKey(ctx, f.actorA, ProviderCompatible)
	if err != nil || removed.KeyStored || strings.TrimSpace(f.raw(f.orgA, "SELECT (sealed_key IS NULL)::text FROM waf.ai_connections")) != "true" {
		t.Fatalf("a removed key must leave the column empty: %+v %v", removed, err)
	}
}

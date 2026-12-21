package events

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

const (
	sharedClient  = "203.0.113.77"
	sharedRoute   = "checkout"
	sharedSubject = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	sharedSession = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func setup(t *testing.T, exportMax int) (*core.App, *coretest.Clock, http.Handler) {
	t.Helper()
	app, clock := coretest.New(t)
	mux := http.NewServeMux()
	if exportMax == 0 {
		Register(mux, mux, app)
	} else {
		register(mux, mux, &service{app: app, cache: NewCache(summaryTTL, summaryEntries), exportMax: exportMax})
	}
	return app, clock, mux
}

func sample(request string, at time.Time) map[string]any {
	return map[string]any{
		"request_id": request, "decision_id": "dec-" + request, "route_id": sharedRoute, "policy_version": "v1", "mode": "enforce",
		"action": "allow", "would_action": "allow", "origin": "policy", "severity": "NONE", "reason_code": "POLICY_OK",
		"http_status": 200, "client_address": sharedClient, "session_ref": sharedSession, "subject_ref": sharedSubject, "at": at.Format(time.RFC3339),
	}
}

func with(event map[string]any, pairs ...any) map[string]any {
	for i := 0; i < len(pairs); i += 2 {
		event[pairs[i].(string)] = pairs[i+1]
	}
	return event
}

func requestID(n int) string {
	return fmt.Sprintf("req-shared-%06d", n)
}

func ingest(t *testing.T, h http.Handler, agent core.AgentIdentity, events ...map[string]any) coretest.Result {
	t.Helper()
	client := &coretest.Client{T: t, Handler: h, Serial: agent.Serial}
	return client.Do("POST", "/agent/v1/events", map[string]any{"events": events})
}

func mustIngest(t *testing.T, h http.Handler, agent core.AgentIdentity, events ...map[string]any) {
	t.Helper()
	got := ingest(t, h, agent, events...)
	var body struct {
		Accepted int `json:"accepted"`
	}
	got.JSON(t, &body)
	if got.Status != 202 || body.Accepted != len(events) {
		t.Fatalf("events were not accepted: %d %s", got.Status, got.Body)
	}
}

type page struct {
	Items      []eventView `json:"items"`
	NextBefore *int64      `json:"next_before"`
}

func list(t *testing.T, client *coretest.Client, org, query string) page {
	t.Helper()
	got := client.Do("GET", "/api/v1/orgs/"+org+"/events?"+query, nil)
	if got.Status != 200 {
		t.Fatalf("event list %q: %d %s", query, got.Status, got.Body)
	}
	var p page
	got.JSON(t, &p)
	return p
}

func summarize(t *testing.T, client *coretest.Client, org, query string) summaryView {
	t.Helper()
	got := client.Do("GET", "/api/v1/orgs/"+org+"/events/summary?"+query, nil)
	if got.Status != 200 {
		t.Fatalf("summary %q: %d %s", query, got.Status, got.Body)
	}
	var s summaryView
	got.JSON(t, &s)
	return s
}

type exportResult struct {
	ID        string    `json:"id"`
	RowCount  int       `json:"row_count"`
	ExpiresAt time.Time `json:"expires_at"`
}

func export(t *testing.T, client *coretest.Client, app *core.App, org, format, environment string) (exportResult, coretest.Result) {
	t.Helper()
	body := map[string]any{"from": app.Now().Add(-time.Hour).Format(time.RFC3339), "to": app.Now().Add(time.Hour).Format(time.RFC3339), "format": format}
	if environment != "" {
		body["environment"] = environment
	}
	got := client.Do("POST", "/api/v1/orgs/"+org+"/exports", body)
	if got.Status != 201 {
		t.Fatalf("could not create export: %d %s", got.Status, got.Body)
	}
	var created exportResult
	got.JSON(t, &created)
	file := client.Do("GET", "/api/v1/orgs/"+org+"/exports/"+created.ID, nil)
	if file.Status != 200 {
		t.Fatalf("could not download export: %d %s", file.Status, file.Body)
	}
	return created, file
}

func staffLogin(t *testing.T, app *core.App, h http.Handler, user string) *coretest.Client {
	t.Helper()
	client := coretest.Login(t, app, h, user)
	ctx := context.Background()
	err := app.AsUser(ctx, user, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE waf.sessions SET mfa_at = $1 WHERE user_id = $2", app.Now(), user)
		return err
	})
	if err != nil {
		t.Fatalf("could not mark session as multi-factor: %v", err)
	}
	return client
}

func newStaff(t *testing.T, app *core.App) coretest.Tenant {
	t.Helper()
	staff := coretest.NewTenant(t, app)
	ctx := context.Background()
	var assigned *string
	err := app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.staff_assign($1, 'support')::text", staff.Email).Scan(&assigned)
	})
	if err != nil || assigned == nil {
		t.Fatalf("could not assign staff: %v", err)
	}
	return staff
}

func enableMFA(t *testing.T, app *core.App, user string) {
	t.Helper()
	ctx := context.Background()
	err := app.AsUser(ctx, user, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE waf.users SET mfa_enabled_at = $1 WHERE id = $2", app.Now(), user)
		return err
	})
	if err != nil {
		t.Fatalf("could not enable multi-factor sign-in: %v", err)
	}
}

type auditRow struct {
	ActorType string
	ActorID   string
	Summary   string
}

func audits(t *testing.T, app *core.App, tenant coretest.Tenant, action string) []auditRow {
	t.Helper()
	ctx := context.Background()
	var out []auditRow
	err := app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT actor_type, actor_id, summary::text FROM waf.audit_log WHERE action = $1 ORDER BY id", action)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row auditRow
			if err := rows.Scan(&row.ActorType, &row.ActorID, &row.Summary); err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatalf("could not read audit record: %v", err)
	}
	return out
}

func compact(text string) string {
	return strings.NewReplacer(" ", "", "\n", "").Replace(text)
}

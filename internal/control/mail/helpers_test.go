package mail_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/account"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/mail"
	"wafcore/internal/control/org"
)

var backoff = []time.Duration{time.Minute, 2 * time.Minute, 3 * time.Minute, 4 * time.Minute}

type world struct {
	app     *core.App
	clock   *coretest.Clock
	handler http.Handler
	service *mail.Service
}

func newWorld(t *testing.T) *world {
	t.Helper()
	app, clock := coretest.New(t)
	service := newService(t, app)
	mux := http.NewServeMux()
	service.Register(mux)
	org.Register(mux, app)
	account.Register(mux, app, func(context.Context, string) (bool, error) { return false, nil })
	return &world{app: app, clock: clock, handler: mux, service: service}
}

func newService(t *testing.T, app *core.App) *mail.Service {
	t.Helper()
	service, err := mail.New(app, mail.Deps{Resolver: network, Dial: network.Dial, Roots: roots(t), Backoff: backoff, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func (w *world) login(t *testing.T, user string) *coretest.Client {
	t.Helper()
	return coretest.Login(t, w.app, w.handler, user)
}

func path(organization string) string {
	return "/api/v1/orgs/" + organization + "/mail"
}

type view struct {
	Configured  bool    `json:"configured"`
	Host        string  `json:"host"`
	Port        int     `json:"port"`
	Security    string  `json:"security"`
	Username    string  `json:"username"`
	PasswordSet bool    `json:"password_set"`
	FromAddress string  `json:"from_address"`
	FromName    string  `json:"from_name"`
	Revision    int64   `json:"revision"`
	UpdatedAt   *string `json:"updated_at"`
	UpdatedBy   *string `json:"updated_by"`
	Last        *struct {
		State string `json:"state"`
		At    string `json:"at"`
		Code  string `json:"code"`
	} `json:"last"`
	Queued int64 `json:"queued"`
}

func settings(f *fakeSMTP, revision int64) map[string]any {
	return map[string]any{"host": f.host, "port": 587, "security": "starttls", "username": f.opts.user, "password": f.opts.pass, "from_address": "security@example.com", "from_name": "Shop security", "revision": revision}
}

func (w *world) configure(t *testing.T, c *coretest.Client, organization string, f *fakeSMTP) view {
	t.Helper()
	var current view
	c.Do(http.MethodGet, path(organization), nil).JSON(t, &current)
	result := c.Do(http.MethodPut, path(organization), settings(f, current.Revision))
	if result.Status != http.StatusOK {
		t.Fatalf("mail server could not be saved: %d %s", result.Status, result.Body)
	}
	var out view
	result.JSON(t, &out)
	return out
}

type delivery struct {
	ID        int64
	Kind      string
	Subject   string
	OrgID     *string
	ServerOrg *string
	State     string
	Attempts  int
	LastError string
	SentAt    *time.Time
}

func (w *world) deliveries(t *testing.T, recipient string) []delivery {
	t.Helper()
	ctx := context.Background()
	out := []delivery{}
	err := w.app.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id, kind, subject, org_id::text, server_org::text, state, attempts, last_error, sent_at FROM waf.mail_delivery($1, 100)", recipient)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d delivery
			if err := rows.Scan(&d.ID, &d.Kind, &d.Subject, &d.OrgID, &d.ServerOrg, &d.State, &d.Attempts, &d.LastError, &d.SentAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatalf("deliveries could not be read: %v", err)
	}
	return out
}

func (w *world) only(t *testing.T, recipient string) delivery {
	t.Helper()
	found := w.deliveries(t, recipient)
	if len(found) != 1 {
		t.Fatalf("expected one mail for %s, got %+v", recipient, found)
	}
	return found[0]
}

func (w *world) put(t *testing.T, organization, recipient, kind, subject string) {
	t.Helper()
	ctx := context.Background()
	err := w.app.Tx(ctx, organization, "", func(tx pgx.Tx) error {
		return w.app.Mail(ctx, tx, organization, recipient, kind, subject, "Hello,\n\nbody of "+subject+"\n")
	})
	if err != nil {
		t.Fatalf("mail could not be stored: %v", err)
	}
}

func drain(t *testing.T, service *mail.Service) {
	t.Helper()
	for range 500 {
		more, err := service.DeliverOne(context.Background())
		if err != nil {
			t.Fatalf("delivery round failed: %v", err)
		}
		if !more {
			return
		}
	}
	t.Fatal("the sender did not run out of due mails")
}

func (w *world) audits(t *testing.T, tenant coretest.Tenant, action string) []string {
	t.Helper()
	ctx := context.Background()
	out := []string{}
	err := w.app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT summary::text FROM waf.audit_log WHERE org_id = $1 AND action = $2 ORDER BY id", tenant.OrgID, action)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var summary string
			if err := rows.Scan(&summary); err != nil {
				return err
			}
			out = append(out, summary)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatalf("audit log could not be read: %v", err)
	}
	return out
}

func subjects(items []received) map[string]int {
	out := map[string]int{}
	for _, item := range items {
		for _, line := range strings.Split(headerBlock(item.Data), "\n") {
			if value, ok := strings.CutPrefix(line, "Subject: "); ok {
				out[strings.TrimSpace(value)]++
			}
		}
	}
	return out
}

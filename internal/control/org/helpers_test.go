package org_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/org"
)

type world struct {
	app     *core.App
	clock   *coretest.Clock
	handler http.Handler
}

func newWorld(t *testing.T) *world {
	t.Helper()
	app, clock := coretest.New(t)
	mux := http.NewServeMux()
	org.Register(mux, app)
	mux.HandleFunc("POST /agent/v1/identity", app.Agent(func(w http.ResponseWriter, _ *http.Request, agent *core.AgentIdentity) {
		core.JSON(w, http.StatusOK, map[string]string{"agent": agent.AgentID})
	}))
	return &world{app: app, clock: clock, handler: mux}
}

func (w *world) login(t *testing.T, user string) *coretest.Client {
	t.Helper()
	return coretest.Login(t, w.app, w.handler, user)
}

func (w *world) guest(t *testing.T) *coretest.Client {
	return &coretest.Client{T: t, Handler: w.handler, Remote: remote()}
}

func (w *world) bearer(t *testing.T, key string) *coretest.Client {
	return &coretest.Client{T: t, Handler: w.handler, Bearer: key}
}

func (w *world) row(t *testing.T, organization, user, query string, args []any, into ...any) {
	t.Helper()
	ctx := context.Background()
	err := w.app.Tx(ctx, organization, user, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, query, args...).Scan(into...)
	})
	if err != nil {
		t.Fatalf("query failed: %s: %v", query, err)
	}
}

func (w *world) auditCount(t *testing.T, tenant coretest.Tenant) int {
	t.Helper()
	var n int
	w.row(t, tenant.OrgID, tenant.UserID, "SELECT count(*) FROM waf.audit_log WHERE org_id = $1", []any{tenant.OrgID}, &n)
	return n
}

func (w *world) owners(t *testing.T, tenant coretest.Tenant) int {
	t.Helper()
	var n int
	w.row(t, tenant.OrgID, "", "SELECT count(*) FROM waf.memberships WHERE org_id = $1 AND role = 'owner'", []any{tenant.OrgID}, &n)
	return n
}

type letter struct {
	Kind    string
	Subject string
	Body    string
}

func (w *world) mailbox(t *testing.T, recipient string) []letter {
	t.Helper()
	ctx := context.Background()
	var letters []letter
	err := w.app.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT kind, subject, body FROM waf.mail_list($1, 20)", recipient)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item letter
			if err := rows.Scan(&item.Kind, &item.Subject, &item.Body); err != nil {
				return err
			}
			letters = append(letters, item)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatalf("could not read mailbox: %v", err)
	}
	return letters
}

var linkPattern = regexp.MustCompile(`https://panel\.test\.invalid/accept-invitation\?token=(inv_[A-Za-z0-9_-]{43})(\s|$)`)

func (w *world) invitationToken(t *testing.T, recipient string) string {
	t.Helper()
	letters := w.mailbox(t, recipient)
	if len(letters) == 0 || letters[0].Kind != "invitation" {
		t.Fatalf("no invitation message for %s: %+v", recipient, letters)
	}
	match := linkPattern.FindStringSubmatch(letters[0].Body)
	if match == nil {
		t.Fatalf("no link in the invitation message: %q", letters[0].Body)
	}
	return match[1]
}

func base(organization string) string {
	return "/api/v1/orgs/" + organization
}

func remote() string {
	raw := make([]byte, 4)
	rand.Read(raw)
	return fmt.Sprintf("[2001:db8:%x:%x::1]:40000", uint16(raw[0])<<8|uint16(raw[1]), uint16(raw[2])<<8|uint16(raw[3]))
}

func randomUUID() string {
	raw := make([]byte, 16)
	rand.Read(raw)
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}

func expect(t *testing.T, got coretest.Result, status int, code string) {
	t.Helper()
	if got.Status != status || got.Code() != code {
		t.Fatalf("expected %d %q, saw %d %s", status, code, got.Status, got.Body)
	}
}

type entry struct {
	ID         int64          `json:"id"`
	At         time.Time      `json:"at"`
	ActorType  string         `json:"actor_type"`
	ActorID    string         `json:"actor_id"`
	Action     string         `json:"action"`
	TargetType string         `json:"target_type"`
	TargetID   string         `json:"target_id"`
	Summary    map[string]any `json:"summary"`
	Reason     string         `json:"reason"`
}

func auditLog(t *testing.T, client *coretest.Client, organization, query string) []entry {
	t.Helper()
	got := client.Do("GET", base(organization)+"/audit"+query, nil)
	expect(t, got, 200, "")
	var entries []entry
	got.JSON(t, &entries)
	return entries
}

func actions(entries []entry) []string {
	out := make([]string, len(entries))
	for i, item := range entries {
		out[i] = item.Action
	}
	return out
}

type member struct {
	UserID     string    `json:"user_id"`
	Email      string    `json:"email"`
	Name       string    `json:"name"`
	Role       string    `json:"role"`
	JoinedAt   time.Time `json:"joined_at"`
	MFAEnabled bool      `json:"mfa_enabled"`
}

func memberList(t *testing.T, client *coretest.Client, organization, query string) []member {
	t.Helper()
	got := client.Do("GET", base(organization)+"/members"+query, nil)
	expect(t, got, 200, "")
	var members []member
	got.JSON(t, &members)
	return members
}

func roleOf(t *testing.T, client *coretest.Client, organization, user string) string {
	t.Helper()
	for _, item := range memberList(t, client, organization, "?limit=200") {
		if item.UserID == user {
			return item.Role
		}
	}
	return ""
}

type invited struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	InvitedBy string    `json:"invited_by"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func invite(t *testing.T, client *coretest.Client, organization, email, role string) invited {
	t.Helper()
	got := client.Do("POST", base(organization)+"/invitations", map[string]string{"email": email, "role": role})
	expect(t, got, 201, "")
	var out invited
	got.JSON(t, &out)
	return out
}

func pending(t *testing.T, client *coretest.Client, organization string) []invited {
	t.Helper()
	got := client.Do("GET", base(organization)+"/invitations?limit=200", nil)
	expect(t, got, 200, "")
	var out []invited
	got.JSON(t, &out)
	return out
}

type issued struct {
	ID        string    `json:"id"`
	Key       string    `json:"key"`
	Prefix    string    `json:"prefix"`
	ExpiresAt time.Time `json:"expires_at"`
}

func issue(t *testing.T, client *coretest.Client, organization string, days int, permissions ...string) issued {
	t.Helper()
	got := client.Do("POST", base(organization)+"/api-keys", map[string]any{"name": coretest.Unique("key"), "permissions": permissions, "expires_in_days": days})
	expect(t, got, 201, "")
	var out issued
	got.JSON(t, &out)
	return out
}

type listedKey struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Prefix        string     `json:"prefix"`
	Permissions   []string   `json:"permissions"`
	EnvironmentID *string    `json:"environment_id"`
	CreatedBy     string     `json:"created_by"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	LastUsedAt    *time.Time `json:"last_used_at"`
	Status        string     `json:"status"`
}

func keyList(t *testing.T, client *coretest.Client, organization, query string) []listedKey {
	t.Helper()
	got := client.Do("GET", base(organization)+"/api-keys"+query, nil)
	expect(t, got, 200, "")
	var out []listedKey
	got.JSON(t, &out)
	return out
}

func slugOf(t *testing.T, client *coretest.Client, organization string) string {
	t.Helper()
	got := client.Do("GET", base(organization), nil)
	expect(t, got, 200, "")
	var out struct {
		Slug string `json:"slug"`
	}
	got.JSON(t, &out)
	return out.Slug
}

func stripped(t *testing.T, got coretest.Result) string {
	t.Helper()
	var body map[string]any
	got.JSON(t, &body)
	delete(body, "request_id")
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%d %s", got.Status, encoded)
}

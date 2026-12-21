package events

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

const (
	otherSession = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	remoteSecret = "remote-rule-reference-7731"
)

var eventKeys = []string{
	"action", "agent_id", "at", "client_address", "decision_id", "environment_id", "field", "http_status", "id", "mode", "origin", "policy_version",
	"reason_code", "received_at", "request_id", "route_id", "rule_id", "session_ref", "severity", "site_id", "subject_ref", "would_action",
}

var contentKeys = map[string]bool{
	"body": true, "query": true, "headers": true, "header": true, "cookie": true, "cookies": true, "user_agent": true, "path": true, "url": true, "raw": true,
	"payload": true, "token": true, "approval_token": true, "remote_ref": true, "email": true, "excerpt": true, "value": true, "referer": true,
}

type versionBody struct {
	ID           string `json:"id"`
	Serial       int64  `json:"serial"`
	Label        string `json:"label"`
	State        string `json:"state"`
	RoutePresent bool   `json:"route_present"`
}

type taskBody struct {
	ActionID string `json:"action_id"`
	Provider string `json:"provider"`
	Mode     string `json:"mode"`
	State    string `json:"state"`
}

type restrictionBody struct {
	ID               string     `json:"id"`
	SiteID           string     `json:"site_id"`
	State            string     `json:"state"`
	Address          string     `json:"address"`
	RouteID          string     `json:"route_id"`
	LinkedBy         []string   `json:"linked_by"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
	RemainingSeconds int        `json:"remaining_seconds"`
	Tasks            []taskBody `json:"tasks"`
}

type contextBody struct {
	Event   eventView    `json:"event"`
	Dispute *disputeView `json:"dispute"`
	Site    *struct {
		ID              string `json:"id"`
		Name            string `json:"name"`
		Hostname        string `json:"hostname"`
		ProjectID       string `json:"project_id"`
		EnvironmentID   string `json:"environment_id"`
		EnvironmentName string `json:"environment_name"`
		EnvironmentKind string `json:"environment_kind"`
	} `json:"site"`
	Agent *struct {
		ID            string     `json:"id"`
		Name          string     `json:"name"`
		Version       string     `json:"version"`
		Status        string     `json:"status"`
		Health        string     `json:"health"`
		PolicyVersion string     `json:"policy_version"`
		LastSeenAt    *time.Time `json:"last_seen_at"`
	} `json:"agent"`
	Policy *struct {
		VersionLabel string       `json:"version_label"`
		RouteID      string       `json:"route_id"`
		RuleID       string       `json:"rule_id"`
		ReasonCode   string       `json:"reason_code"`
		Field        string       `json:"field"`
		Decided      *versionBody `json:"decided"`
		Running      *versionBody `json:"running"`
		RouteExists  bool         `json:"route_exists"`
	} `json:"policy"`
	Restrictions []restrictionBody `json:"restrictions"`
	Session      *struct {
		SessionRef    string      `json:"session_ref"`
		WindowSeconds int         `json:"window_seconds"`
		Before        []eventView `json:"before"`
		After         []eventView `json:"after"`
		MoreBefore    bool        `json:"more_before"`
		MoreAfter     bool        `json:"more_after"`
	} `json:"session"`
	Withheld []string `json:"withheld"`
}

type sessionBody struct {
	SessionRef  string           `json:"session_ref"`
	From        time.Time        `json:"from"`
	To          time.Time        `json:"to"`
	FirstSeenAt time.Time        `json:"first_seen_at"`
	LastSeenAt  time.Time        `json:"last_seen_at"`
	Events      int64            `json:"events"`
	Truncated   bool             `json:"truncated"`
	ByAction    map[string]int64 `json:"by_action"`
	ByReason    []struct {
		ReasonCode string `json:"reason_code"`
		Events     int64  `json:"events"`
	} `json:"by_reason"`
	Routes []struct {
		RouteID string `json:"route_id"`
		Events  int64  `json:"events"`
		Blocked int64  `json:"blocked"`
	} `json:"routes"`
	Sites []struct {
		SiteID string `json:"site_id"`
		Events int64  `json:"events"`
	} `json:"sites"`
	Restricted  bool `json:"restricted"`
	Restriction struct {
		State                string            `json:"state"`
		RefusedEvents        int64             `json:"refused_events"`
		LastRefusedAt        *time.Time        `json:"last_refused_at"`
		OperatorRestrictions []restrictionBody `json:"operator_restrictions"`
	} `json:"restriction"`
	Items      []eventView `json:"items"`
	NextBefore *int64      `json:"next_before"`
}

type refusedBody struct {
	Window          string     `json:"window"`
	From            time.Time  `json:"from"`
	To              time.Time  `json:"to"`
	Source          string     `json:"source"`
	RefusedSessions int64      `json:"refused_sessions"`
	RefusedClients  int64      `json:"refused_addresses"`
	Refusals        int64      `json:"refusals"`
	LastRefusedAt   *time.Time `json:"last_refused_at"`
	Truncated       bool       `json:"truncated"`
	Operator        *struct {
		Active int64  `json:"active"`
		Source string `json:"source"`
	} `json:"operator_restrictions"`
}

func apiKey(t *testing.T, app *core.App, h http.Handler, tenant coretest.Tenant, environment string, permissions ...string) *coretest.Client {
	t.Helper()
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	key := "wafk_" + hex.EncodeToString(raw)
	var scope any
	if environment != "" {
		scope = environment
	}
	ctx := context.Background()
	err := app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO waf.api_keys (org_id, environment_id, name, prefix, key_hash, permissions, created_by, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
			tenant.OrgID, scope, coretest.Unique("key"), key[:13], authn.HashToken(key), permissions, tenant.UserID, app.Now().Add(time.Hour))
		return err
	})
	if err != nil {
		t.Fatalf("could not create API key: %v", err)
	}
	return &coretest.Client{T: t, Handler: h, Bearer: key}
}

func seedVersion(t *testing.T, app *core.App, tenant coretest.Tenant, site coretest.Site, serial int64, state string, active bool, routes ...string) string {
	t.Helper()
	listed := []map[string]string{}
	for _, route := range routes {
		listed = append(listed, map[string]string{"id": route})
	}
	bundle, err := json.Marshal(map[string]any{"routes": listed})
	if err != nil {
		t.Fatal(err)
	}
	id := ""
	ctx := context.Background()
	err = app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `INSERT INTO waf.policy_versions (org_id, site_id, serial, label, bundle, envelope, checksum, state, source, created_by, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'draft', $9, $10) RETURNING id::text`,
			tenant.OrgID, site.SiteID, serial, "rev-"+strconv.FormatInt(serial, 10), bundle, []byte("envelope"), strings.Repeat("ab", 32), state, tenant.UserID, app.Now()).Scan(&id)
		if err != nil || !active {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO waf.policy_rollout (site_id, org_id, active_version, updated_at) VALUES ($1, $2, $3, $4)
			ON CONFLICT (site_id) DO UPDATE SET active_version = excluded.active_version, updated_at = excluded.updated_at`, site.SiteID, tenant.OrgID, id, app.Now())
		return err
	})
	if err != nil {
		t.Fatalf("could not store policy version: %v", err)
	}
	return id
}

func seedRestriction(t *testing.T, app *core.App, tenant coretest.Tenant, site coretest.Site, address, state, eventLink string, created, expires time.Time) string {
	t.Helper()
	request := map[string]any{"site_id": site.SiteID, "address": address, "route_id": sharedRoute}
	if eventLink != "" {
		request["event_id"] = eventLink
	}
	stored, _ := json.Marshal(request)
	scope, _ := json.Marshal(map[string]string{"environment": site.EnvironmentID, "host": site.Hostname, "method": "GET", "path": "/checkout"})
	actions, _ := json.Marshal([]map[string]any{{
		"action_id": "act-" + coretest.Unique("a"), "connector_id": "00000000-0000-4000-8000-000000000001", "slug": "edge", "provider": "cloudflare", "mode": "enforce",
		"state": "confirmed", "remote_ref": remoteSecret, "expires_at": expires.UTC().Format(time.RFC3339),
	}})
	id := ""
	ctx := context.Background()
	err := app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		preview := ""
		err := tx.QueryRow(ctx, `INSERT INTO waf.restriction_previews (org_id, site_id, actor_id, digest, request, result, approval_hash, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, '{}'::jsonb, $6, $7, $8) RETURNING id::text`,
			tenant.OrgID, site.SiteID, tenant.UserID, strings.Repeat("cd", 32), stored, strings.Repeat("ef", 32), created, created.Add(10*time.Minute)).Scan(&preview)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO waf.managed_restrictions (org_id, site_id, preview_id, address, scope, route_id, reason, state, local_id, actions, expires_at, created_by, approved_by, created_at, updated_at)
			VALUES ($1, $2, $3, $4::inet, $5, $6, 'operator restriction for a test', $7, 'local-1', $8, $9, $10, $10, $11, $11) RETURNING id::text`,
			tenant.OrgID, site.SiteID, preview, address, scope, sharedRoute, state, actions, expires, tenant.UserID, created).Scan(&id)
	})
	if err != nil {
		t.Fatalf("could not store restriction: %v", err)
	}
	return id
}

func lengthRefusal(request string, at time.Time) map[string]any {
	return with(sample(request, at), "action", "block", "would_action", "block", "origin", "validation", "severity", "MEDIUM", "reason_code", "QUERY_LENGTH",
		"rule_id", "query.q.max_length", "field", "q", "http_status", 400, "route_id", "search")
}

func restricted(request string, at time.Time) map[string]any {
	return with(sample(request, at), "action", "block", "would_action", "block", "origin", "active_restriction", "severity", "HIGH", "reason_code", "ACTIVE_RESTRICTION", "http_status", 403)
}

func getJSON(t *testing.T, client *coretest.Client, path string, status int, into any) coretest.Result {
	t.Helper()
	got := client.Do("GET", path, nil)
	if got.Status != status {
		t.Fatalf("GET %s: expected %d, got %d %s", path, status, got.Status, got.Body)
	}
	if into != nil {
		got.JSON(t, into)
	}
	return got
}

func refused(t *testing.T, client *coretest.Client, path, code string) {
	t.Helper()
	got := client.Do("GET", path, nil)
	want := map[string]int{"PERMISSION_DENIED": 403, "ORGANIZATION_UNKNOWN": 404, "EVENT_UNKNOWN": 404, "SESSION_UNKNOWN": 404, "SESSION_REQUIRED": 401}[code]
	if want == 0 {
		want = 400
	}
	if got.Status != want || got.Code() != code {
		t.Fatalf("GET %s: expected %d %s, got %d %s", path, want, code, got.Status, got.Body)
	}
}

func keysOf(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatalf("value is not an object: %s", raw)
	}
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func sameKeys(t *testing.T, what string, raw json.RawMessage, want ...string) {
	t.Helper()
	sort.Strings(want)
	if got := keysOf(t, raw); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%s fields: got %v, expected %v", what, got, want)
	}
}

func noContentKeys(t *testing.T, what string, body []byte) {
	t.Helper()
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		t.Fatalf("%s is not JSON: %s", what, body)
	}
	var walk func(any)
	walk = func(node any) {
		switch typed := node.(type) {
		case map[string]any:
			for key, inner := range typed {
				if contentKeys[key] {
					t.Fatalf("%s carries a request content field %q: %s", what, key, body)
				}
				walk(inner)
			}
		case []any:
			for _, inner := range typed {
				walk(inner)
			}
		}
	}
	walk(value)
}

func requests(items []eventView) []string {
	out := []string{}
	for _, item := range items {
		out = append(out, item.RequestID)
	}
	return out
}

func eventByRequest(t *testing.T, client *coretest.Client, org, request string) eventView {
	t.Helper()
	for _, item := range list(t, client, org, "limit=200").Items {
		if item.RequestID == request {
			return item
		}
	}
	t.Fatalf("event %s was not stored", request)
	return eventView{}
}

func eventPath(org string, id int64) string {
	return "/api/v1/orgs/" + org + "/events/" + strconv.FormatInt(id, 10) + "/context"
}

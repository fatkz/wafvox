package events

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/buildinfo"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/ids"
)

type grantBody struct {
	ID               string    `json:"id"`
	OrganizationID   string    `json:"organization_id"`
	StaffUserID      string    `json:"staff_user_id"`
	Reason           string    `json:"reason"`
	CreatedAt        time.Time `json:"created_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	RemainingSeconds int       `json:"remaining_seconds"`
}

type supportBody struct {
	GrantID string            `json:"grant_id"`
	Grant   *grantBody        `json:"grant"`
	Items   []json.RawMessage `json:"items"`
}

type healthBody struct {
	Organizations struct {
		Active     int64     `json:"active"`
		Suspended  int64     `json:"suspended"`
		Deleted    int64     `json:"deleted"`
		ComputedAt time.Time `json:"computed_at"`
	} `json:"organizations"`
	Agents struct {
		Active               int64     `json:"active"`
		SeenRecently         int64     `json:"seen_recently"`
		SeenWindowSeconds    int       `json:"seen_window_seconds"`
		CertificatesExpiring int64     `json:"certificates_expiring"`
		CertificateDays      int       `json:"certificate_window_days"`
		ComputedAt           time.Time `json:"computed_at"`
	} `json:"agents"`
	Migrations struct {
		Applied    int64     `json:"applied"`
		Latest     string    `json:"latest"`
		ComputedAt time.Time `json:"computed_at"`
	} `json:"migrations"`
	AlertDeliveries struct {
		Queued         int64     `json:"queued"`
		Sending        int64     `json:"sending"`
		FailedLastHour int64     `json:"failed_last_hour"`
		ComputedAt     time.Time `json:"computed_at"`
	} `json:"alert_deliveries"`
	Usage struct {
		OpenGaps           int64     `json:"open_gaps"`
		MinuteRowsLastHour int64     `json:"minute_rows_last_hour"`
		ComputedAt         time.Time `json:"computed_at"`
	} `json:"usage"`
	Review struct {
		Halted              bool      `json:"halted"`
		HaltedOrganizations int64     `json:"halted_organizations"`
		Queued              int64     `json:"queued"`
		Reviewing           int64     `json:"reviewing"`
		ComputedAt          time.Time `json:"computed_at"`
	} `json:"review"`
	Build struct {
		Version    string    `json:"version"`
		ComputedAt time.Time `json:"computed_at"`
	} `json:"build"`
}

const healthPath = "/api/v1/platform/health"

func asTenant(t *testing.T, app *core.App, tenant coretest.Tenant, query string, args ...any) {
	t.Helper()
	ctx := context.Background()
	err := app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, query, args...)
		return err
	})
	if err != nil {
		t.Fatalf("could not prepare rows: %v\n%s", err, query)
	}
}

func readHealth(t *testing.T, client *coretest.Client) (healthBody, coretest.Result) {
	t.Helper()
	var view healthBody
	got := getJSON(t, client, healthPath, 200, &view)
	return view, got
}

func TestSupportReadShowsItsGrant(t *testing.T) {
	app, clock, h := setup(t, 0)
	customer := coretest.NewTenant(t, app)
	site := coretest.NewSite(t, app, customer, coretest.Unique("granted")+".example")
	agent := coretest.NewAgent(t, app, customer, site)
	mustIngest(t, h, agent, sample(requestID(1), app.Now()))
	staff := newStaff(t, app)
	enableMFA(t, app, staff.UserID)
	support := staffLogin(t, app, h, staff.UserID)
	owner := coretest.Login(t, app, h, customer.UserID)
	path := "/api/v1/platform/organizations/" + customer.OrgID + "/events"
	grants := "/api/v1/orgs/" + customer.OrgID + "/support-grants"
	start := app.Now()
	grant := func(reason string, hours int) grantView {
		t.Helper()
		var out grantView
		got := owner.Do("POST", grants, map[string]any{"staff_email": staff.Email, "reason": reason, "hours": hours})
		if got.Status != 201 {
			t.Fatalf("grant: %d %s", got.Status, got.Body)
		}
		got.JSON(t, &out)
		return out
	}
	short := grant("Review for customer request 4821", 2)
	var view supportBody
	got := getJSON(t, support, path, 200, &view)
	want := grantBody{ID: short.ID, OrganizationID: customer.OrgID, StaffUserID: staff.UserID, Reason: "Review for customer request 4821", CreatedAt: start, ExpiresAt: start.Add(2 * time.Hour), RemainingSeconds: 7200}
	if view.GrantID != short.ID || view.Grant == nil || !view.Grant.CreatedAt.Equal(want.CreatedAt) || !view.Grant.ExpiresAt.Equal(want.ExpiresAt) || len(view.Items) != 1 {
		t.Fatalf("read with a grant: %s", got.Body)
	}
	view.Grant.CreatedAt, view.Grant.ExpiresAt = want.CreatedAt, want.ExpiresAt
	if *view.Grant != want {
		t.Fatalf("grant block: %+v", *view.Grant)
	}
	var raw map[string]json.RawMessage
	got.JSON(t, &raw)
	sameKeys(t, "support read", got.Body, "grant_id", "grant", "items")
	sameKeys(t, "support grant", raw["grant"], "id", "organization_id", "staff_user_id", "reason", "created_at", "expires_at", "remaining_seconds")
	for _, hidden := range []string{customer.UserID, customer.Email, "granted_by", "revoked_at"} {
		if bytes.Contains(got.Body, []byte(hidden)) {
			t.Fatalf("support read exposes %q: %s", hidden, got.Body)
		}
	}

	clock.Advance(5 * time.Minute)
	getJSON(t, support, path, 200, &view)
	if view.Grant.RemainingSeconds != 6900 || view.Grant.ID != short.ID {
		t.Fatalf("remaining time after five minutes: %+v", view.Grant)
	}
	long := grant("Second review for the same request", 6)
	getJSON(t, support, path, 200, &view)
	if view.GrantID != long.ID || view.Grant.ID != long.ID || view.Grant.RemainingSeconds != 6*3600 || view.Grant.Reason != "Second review for the same request" || !view.Grant.ExpiresAt.Equal(start.Add(5*time.Minute+6*time.Hour)) {
		t.Fatalf("the grant that lasts longest is the one in use: %+v", view.Grant)
	}
	if got := owner.Do("DELETE", grants+"/"+long.ID, nil); got.Status != 200 {
		t.Fatalf("revoke: %d %s", got.Status, got.Body)
	}
	getJSON(t, support, path, 200, &view)
	if view.GrantID != short.ID || view.Grant.ID != short.ID || view.Grant.RemainingSeconds != 6900 {
		t.Fatalf("after the longer grant was revoked: %+v", view.Grant)
	}
	if got := owner.Do("DELETE", grants+"/"+short.ID, nil); got.Status != 200 {
		t.Fatalf("revoke: %d %s", got.Status, got.Body)
	}
	denied := support.Do("GET", path, nil)
	if denied.Status != 403 || denied.Code() != "SUPPORT_GRANT_REQUIRED" || bytes.Contains(denied.Body, []byte("expires_at")) {
		t.Fatalf("read without a grant: %d %s", denied.Status, denied.Body)
	}

	other := newStaff(t, app)
	enableMFA(t, app, other.UserID)
	stranger := staffLogin(t, app, h, other.UserID)
	grant("Review for customer request 4821", 1)
	if got := stranger.Do("GET", path, nil); got.Status != 403 || got.Code() != "SUPPORT_GRANT_REQUIRED" || bytes.Contains(got.Body, []byte("4821")) {
		t.Fatalf("another staff member used the grant: %d %s", got.Status, got.Body)
	}
}

func TestPlatformHealthCountsAcrossTheInstallation(t *testing.T) {
	app, clock, h := setup(t, 0)
	clock.Advance(time.Date(2101, 3, 1, 12, 0, 0, 0, time.UTC).Sub(app.Now()))
	now := app.Now()
	staff := newStaff(t, app)
	enableMFA(t, app, staff.UserID)
	support := staffLogin(t, app, h, staff.UserID)
	before, _ := readHealth(t, support)

	first, second, suspended := coretest.NewTenant(t, app), coretest.NewTenant(t, app), coretest.NewTenant(t, app)
	hostname := coretest.Unique("health") + ".example"
	site := coretest.NewSite(t, app, first, hostname)
	seen, renewed, revoked, bare := coretest.NewAgent(t, app, first, site), coretest.NewAgent(t, app, first, site), coretest.NewAgent(t, app, first, site), coretest.NewAgent(t, app, first, site)
	otherSite := coretest.NewSite(t, app, second, coretest.Unique("health")+".example")
	distant := coretest.NewAgent(t, app, second, otherSite)
	asTenant(t, app, suspended, "UPDATE waf.organizations SET status = 'suspended' WHERE id = $1", suspended.OrgID)
	asTenant(t, app, first, "UPDATE waf.agents SET last_seen_at = $2 WHERE id = $1", seen.AgentID, now.Add(-time.Minute))
	asTenant(t, app, first, "UPDATE waf.agents SET last_seen_at = $2 WHERE id = $1", renewed.AgentID, now.Add(-10*time.Minute))
	asTenant(t, app, first, "INSERT INTO waf.agent_certificates (serial, org_id, agent_id, fingerprint, not_before, not_after) VALUES ($1, $2, $3, $4, $5, $6)",
		strings.Repeat("9", 8)+renewed.Serial[:24], first.OrgID, renewed.AgentID, strings.Repeat("cd", 32), now, now.Add(60*24*time.Hour))
	asTenant(t, app, first, "UPDATE waf.agents SET status = 'revoked', revoked_at = $2, last_seen_at = $2 WHERE id = $1", revoked.AgentID, now)
	asTenant(t, app, first, "UPDATE waf.agent_certificates SET revoked_at = $2 WHERE agent_id = $1", bare.AgentID, now)
	asTenant(t, app, second, "UPDATE waf.agent_certificates SET not_after = $2 WHERE agent_id = $1", distant.AgentID, now.Add(15*24*time.Hour))

	delivery := func(state string, finished any) {
		t.Helper()
		asTenant(t, app, first, `INSERT INTO waf.alert_deliveries (id, org_id, channel, event, state, created_at, next_attempt_at, expires_at, finished_at)
			VALUES ($1, $2, 'email', 'test', $3, $4, $5, $6, $7)`, ids.New("dlv_"), first.OrgID, state, now.Add(-3*time.Hour), now.Add(time.Hour), now.Add(24*time.Hour), finished)
	}
	delivery("queued", nil)
	delivery("queued", nil)
	delivery("sending", nil)
	delivery("failed", now.Add(-10*time.Minute))
	delivery("failed", now.Add(-2*time.Hour))
	delivery("delivered", now.Add(-5*time.Minute))
	delivery("dropped", now.Add(-5*time.Minute))

	epoch := ids.New("ep_")
	minute := now.Truncate(time.Minute)
	asTenant(t, app, first, `INSERT INTO waf.usage_streams (org_id, agent_id, epoch, site_id, first_seen, last_seen, first_minute, last_minute, head_minute)
		VALUES ($1, $2, $3, $4, $5, $5, $6, $6, $6)`, first.OrgID, seen.AgentID, epoch, site.SiteID, now, minute)
	for seq, age := range []time.Duration{10 * time.Minute, 30 * time.Minute, 90 * time.Minute} {
		asTenant(t, app, first, "INSERT INTO waf.usage_minutes (org_id, agent_id, epoch, seq, site_id, minute, received_at, digest, record) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, '{}'::jsonb)",
			first.OrgID, seen.AgentID, epoch, seq+1, site.SiteID, minute.Add(-age), now, bytes.Repeat([]byte{7}, 32))
	}
	asTenant(t, app, first, "INSERT INTO waf.usage_gaps (org_id, agent_id, epoch, site_id, from_seq, to_seq, opened_at, before_minute) VALUES ($1, $2, $3, $4, 4, 6, $5, $6)", first.OrgID, seen.AgentID, epoch, site.SiteID, now, minute)
	asTenant(t, app, first, "INSERT INTO waf.usage_gaps (org_id, agent_id, epoch, site_id, from_seq, to_seq, opened_at, closed_at, before_minute) VALUES ($1, $2, $3, $4, 8, 9, $5, $5, $6)", first.OrgID, seen.AgentID, epoch, site.SiteID, now, minute)

	unclaimable := now.AddDate(150, 0, 0)
	sampleRow := func(state string) string {
		t.Helper()
		id := ids.New("smp_")
		asTenant(t, app, first, `INSERT INTO waf.ai_samples (org_id, id, site_id, agent_id, received_at, sample, sample_trigger, route_id, field_location, field_name, state)
			VALUES ($1, $2, $3, $4, $5, '{}'::jsonb, 'random', 'search', 'query', 'q', $6)`, first.OrgID, id, site.SiteID, seen.AgentID, unclaimable, state)
		return id
	}
	queued := []string{sampleRow("queued"), sampleRow("queued"), sampleRow("reviewing")}
	sampleRow("reviewed")
	t.Cleanup(func() {
		asTenant(t, app, first, "UPDATE waf.ai_samples SET state = 'expired', finished_at = $2 WHERE id = ANY($1) AND state IN ('queued', 'reviewing')", queued, now)
		asTenant(t, app, first, "DELETE FROM waf.alert_deliveries WHERE org_id = $1", first.OrgID)
		asTenant(t, app, first, "UPDATE waf.ai_health SET halted = false, state = '', key_id = '' WHERE org_id = $1", first.OrgID)
		asTenant(t, app, first, "DELETE FROM waf.projects WHERE id = $1", site.ProjectID)
		asTenant(t, app, second, "DELETE FROM waf.projects WHERE id = $1", otherSite.ProjectID)
	})
	asTenant(t, app, first, "INSERT INTO waf.ai_health (org_id, state, halted, key_id) VALUES ($1, 'unauthorized', true, 'key-one')", first.OrgID)
	asTenant(t, app, second, "INSERT INTO waf.ai_health (org_id) VALUES ($1)", second.OrgID)

	cached, _ := readHealth(t, support)
	if cached != before {
		t.Fatalf("an answer younger than ten seconds must come from the cache:\n got %+v\nwant %+v", cached, before)
	}
	clock.Advance(11 * time.Second)
	at := app.Now()
	view, got := readHealth(t, support)

	if view.Agents.SeenRecently-before.Agents.SeenRecently != 1 || view.Agents.CertificatesExpiring-before.Agents.CertificatesExpiring != 1 ||
		view.AlertDeliveries.FailedLastHour-before.AlertDeliveries.FailedLastHour != 1 || view.Usage.MinuteRowsLastHour-before.Usage.MinuteRowsLastHour != 2 {
		t.Fatalf("figures with a time window, before %+v %+v %+v:\n%s", before.Agents, before.AlertDeliveries, before.Usage, got.Body)
	}
	if view.Agents.SeenWindowSeconds != 300 || view.Agents.CertificateDays != 14 {
		t.Fatalf("window sizes: %+v", view.Agents)
	}
	if view.Organizations.Active < 3 || view.Organizations.Suspended < 1 || view.Agents.Active < 4 || view.AlertDeliveries.Queued < 2 || view.AlertDeliveries.Sending < 1 ||
		view.Usage.OpenGaps < 1 || view.Review.HaltedOrganizations < 1 || !view.Review.Halted || view.Review.Queued < 2 || view.Review.Reviewing < 1 {
		t.Fatalf("installation totals are below the rows this test stored: %s", got.Body)
	}
	ctx := context.Background()
	var applied int64
	var latest string
	err := app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*), (SELECT name FROM waf.schema_migrations ORDER BY version DESC LIMIT 1) FROM waf.schema_migrations").Scan(&applied, &latest)
	})
	if err != nil || view.Migrations.Applied != applied || view.Migrations.Latest != latest || applied < 14 || latest == "" {
		t.Fatalf("migrations: %+v, stored %d %q %v", view.Migrations, applied, latest, err)
	}
	if view.Build.Version != buildinfo.Version || view.Build.Version == "" {
		t.Fatalf("build: %+v", view.Build)
	}
	for name, stamp := range map[string]time.Time{
		"organizations": view.Organizations.ComputedAt, "agents": view.Agents.ComputedAt, "migrations": view.Migrations.ComputedAt, "alert_deliveries": view.AlertDeliveries.ComputedAt,
		"usage": view.Usage.ComputedAt, "review": view.Review.ComputedAt, "build": view.Build.ComputedAt,
	} {
		if !stamp.Equal(at) {
			t.Fatalf("%s was computed at %s, expected %s", name, stamp, at)
		}
	}

	var raw map[string]json.RawMessage
	got.JSON(t, &raw)
	sameKeys(t, "health", got.Body, "organizations", "agents", "migrations", "alert_deliveries", "usage", "review", "build")
	sameKeys(t, "health organizations", raw["organizations"], "active", "suspended", "deleted", "computed_at")
	sameKeys(t, "health agents", raw["agents"], "active", "seen_recently", "seen_window_seconds", "certificates_expiring", "certificate_window_days", "computed_at")
	sameKeys(t, "health migrations", raw["migrations"], "applied", "latest", "computed_at")
	sameKeys(t, "health alert deliveries", raw["alert_deliveries"], "queued", "sending", "failed_last_hour", "computed_at")
	sameKeys(t, "health usage", raw["usage"], "open_gaps", "minute_rows_last_hour", "computed_at")
	sameKeys(t, "health review", raw["review"], "halted", "halted_organizations", "queued", "reviewing", "computed_at")
	sameKeys(t, "health build", raw["build"], "version", "computed_at")
	for _, hidden := range []string{first.OrgID, second.OrgID, suspended.OrgID, first.Email, hostname, site.SiteID, seen.AgentID, "Test Organization", "organization-", epoch, "key-one", staff.UserID} {
		if bytes.Contains(got.Body, []byte(hidden)) {
			t.Fatalf("health answer carries customer content %q: %s", hidden, got.Body)
		}
	}
	noContentKeys(t, "platform health", got.Body)
}

func TestPlatformHealthIsForStaffOnly(t *testing.T) {
	app, clock, h := setup(t, 0)
	customer := coretest.NewTenant(t, app)
	owner := coretest.Login(t, app, h, customer.UserID)
	if got := owner.Do("GET", healthPath, nil); got.Status != 404 || got.Code() != "NOT_FOUND" || bytes.Contains(got.Body, []byte("organizations")) {
		t.Fatalf("customer owner: %d %s", got.Status, got.Body)
	}
	for _, role := range core.Roles {
		member := coretest.NewMember(t, app, customer, role)
		if got := coretest.Login(t, app, h, member.UserID).Do("GET", healthPath, nil); got.Status != 404 || got.Code() != "NOT_FOUND" {
			t.Fatalf("customer role %s: %d %s", role, got.Status, got.Body)
		}
	}
	if got := (&coretest.Client{T: t, Handler: h}).Do("GET", healthPath, nil); got.Status != 401 || got.Code() != "SESSION_REQUIRED" {
		t.Fatalf("without a session: %d %s", got.Status, got.Body)
	}
	for _, permissions := range [][]string{{core.EventRead}, core.KeyPermissions} {
		if got := apiKey(t, app, h, customer, "", permissions...).Do("GET", healthPath, nil); got.Status != 403 || got.Code() != "SESSION_REQUIRED" || bytes.Contains(got.Body, []byte("organizations")) {
			t.Fatalf("API key with %v: %d %s", permissions, got.Status, got.Body)
		}
	}
	staff := newStaff(t, app)
	plain := coretest.Login(t, app, h, staff.UserID)
	if got := plain.Do("GET", healthPath, nil); got.Status != 403 || got.Code() != "MFA_REQUIRED_FOR_STAFF" {
		t.Fatalf("staff without a second step: %d %s", got.Status, got.Body)
	}
	enableMFA(t, app, staff.UserID)
	if got := plain.Do("GET", healthPath, nil); got.Status != 403 || got.Code() != "REAUTH_REQUIRED" {
		t.Fatalf("staff session without a second step: %d %s", got.Status, got.Body)
	}
	support := staffLogin(t, app, h, staff.UserID)
	if _, got := readHealth(t, support); got.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("health answer may be stored by a client: %v", got.Header)
	}
	if got := support.Do("POST", healthPath, map[string]any{}); got.Status != http.StatusMethodNotAllowed {
		t.Fatalf("health accepts a write: %d", got.Status)
	}
	clock.Advance(11 * time.Minute)
	if got := support.Do("GET", healthPath, nil); got.Status != 403 || got.Code() != "REAUTH_REQUIRED" {
		t.Fatalf("staff session with an old sign-in: %d %s", got.Status, got.Body)
	}
}

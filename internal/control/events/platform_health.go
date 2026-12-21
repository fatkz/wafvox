package events

import (
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/buildinfo"
	"wafcore/internal/control/core"
)

const (
	healthTTL          = 10 * time.Second
	healthSeenWindow   = 5 * time.Minute
	healthExpiryWindow = 14 * 24 * time.Hour
	healthRecentWindow = time.Hour
)

type healthOrganizations struct {
	Active     int64     `json:"active"`
	Suspended  int64     `json:"suspended"`
	Deleted    int64     `json:"deleted"`
	ComputedAt time.Time `json:"computed_at"`
}

type healthAgents struct {
	Active                int64     `json:"active"`
	SeenRecently          int64     `json:"seen_recently"`
	SeenWindowSeconds     int       `json:"seen_window_seconds"`
	CertificatesExpiring  int64     `json:"certificates_expiring"`
	CertificateWindowDays int       `json:"certificate_window_days"`
	ComputedAt            time.Time `json:"computed_at"`
}

type healthMigrations struct {
	Applied    int64     `json:"applied"`
	Latest     string    `json:"latest"`
	ComputedAt time.Time `json:"computed_at"`
}

type healthDeliveries struct {
	Queued         int64     `json:"queued"`
	Sending        int64     `json:"sending"`
	FailedLastHour int64     `json:"failed_last_hour"`
	ComputedAt     time.Time `json:"computed_at"`
}

type healthUsage struct {
	OpenGaps           int64     `json:"open_gaps"`
	MinuteRowsLastHour int64     `json:"minute_rows_last_hour"`
	ComputedAt         time.Time `json:"computed_at"`
}

type healthReview struct {
	Halted              bool      `json:"halted"`
	HaltedOrganizations int64     `json:"halted_organizations"`
	Queued              int64     `json:"queued"`
	Reviewing           int64     `json:"reviewing"`
	ComputedAt          time.Time `json:"computed_at"`
}

type healthBuild struct {
	Version    string    `json:"version"`
	ComputedAt time.Time `json:"computed_at"`
}

type healthView struct {
	Organizations   healthOrganizations `json:"organizations"`
	Agents          healthAgents        `json:"agents"`
	Migrations      healthMigrations    `json:"migrations"`
	AlertDeliveries healthDeliveries    `json:"alert_deliveries"`
	Usage           healthUsage         `json:"usage"`
	Review          healthReview        `json:"review"`
	Build           healthBuild         `json:"build"`
}

type healthCache struct {
	mu    sync.Mutex
	view  healthView
	at    time.Time
	valid bool
}

func (c *healthCache) get(now time.Time) (healthView, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.valid || now.Before(c.at) || !now.Before(c.at.Add(healthTTL)) {
		return healthView{}, false
	}
	return c.view, true
}

func (c *healthCache) put(view healthView, now time.Time) {
	c.mu.Lock()
	c.view, c.at, c.valid = view, now, true
	c.mu.Unlock()
}

func (s *service) platformHealth(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	now := s.app.Now().UTC()
	if view, hit := s.health.get(now); hit {
		core.JSON(w, http.StatusOK, view)
		return
	}
	view := healthView{
		Organizations: healthOrganizations{ComputedAt: now}, Migrations: healthMigrations{ComputedAt: now}, AlertDeliveries: healthDeliveries{ComputedAt: now},
		Agents: healthAgents{SeenWindowSeconds: int(healthSeenWindow / time.Second), CertificateWindowDays: int(healthExpiryWindow / (24 * time.Hour)), ComputedAt: now},
		Usage:  healthUsage{ComputedAt: now}, Review: healthReview{ComputedAt: now}, Build: healthBuild{Version: buildinfo.Version, ComputedAt: now},
	}
	ctx := r.Context()
	err := s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = '10s'"); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT organizations_active, organizations_suspended, organizations_deleted, agents_active, agents_seen, certificates_expiring,
				deliveries_queued, deliveries_sending, deliveries_failed, gaps_open, usage_rows, review_halted, review_queued, review_reviewing
			FROM waf.staff_health($1, $2::interval, $3::interval, $4::interval)`, now, healthSeenWindow.String(), healthExpiryWindow.String(), healthRecentWindow.String()).
			Scan(&view.Organizations.Active, &view.Organizations.Suspended, &view.Organizations.Deleted, &view.Agents.Active, &view.Agents.SeenRecently, &view.Agents.CertificatesExpiring,
				&view.AlertDeliveries.Queued, &view.AlertDeliveries.Sending, &view.AlertDeliveries.FailedLastHour, &view.Usage.OpenGaps, &view.Usage.MinuteRowsLastHour,
				&view.Review.HaltedOrganizations, &view.Review.Queued, &view.Review.Reviewing)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT count(*), coalesce((SELECT m.name FROM waf.schema_migrations m ORDER BY m.version DESC LIMIT 1), '') FROM waf.schema_migrations").
			Scan(&view.Migrations.Applied, &view.Migrations.Latest)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		core.Fail(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	if err != nil {
		unavailable(w)
		return
	}
	view.Review.Halted = view.Review.HaltedOrganizations > 0
	s.health.put(view, now)
	core.JSON(w, http.StatusOK, view)
}

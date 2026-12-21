package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/alerts"
	"wafcore/internal/control/core"
	"wafcore/internal/control/events"
	"wafcore/internal/control/review"
	ledger "wafcore/internal/control/usage"
)

const (
	backlogAge   = 2 * time.Minute
	stuckAge     = 5 * time.Minute
	disputeSpan  = 24 * time.Hour
	sourceBudget = 8 * time.Second
)

type alertConfig struct {
	allow    []string
	interval time.Duration
	poll     time.Duration
	rules    ledger.Rules
}

func signalRules() ledger.Rules {
	rules := ledger.DefaultRules()
	rules.RefusalThreshold, rules.DroppedThreshold, rules.SurgeFactorPercent = 1, 1, 150
	return rules
}

func signalDuration(getenv func(string) string, name string, least, most time.Duration) (time.Duration, error) {
	text := strings.TrimSpace(getenv(name))
	if text == "" {
		return 0, nil
	}
	value, err := time.ParseDuration(text)
	if err != nil || value < least || value > most {
		return 0, fmt.Errorf("%s must be a duration between %s and %s", name, least, most)
	}
	return value, nil
}

func loadAlertConfig(getenv func(string) string) (alertConfig, error) {
	cfg := alertConfig{interval: time.Minute, poll: 5 * time.Second, rules: signalRules()}
	for _, entry := range strings.Split(getenv("CONTROL_ALERT_WEBHOOK_ALLOW"), ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			cfg.allow = append(cfg.allow, entry)
		}
	}
	interval, err := signalDuration(getenv, "CONTROL_ALERT_INTERVAL", time.Second, time.Hour)
	if err != nil {
		return cfg, err
	}
	if interval > 0 {
		if interval%time.Second != 0 {
			return cfg, errors.New("CONTROL_ALERT_INTERVAL must be a whole number of seconds")
		}
		cfg.interval = interval
	}
	poll, err := signalDuration(getenv, "CONTROL_ALERT_POLL", 100*time.Millisecond, time.Minute)
	if err != nil {
		return cfg, err
	}
	if poll > 0 {
		cfg.poll = poll
	}
	for _, item := range []struct {
		name   string
		target *time.Duration
		least  time.Duration
	}{
		{"CONTROL_SIGNAL_LAG", &cfg.rules.Lag, time.Minute},
		{"CONTROL_SIGNAL_REFUSAL_WINDOW", &cfg.rules.RefusalWindow, time.Minute},
		{"CONTROL_SIGNAL_GAP_AFTER", &cfg.rules.GapAfter, time.Second},
		{"CONTROL_SIGNAL_SILENT_AFTER", &cfg.rules.SilentAfter, time.Minute},
	} {
		value, err := signalDuration(getenv, item.name, item.least, 24*time.Hour)
		if err != nil {
			return cfg, err
		}
		if value > 0 {
			*item.target = value
		}
	}
	return cfg, nil
}

func usageFeed(service *ledger.Service, rules ledger.Rules) alerts.Feed {
	kinds := []string{alerts.KindTrafficSurge, alerts.KindRefusalSeries, alerts.KindUsageGap, alerts.KindUsageConflict, alerts.KindUsageStorage, alerts.KindUsageEpoch, alerts.KindEventsDropped}
	known := map[string]bool{}
	for _, kind := range kinds {
		known[kind] = true
	}
	return alerts.Feed{Name: "usage", Kinds: kinds, Source: alerts.SourceFunc(func(ctx context.Context, org string, at time.Time) ([]alerts.Finding, error) {
		found, err := service.Signals(ctx, org, at, rules)
		if err != nil {
			return nil, err
		}
		out := make([]alerts.Finding, 0, len(found))
		for _, item := range found {
			if !known[item.Kind] {
				continue
			}
			numbers := alerts.Whole(item.Numbers)
			if numbers["ratio_percent"] == 0 {
				delete(numbers, "ratio_percent")
			}
			out = append(out, alerts.Finding{Key: item.Key, Kind: item.Kind, Severity: item.Severity, SiteID: item.SiteID, AgentID: item.AgentID, Numbers: numbers, FirstSeen: item.FirstSeen, LastSeen: item.LastSeen})
		}
		return out, nil
	})}
}

func spendFeed(store review.Store) alerts.Feed {
	return alerts.Feed{Name: "spending", Kinds: []string{alerts.KindSpendCap}, Source: alerts.SourceFunc(func(ctx context.Context, org string, at time.Time) ([]alerts.Finding, error) {
		settings, err := store.Settings(ctx, org)
		if err != nil {
			return nil, err
		}
		if settings.MonthlyCapNanoUSD <= 0 || settings.Provider != "celeris" {
			return nil, nil
		}
		month := at.UTC().Format("2006-01")
		budget, err := store.Budget(ctx, org, month, at)
		if err != nil {
			return nil, err
		}
		used := budget.SpentNanoUSD + budget.UnreconciledNanoUSD
		percent := float64(used) * 100 / float64(settings.MonthlyCapNanoUSD)
		if percent < 1 {
			return nil, nil
		}
		return []alerts.Finding{{Key: "spend_cap:review:" + month, Kind: alerts.KindSpendCap, Severity: alerts.SeverityWarning, Numbers: map[string]float64{"percent": float64(int64(percent))}, FirstSeen: at, LastSeen: at}}, nil
	})}
}

func siteCounts(ctx context.Context, app *core.App, org, query string, args ...any) (map[string]int64, error) {
	out := map[string]int64{}
	err := app.Tx(ctx, org, "", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var site string
			var count int64
			if err := rows.Scan(&site, &count); err != nil {
				return err
			}
			out[site] = count
		}
		return rows.Err()
	})
	return out, err
}

func backlogFeed(app *core.App) alerts.Feed {
	return alerts.Feed{Name: "tasks", Kinds: []string{alerts.KindTaskBacklog}, Source: alerts.SourceFunc(func(ctx context.Context, org string, at time.Time) ([]alerts.Finding, error) {
		counts, err := siteCounts(ctx, app, org, "SELECT site_id::text, count(*) FROM waf.agent_commands WHERE org_id = $1::uuid AND state = 'queued' AND created_at < $2 AND expires_at > $3 GROUP BY site_id", org, at.Add(-backlogAge), at)
		if err != nil {
			return nil, err
		}
		out := make([]alerts.Finding, 0, len(counts))
		for site, count := range counts {
			out = append(out, alerts.Finding{Key: "task_backlog:" + site, Kind: alerts.KindTaskBacklog, Severity: alerts.SeverityWarning, SiteID: site, Numbers: map[string]float64{"pending": float64(count)}, FirstSeen: at, LastSeen: at})
		}
		return out, nil
	})}
}

func stuckFeed(app *core.App) alerts.Feed {
	return alerts.Feed{Name: "restrictions", Kinds: []string{alerts.KindRestrictionStuck}, Source: alerts.SourceFunc(func(ctx context.Context, org string, at time.Time) ([]alerts.Finding, error) {
		counts, err := siteCounts(ctx, app, org, "SELECT site_id::text, count(*) FROM waf.managed_restrictions WHERE org_id = $1::uuid AND state IN ('revoking', 'failed', 'partial') AND updated_at < $2 GROUP BY site_id", org, at.Add(-stuckAge))
		if err != nil {
			return nil, err
		}
		out := make([]alerts.Finding, 0, len(counts))
		for site, count := range counts {
			out = append(out, alerts.Finding{Key: "restriction_stuck:" + site, Kind: alerts.KindRestrictionStuck, Severity: alerts.SeverityCritical, SiteID: site, Numbers: map[string]float64{"stuck": float64(count)}, FirstSeen: at, LastSeen: at})
		}
		return out, nil
	})}
}

func disputeFeed(app *core.App) alerts.Feed {
	return alerts.Feed{Name: "disputes", Kinds: []string{alerts.KindRefusalDisputed}, Source: alerts.SourceFunc(func(ctx context.Context, org string, at time.Time) ([]alerts.Finding, error) {
		counts, err := events.DisputeCounts(ctx, app, org, at.Add(-disputeSpan))
		if err != nil {
			return nil, err
		}
		perSite := map[string]*alerts.Finding{}
		order := []string{}
		for _, item := range counts {
			found := perSite[item.SiteID]
			if found == nil {
				found = &alerts.Finding{Key: "refusal_disputed:" + item.SiteID, Kind: alerts.KindRefusalDisputed, Severity: alerts.SeverityInfo, SiteID: item.SiteID, Numbers: map[string]float64{}, FirstSeen: item.First, LastSeen: item.Last}
				perSite[item.SiteID] = found
				order = append(order, item.SiteID)
			}
			found.Numbers["disputes"] += float64(item.Count)
			found.Numbers["routes"]++
			if item.First.Before(found.FirstSeen) {
				found.FirstSeen = item.First
			}
			if item.Last.After(found.LastSeen) {
				found.LastSeen = item.Last
			}
		}
		out := make([]alerts.Finding, 0, len(order))
		for _, site := range order {
			out = append(out, *perSite[site])
		}
		return out, nil
	})}
}

func newAlerts(app *core.App, cfg alertConfig, usageService *ledger.Service, secretsDir string, out io.Writer) (*alerts.Service, error) {
	sealing := sha256.Sum256(append([]byte("wafcore-alert-endpoints\x00"), app.Config.MFAKey...))
	fleet := alerts.NewPostgresFleet(app)
	var roots *x509.CertPool
	if len(cfg.allow) > 0 {
		data, err := os.ReadFile(filepath.Join(secretsDir, "ca.crt"))
		if err != nil {
			return nil, errors.New("local root certificate could not be read for the allowed webhook receivers")
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(data) {
			return nil, errors.New("local root certificate is invalid")
		}
	}
	feeds := []alerts.Feed{
		alerts.AgentSilent(fleet), alerts.CertificateExpiry(fleet), usageFeed(usageService, cfg.rules),
		spendFeed(review.NewPostgres(app)), backlogFeed(app), stuckFeed(app), disputeFeed(app),
		alerts.OwnerlessTasks(app), alerts.WithheldResponses(app),
	}
	return alerts.New(alerts.Deps{
		Store: alerts.NewPostgres(app), Clock: appClock{now: app.Now}, Logger: slog.New(slog.NewTextHandler(out, nil)), Feeds: feeds,
		SecretKey: sealing[:], Product: app.Config.Product, PublicURL: app.Config.LinkURL, Allow: cfg.allow, RootCAs: roots,
		Interval: cfg.interval, Poll: cfg.poll,
	})
}

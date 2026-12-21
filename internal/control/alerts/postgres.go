package alerts

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/ids"
)

const agentRows = 5000

type Postgres struct {
	app *core.App
}

func NewPostgres(app *core.App) *Postgres {
	return &Postgres{app: app}
}

func (p *Postgres) tx(ctx context.Context, org string, fn func(tx pgx.Tx) error) error {
	return p.app.Tx(ctx, org, "", fn)
}

func (p *Postgres) audit(ctx context.Context, tx pgx.Tx, entry AuditEntry) error {
	if entry.Actor == nil || entry.Action == "" {
		return nil
	}
	return p.app.Audit(ctx, tx, entry.Actor, entry.Action, entry.TargetType, entry.TargetID, entry.Summary, entry.Reason)
}

func moment(at *time.Time) time.Time {
	if at == nil {
		return time.Time{}
	}
	return at.UTC()
}

func instant(at time.Time) *time.Time {
	if at.IsZero() {
		return nil
	}
	return &at
}

const ruleColumns = `r.id, r.org_id::text, r.kind, r.enabled, r.severity, r.thresholds, r.cooldown_seconds, r.resolve_after, r.channels, r.is_default, r.revision, r.created_at, r.updated_at, r.updated_by`

func scanRule(row pgx.Row) (Rule, error) {
	var out Rule
	var thresholds []byte
	err := row.Scan(&out.ID, &out.Org, &out.Kind, &out.Enabled, &out.Severity, &thresholds, &out.CooldownSeconds, &out.ResolveAfter, &out.Channels, &out.Default, &out.Revision, &out.CreatedAt, &out.UpdatedAt, &out.UpdatedBy)
	if err != nil {
		return out, err
	}
	out.CreatedAt, out.UpdatedAt, out.Thresholds = out.CreatedAt.UTC(), out.UpdatedAt.UTC(), map[string]float64{}
	return out, json.Unmarshal(thresholds, &out.Thresholds)
}

func (p *Postgres) rules(ctx context.Context, tx pgx.Tx, org string) ([]Rule, error) {
	rows, err := tx.Query(ctx, "SELECT "+ruleColumns+" FROM waf.alert_rules r WHERE r.org_id = $1 ORDER BY r.seq", org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		rule, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rule)
	}
	return out, rows.Err()
}

func (p *Postgres) insertRule(ctx context.Context, tx pgx.Tx, org string, rule Rule) error {
	thresholds, err := json.Marshal(cloneNumbers(rule.Thresholds))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO waf.alert_rules (id, org_id, kind, enabled, severity, thresholds, cooldown_seconds, resolve_after, channels, is_default, revision, created_at, updated_at, updated_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 1, $11, $12, $13)`,
		rule.ID, org, rule.Kind, rule.Enabled, rule.Severity, thresholds, rule.CooldownSeconds, rule.ResolveAfter, rule.Channels, rule.Default, rule.CreatedAt, rule.UpdatedAt, rule.UpdatedBy)
	return err
}

func (p *Postgres) ensure(ctx context.Context, tx pgx.Tx, org string, now time.Time) (bool, int64, error) {
	if _, err := tx.Exec(ctx, "INSERT INTO waf.alert_state (org_id) SELECT o.id FROM waf.organizations o WHERE o.id = $1 AND o.status <> 'deleted' ON CONFLICT (org_id) DO NOTHING", org); err != nil {
		return false, 0, err
	}
	seeded, last := false, int64(0)
	err := tx.QueryRow(ctx, `SELECT s.seeded, s.last_slot FROM waf.alert_state s JOIN waf.organizations o ON o.id = s.org_id
		WHERE s.org_id = $1 AND o.status <> 'deleted' FOR UPDATE OF s`, org).Scan(&seeded, &last)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, 0, nil
	}
	if err != nil || seeded {
		return err == nil, last, err
	}
	for _, rule := range DefaultRules(now) {
		if err := p.insertRule(ctx, tx, org, rule); err != nil {
			return false, 0, err
		}
	}
	_, err = tx.Exec(ctx, "UPDATE waf.alert_state SET seeded = true WHERE org_id = $1", org)
	return err == nil, last, err
}

func (p *Postgres) Organisations(ctx context.Context, every bool) ([]string, error) {
	out := []string{}
	err := p.app.System(ctx, func(tx pgx.Tx) error {
		out = out[:0]
		rows, err := tx.Query(ctx, "SELECT listed::text FROM waf.alert_organizations($1) AS listed", every)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			org := ""
			if err := rows.Scan(&org); err != nil {
				return err
			}
			out = append(out, org)
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) Rules(ctx context.Context, org string, now time.Time) ([]Rule, error) {
	out := []Rule{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		if _, _, err := p.ensure(ctx, tx, org, now); err != nil {
			return err
		}
		found, err := p.rules(ctx, tx, org)
		out = found
		return err
	})
	return out, err
}

func (p *Postgres) CreateRule(ctx context.Context, org string, rule Rule, limit int, entry AuditEntry) (Rule, error) {
	out := cloneRule(rule)
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		live, _, err := p.ensure(ctx, tx, org, rule.CreatedAt)
		if err != nil {
			return err
		}
		if !live {
			return ErrNotFound
		}
		held := 0
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM waf.alert_rules WHERE org_id = $1", org).Scan(&held); err != nil {
			return err
		}
		if held >= limit {
			return ErrLimit
		}
		if err := p.insertRule(ctx, tx, org, rule); err != nil {
			return err
		}
		return p.audit(ctx, tx, entry)
	})
	out.Org, out.Revision = org, 1
	return out, err
}

func (p *Postgres) UpdateRule(ctx context.Context, org, id string, change func(current Rule) (Rule, AuditEntry, error)) (Rule, error) {
	var out Rule
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		current, err := scanRule(tx.QueryRow(ctx, "SELECT "+ruleColumns+" FROM waf.alert_rules r WHERE r.org_id = $1 AND r.id = $2 FOR UPDATE", org, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		next, entry, err := change(cloneRule(current))
		if err != nil {
			return err
		}
		thresholds, err := json.Marshal(cloneNumbers(next.Thresholds))
		if err != nil {
			return err
		}
		stored := cloneRule(next)
		stored.ID, stored.Org, stored.Kind, stored.Default, stored.CreatedAt = current.ID, org, current.Kind, current.Default, current.CreatedAt
		err = tx.QueryRow(ctx, `UPDATE waf.alert_rules SET enabled = $3, severity = $4, thresholds = $5, cooldown_seconds = $6, resolve_after = $7, channels = $8,
				revision = revision + 1, updated_at = $9, updated_by = $10
			WHERE org_id = $1 AND id = $2 RETURNING revision`,
			org, id, stored.Enabled, stored.Severity, thresholds, stored.CooldownSeconds, stored.ResolveAfter, stored.Channels, stored.UpdatedAt, stored.UpdatedBy).Scan(&stored.Revision)
		if err != nil {
			return err
		}
		out = stored
		return p.audit(ctx, tx, entry)
	})
	return out, err
}

func (p *Postgres) DeleteRule(ctx context.Context, org, id string, entry AuditEntry) error {
	return p.tx(ctx, org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM waf.alert_rules WHERE org_id = $1 AND id = $2", org, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return p.audit(ctx, tx, entry)
	})
}

const alertColumns = `a.id, a.org_id::text, a.rule_id, a.kind, a.severity, a.finding_key, coalesce(a.site_id::text, ''), coalesce(a.agent_id::text, ''), a.state, a.resolution,
	a.numbers, a.codes, a.occurrences, a.misses, a.notices, a.first_seen, a.last_seen, a.opened_at, a.resolved_at, a.notified_at, a.muted_until, a.mute_reason, a.muted_by`

func scanAlert(row pgx.Row) (Alert, error) {
	var out Alert
	var numbers, codes []byte
	var resolved, notified, muted *time.Time
	err := row.Scan(&out.ID, &out.Org, &out.RuleID, &out.Kind, &out.Severity, &out.Key, &out.SiteID, &out.AgentID, &out.State, &out.Resolution,
		&numbers, &codes, &out.Occurrences, &out.Misses, &out.Notices, &out.FirstSeen, &out.LastSeen, &out.OpenedAt, &resolved, &notified, &muted, &out.MuteReason, &out.MutedBy)
	if err != nil {
		return out, err
	}
	out.FirstSeen, out.LastSeen, out.OpenedAt = out.FirstSeen.UTC(), out.LastSeen.UTC(), out.OpenedAt.UTC()
	out.ResolvedAt, out.NotifiedAt, out.MutedUntil = moment(resolved), moment(notified), moment(muted)
	out.Numbers, out.Codes = map[string]float64{}, map[string]string{}
	if err := json.Unmarshal(numbers, &out.Numbers); err != nil {
		return out, err
	}
	return out, json.Unmarshal(codes, &out.Codes)
}

func collectAlerts(rows pgx.Rows) ([]Alert, error) {
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		alert, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, alert)
	}
	return out, rows.Err()
}

func encodeMaps(alert Alert) ([]byte, []byte, error) {
	numbers, err := json.Marshal(cloneNumbers(alert.Numbers))
	if err != nil {
		return nil, nil, err
	}
	codes, err := json.Marshal(cloneCodes(alert.Codes))
	return numbers, codes, err
}

type deliveryRow struct {
	delivery Delivery
	body     []byte
}

func (p *Postgres) insertDelivery(ctx context.Context, tx pgx.Tx, row Delivery, body []byte, lease *time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO waf.alert_deliveries (id, org_id, alert_id, rule_id, endpoint_id, channel, event, sequence, body, state, attempts, error_class, recipients,
			created_at, next_attempt_at, expires_at, finished_at, lease_until)
		VALUES ($1, $2, nullif($3, ''), $4, nullif($5, ''), $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)`,
		row.ID, row.Org, row.AlertID, row.RuleID, row.EndpointID, row.Channel, row.Event, row.Sequence, body, row.State, row.Attempts, row.ErrorClass, row.Recipients,
		row.CreatedAt, row.NextAttemptAt, row.ExpiresAt, instant(row.FinishedAt), lease)
	return err
}

func (p *Postgres) fanOut(ctx context.Context, tx pgx.Tx, round Round, notices []Notice, out *Outcome) error {
	org, at := round.Org, round.At
	var endpoints, kinds, recipients []string
	pending := map[string]int{}
	loadedEndpoints, loadedMail, recent := false, false, 0
	for _, notice := range notices {
		base := Delivery{Org: org, AlertID: notice.AlertID, RuleID: notice.RuleID, Event: notice.Event, Sequence: notice.Sequence, CreatedAt: at, NextAttemptAt: at, ExpiresAt: at.Add(round.FanOut.Deadline)}
		if slices.ContainsFunc(notice.Channels, func(channel string) bool { return contains(endpointKinds, channel) }) {
			if !loadedEndpoints {
				loadedEndpoints = true
				rows, err := tx.Query(ctx, `SELECT e.id, e.kind, (SELECT count(*) FROM waf.alert_deliveries d WHERE d.org_id = e.org_id AND d.endpoint_id = e.id AND d.state IN ('queued', 'sending'))
					FROM waf.alert_endpoints e WHERE e.org_id = $1 AND e.enabled ORDER BY e.seq`, org)
				if err != nil {
					return err
				}
				for rows.Next() {
					id, kind, waiting := "", "", 0
					if err := rows.Scan(&id, &kind, &waiting); err != nil {
						rows.Close()
						return err
					}
					endpoints, kinds = append(endpoints, id), append(kinds, kind)
					pending[id] = waiting
				}
				rows.Close()
				if err := rows.Err(); err != nil {
					return err
				}
			}
			for index, endpoint := range endpoints {
				if !contains(notice.Channels, kinds[index]) {
					continue
				}
				row := base
				row.ID, row.Channel, row.EndpointID, row.State = ids.NewAt("dlv_", at), kinds[index], endpoint, DeliveryQueued
				body := notice.Body
				if pending[endpoint] >= round.FanOut.QueuePerEndpoint {
					row.State, row.ErrorClass, row.FinishedAt, body = DeliveryDropped, ErrorQueueFull, at, nil
					out.Dropped++
				} else {
					pending[endpoint]++
					out.Queued++
				}
				if err := p.insertDelivery(ctx, tx, row, body, nil); err != nil {
					return err
				}
			}
		}
		if !contains(notice.Channels, ChannelEmail) {
			continue
		}
		if !loadedMail {
			loadedMail = true
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM waf.alert_deliveries WHERE org_id = $1 AND channel = 'email' AND state = 'delivered' AND created_at > $2", org, at.Add(-time.Hour)).Scan(&recent); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `SELECT u.email FROM waf.memberships m JOIN waf.users u ON u.id = m.user_id
				WHERE m.org_id = $1 AND m.role = ANY($2) AND u.status = 'active' AND u.email_verified_at IS NOT NULL ORDER BY u.email LIMIT $3`,
				org, round.FanOut.MailRoles, max(round.FanOut.MailRecipients, 0))
			if err != nil {
				return err
			}
			for rows.Next() {
				email := ""
				if err := rows.Scan(&email); err != nil {
					rows.Close()
					return err
				}
				recipients = append(recipients, email)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		row := base
		row.ID, row.Channel, row.FinishedAt = ids.NewAt("dlv_", at), ChannelEmail, at
		switch {
		case recent >= round.FanOut.MailPerHour:
			row.State, row.ErrorClass = DeliveryDropped, ErrorMailRate
			out.MailDropped++
		case len(recipients) == 0:
			row.State, row.ErrorClass = DeliveryDropped, ErrorNoRecipients
			out.MailDropped++
		default:
			row.State, row.Attempts, row.Recipients = DeliveryDelivered, 1, len(recipients)
			for _, recipient := range recipients {
				if err := p.app.Mail(ctx, tx, org, recipient, "alert", notice.MailSubject, notice.MailBody); err != nil {
					return err
				}
			}
			recent++
			out.Mailed++
		}
		if err := p.insertDelivery(ctx, tx, row, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

func (p *Postgres) Evaluate(ctx context.Context, round Round, decide func(snapshot Snapshot) (Changes, error)) (Outcome, error) {
	var out Outcome
	org := round.Org
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		out = Outcome{}
		live, last, err := p.ensure(ctx, tx, org, round.At)
		if err != nil || !live || round.Slot <= last {
			return err
		}
		snapshot := Snapshot{}
		if snapshot.Rules, err = p.rules(ctx, tx, org); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT "+alertColumns+" FROM waf.alerts a WHERE a.org_id = $1 AND a.state = 'firing' ORDER BY a.seq", org)
		if err != nil {
			return err
		}
		if snapshot.Open, err = collectAlerts(rows); err != nil {
			return err
		}
		changes, err := decide(snapshot)
		if err != nil {
			return err
		}
		for _, alert := range changes.Updated {
			numbers, codes, err := encodeMaps(alert)
			if err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `UPDATE waf.alerts SET severity = $3, site_id = nullif($4, '')::uuid, agent_id = nullif($5, '')::uuid, state = $6, resolution = $7, numbers = $8, codes = $9,
					occurrences = $10, misses = $11, notices = $12, first_seen = $13, last_seen = $14, resolved_at = $15, notified_at = $16
				WHERE org_id = $1 AND id = $2`,
				org, alert.ID, alert.Severity, alert.SiteID, alert.AgentID, alert.State, alert.Resolution, numbers, codes,
				alert.Occurrences, alert.Misses, alert.Notices, alert.FirstSeen, alert.LastSeen, instant(alert.ResolvedAt), instant(alert.NotifiedAt))
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return ErrNotFound
			}
		}
		for _, alert := range changes.Opened {
			numbers, codes, err := encodeMaps(alert)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO waf.alerts (id, org_id, rule_id, kind, severity, finding_key, site_id, agent_id, state, resolution, numbers, codes, occurrences, misses, notices,
					first_seen, last_seen, opened_at, resolved_at, notified_at)
				VALUES ($1, $2, $3, $4, $5, $6, nullif($7, '')::uuid, nullif($8, '')::uuid, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)`,
				alert.ID, org, alert.RuleID, alert.Kind, alert.Severity, alert.Key, alert.SiteID, alert.AgentID, alert.State, alert.Resolution, numbers, codes,
				alert.Occurrences, alert.Misses, alert.Notices, alert.FirstSeen, alert.LastSeen, alert.OpenedAt, instant(alert.ResolvedAt), instant(alert.NotifiedAt))
			if err != nil {
				return err
			}
		}
		if err := p.fanOut(ctx, tx, round, changes.Notices, &out); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.alert_state SET last_slot = $2, evaluated_at = $3 WHERE org_id = $1", org, round.Slot, round.At); err != nil {
			return err
		}
		out.Applied = true
		return nil
	})
	if err != nil {
		return Outcome{}, err
	}
	return out, nil
}

func (p *Postgres) Alerts(ctx context.Context, org string, filter AlertFilter) ([]Alert, error) {
	out := []Alert{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+alertColumns+` FROM waf.alerts a
			WHERE a.org_id = $1 AND ($2 = '' OR a.state = $2)
				AND ($3 = 0 OR ($3 > 0) = (a.muted_until IS NOT NULL AND a.muted_until > $4))
				AND ($5 = '' OR a.kind = $5) AND ($6 = '' OR a.severity = $6)
				AND ($7 = '' OR a.site_id = nullif($7, '')::uuid) AND ($8 = '' OR a.rule_id = $8)
				AND ($9 = '' OR a.seq < (SELECT c.seq FROM waf.alerts c WHERE c.org_id = $1 AND c.id = $9))
			ORDER BY a.seq DESC LIMIT $10`,
			org, filter.State, filter.Muted, filter.At, filter.Kind, filter.Severity, filter.SiteID, filter.RuleID, filter.After, max(filter.Limit, 1))
		if err != nil {
			return err
		}
		out, err = collectAlerts(rows)
		return err
	})
	return out, err
}

func (p *Postgres) Alert(ctx context.Context, org, id string) (Alert, error) {
	var out Alert
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		found, err := scanAlert(tx.QueryRow(ctx, "SELECT "+alertColumns+" FROM waf.alerts a WHERE a.org_id = $1 AND a.id = $2", org, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		out = found
		return err
	})
	return out, err
}

func (p *Postgres) SetMute(ctx context.Context, org, id string, mute Mute, entry AuditEntry) (Alert, error) {
	var out Alert
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		state := ""
		err := tx.QueryRow(ctx, "SELECT a.state FROM waf.alerts a WHERE a.org_id = $1 AND a.id = $2 FOR UPDATE", org, id).Scan(&state)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state != StateFiring {
			return ErrConflict
		}
		if mute.Until.IsZero() {
			mute.Reason, mute.By = "", ""
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.alerts SET muted_until = $3, mute_reason = $4, muted_by = $5 WHERE org_id = $1 AND id = $2", org, id, instant(mute.Until), mute.Reason, mute.By); err != nil {
			return err
		}
		if out, err = scanAlert(tx.QueryRow(ctx, "SELECT "+alertColumns+" FROM waf.alerts a WHERE a.org_id = $1 AND a.id = $2", org, id)); err != nil {
			return err
		}
		return p.audit(ctx, tx, entry)
	})
	return out, err
}

const endpointColumns = `e.id, e.org_id::text, e.kind, e.target, e.sealed_url, e.url_digest, e.enabled, e.sealed_secret, e.secret_version, e.consecutive_failures, e.last_status_class, e.last_delivery_at, e.created_at, e.updated_at, e.updated_by`

func scanEndpoint(row pgx.Row) (Endpoint, error) {
	var out Endpoint
	var last *time.Time
	err := row.Scan(&out.ID, &out.Org, &out.Kind, &out.Target, &out.SealedURL, &out.URLDigest, &out.Enabled, &out.Sealed, &out.SecretVersion, &out.ConsecutiveFailures, &out.LastStatusClass, &last, &out.CreatedAt, &out.UpdatedAt, &out.UpdatedBy)
	out.LastDeliveryAt, out.CreatedAt, out.UpdatedAt = moment(last), out.CreatedAt.UTC(), out.UpdatedAt.UTC()
	return out, err
}

func (p *Postgres) Endpoints(ctx context.Context, org string) ([]Endpoint, error) {
	out := []Endpoint{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		out = out[:0]
		rows, err := tx.Query(ctx, "SELECT "+endpointColumns+" FROM waf.alert_endpoints e WHERE e.org_id = $1 ORDER BY e.seq", org)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			endpoint, err := scanEndpoint(rows)
			if err != nil {
				return err
			}
			out = append(out, endpoint)
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) Endpoint(ctx context.Context, org, id string) (Endpoint, error) {
	var out Endpoint
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		found, err := scanEndpoint(tx.QueryRow(ctx, "SELECT "+endpointColumns+" FROM waf.alert_endpoints e WHERE e.org_id = $1 AND e.id = $2", org, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		out = found
		return err
	})
	return out, err
}

func serial(ctx context.Context, tx pgx.Tx, org string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('waf.alert_endpoints:' || $1::text, 0))", org)
	return err
}

func distinct(ctx context.Context, tx pgx.Tx, org, except string, endpoint Endpoint) error {
	if len(endpoint.URLDigest) != sha256.Size || len(endpoint.SealedURL) == 0 || endpoint.Target == "" {
		return ErrConflict
	}
	taken := false
	err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM waf.alert_endpoints e WHERE e.org_id = $1 AND e.url_digest = $2 AND e.id <> $3)", org, endpoint.URLDigest, except).Scan(&taken)
	if err == nil && taken {
		return ErrDuplicate
	}
	return err
}

func (p *Postgres) CreateEndpoint(ctx context.Context, org string, endpoint Endpoint, limit int, entry AuditEntry) (Endpoint, error) {
	out := cloneEndpoint(endpoint)
	out.Org = org
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		if err := serial(ctx, tx, org); err != nil {
			return err
		}
		live, held := false, 0
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM waf.organizations o WHERE o.id = $1 AND o.status <> 'deleted'),
			(SELECT count(*) FROM waf.alert_endpoints e WHERE e.org_id = $1)`, org).Scan(&live, &held)
		if err != nil {
			return err
		}
		if !live {
			return ErrNotFound
		}
		if held >= limit {
			return ErrLimit
		}
		if err := distinct(ctx, tx, org, "", endpoint); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO waf.alert_endpoints (id, org_id, kind, target, sealed_url, url_digest, enabled, sealed_secret, secret_version, created_at, updated_at, updated_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			endpoint.ID, org, endpoint.Kind, endpoint.Target, endpoint.SealedURL, endpoint.URLDigest, endpoint.Enabled, endpoint.Sealed, endpoint.SecretVersion, endpoint.CreatedAt, endpoint.UpdatedAt, endpoint.UpdatedBy)
		if err != nil {
			return err
		}
		return p.audit(ctx, tx, entry)
	})
	return out, err
}

func (p *Postgres) UpdateEndpoint(ctx context.Context, org, id string, now time.Time, change func(current Endpoint) (Endpoint, AuditEntry, error)) (Endpoint, error) {
	var out Endpoint
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		if err := serial(ctx, tx, org); err != nil {
			return err
		}
		current, err := scanEndpoint(tx.QueryRow(ctx, "SELECT "+endpointColumns+" FROM waf.alert_endpoints e WHERE e.org_id = $1 AND e.id = $2 FOR UPDATE", org, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		next, entry, err := change(cloneEndpoint(current))
		if err != nil {
			return err
		}
		if err := distinct(ctx, tx, org, id, next); err != nil {
			return err
		}
		current.Target, current.SealedURL, current.URLDigest = next.Target, next.SealedURL, next.URLDigest
		current.Enabled, current.Sealed, current.SecretVersion, current.UpdatedAt, current.UpdatedBy = next.Enabled, next.Sealed, next.SecretVersion, next.UpdatedAt, next.UpdatedBy
		_, err = tx.Exec(ctx, `UPDATE waf.alert_endpoints SET target = $3, sealed_url = $4, url_digest = $5, enabled = $6, sealed_secret = $7, secret_version = $8, updated_at = $9, updated_by = $10
			WHERE org_id = $1 AND id = $2`,
			org, id, current.Target, current.SealedURL, current.URLDigest, current.Enabled, current.Sealed, current.SecretVersion, current.UpdatedAt, current.UpdatedBy)
		if err != nil {
			return err
		}
		if !current.Enabled {
			_, err = tx.Exec(ctx, `UPDATE waf.alert_deliveries SET state = 'failed', error_class = $3, finished_at = $4, body = NULL
				WHERE org_id = $1 AND endpoint_id = $2 AND state = 'queued'`, org, id, ErrorEndpointOff, now)
			if err != nil {
				return err
			}
		}
		out = current
		return p.audit(ctx, tx, entry)
	})
	return out, err
}

func (p *Postgres) DeleteEndpoint(ctx context.Context, org, id string, entry AuditEntry) error {
	return p.tx(ctx, org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM waf.alert_endpoints WHERE org_id = $1 AND id = $2", org, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return p.audit(ctx, tx, entry)
	})
}

func (p *Postgres) StartTest(ctx context.Context, org, endpoint string, start TestStart, entry AuditEntry) (Job, error) {
	var out Job
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		if err := serial(ctx, tx, org); err != nil {
			return err
		}
		target, err := scanEndpoint(tx.QueryRow(ctx, "SELECT "+endpointColumns+" FROM waf.alert_endpoints e WHERE e.org_id = $1 AND e.id = $2", org, endpoint))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		recent := 0
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM waf.alert_deliveries WHERE org_id = $1 AND event = 'test' AND created_at > $2", org, start.Delivery.CreatedAt.Add(-time.Minute)).Scan(&recent); err != nil {
			return err
		}
		if recent >= start.PerMinute {
			return ErrRate
		}
		row := start.Delivery
		name := ""
		if err := tx.QueryRow(ctx, "SELECT o.name FROM waf.organizations o WHERE o.id = $1", org).Scan(&name); err != nil {
			return err
		}
		row.Org, row.EndpointID, row.Channel, row.Event, row.AlertID, row.RuleID = org, endpoint, target.Kind, EventTest, "", ""
		row.State, row.Attempts = DeliverySending, 1
		lease := row.CreatedAt.Add(start.Lease)
		if err := p.insertDelivery(ctx, tx, row, start.Body, &lease); err != nil {
			return err
		}
		out = Job{Delivery: row, OrgName: name, Target: target.Target, SealedURL: target.SealedURL, Sealed: target.Sealed, Body: append([]byte(nil), start.Body...)}
		return p.audit(ctx, tx, entry)
	})
	if err != nil {
		return Job{}, err
	}
	return out, nil
}

const deliveryColumns = `d.id, d.org_id::text, coalesce(d.alert_id, ''), d.rule_id, coalesce(d.endpoint_id, ''), d.channel, d.event, d.sequence, d.state, d.attempts, d.status_class, d.error_class,
	d.duration_ms, d.recipients, d.created_at, d.next_attempt_at, d.expires_at, d.finished_at`

func deliveryTargets(row *Delivery, finished **time.Time) []any {
	return []any{&row.ID, &row.Org, &row.AlertID, &row.RuleID, &row.EndpointID, &row.Channel, &row.Event, &row.Sequence, &row.State, &row.Attempts, &row.StatusClass, &row.ErrorClass,
		&row.DurationMS, &row.Recipients, &row.CreatedAt, &row.NextAttemptAt, &row.ExpiresAt, finished}
}

func settleDelivery(row *Delivery, finished *time.Time) {
	row.CreatedAt, row.NextAttemptAt, row.ExpiresAt, row.FinishedAt = row.CreatedAt.UTC(), row.NextAttemptAt.UTC(), row.ExpiresAt.UTC(), moment(finished)
}

func (p *Postgres) ClaimDelivery(ctx context.Context, now time.Time, lease time.Duration, limits ClaimLimits) (*Job, error) {
	org, id := "", ""
	err := p.app.System(ctx, func(tx pgx.Tx) error {
		org, id = "", ""
		err := tx.QueryRow(ctx, "SELECT org_id::text, id FROM waf.alert_claim($1, $2::interval, $3, $4, $5, $6)",
			now, lease.String(), limits.PerOrg, limits.PerOrgTarget, limits.PerTarget, limits.MaxAttempts).Scan(&org, &id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil || id == "" {
		return nil, err
	}
	var out Job
	err = p.tx(ctx, org, func(tx pgx.Tx) error {
		out = Job{}
		var finished *time.Time
		targets := append(deliveryTargets(&out.Delivery, &finished), &out.Body, &out.Target, &out.SealedURL, &out.Sealed, &out.OrgName)
		err := tx.QueryRow(ctx, "SELECT "+deliveryColumns+`, d.body, e.target, e.sealed_url, e.sealed_secret, o.name FROM waf.alert_deliveries d
			JOIN waf.alert_endpoints e ON e.org_id = d.org_id AND e.id = d.endpoint_id
			JOIN waf.organizations o ON o.id = d.org_id WHERE d.org_id = $1 AND d.id = $2`, org, id).Scan(targets...)
		settleDelivery(&out.Delivery, finished)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (p *Postgres) FinishDelivery(ctx context.Context, org, id string, result Attempt) error {
	return p.tx(ctx, org, func(tx pgx.Tx) error {
		state, event, endpoint, enabled := "", "", "", false
		err := tx.QueryRow(ctx, `SELECT d.state, d.event, coalesce(d.endpoint_id, ''), coalesce(e.enabled, false) FROM waf.alert_deliveries d
			LEFT JOIN waf.alert_endpoints e ON e.org_id = d.org_id AND e.id = d.endpoint_id WHERE d.org_id = $1 AND d.id = $2 FOR UPDATE OF d`, org, id).Scan(&state, &event, &endpoint, &enabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state != DeliverySending {
			return ErrConflict
		}
		if result.State == DeliveryQueued && !enabled && event != EventTest {
			result.State, result.ErrorClass = DeliveryFailed, ErrorEndpointOff
		}
		if result.State == DeliveryQueued {
			_, err = tx.Exec(ctx, `UPDATE waf.alert_deliveries SET state = 'queued', status_class = $3, error_class = $4, duration_ms = $5, next_attempt_at = $6, lease_until = NULL
				WHERE org_id = $1 AND id = $2`, org, id, result.StatusClass, result.ErrorClass, result.DurationMS, result.NextAttemptAt)
		} else {
			_, err = tx.Exec(ctx, `UPDATE waf.alert_deliveries SET state = $3, status_class = $4, error_class = $5, duration_ms = $6, finished_at = $7, lease_until = NULL, body = NULL
				WHERE org_id = $1 AND id = $2`, org, id, result.State, result.StatusClass, result.ErrorClass, result.DurationMS, result.At)
		}
		if err != nil || endpoint == "" {
			return err
		}
		if result.Sweep {
			_, err = tx.Exec(ctx, `UPDATE waf.alert_deliveries SET state = 'failed', error_class = $3, finished_at = $4, body = NULL
				WHERE org_id = $1 AND endpoint_id = $2 AND state = 'queued'`, org, endpoint, result.ErrorClass, result.At)
			if err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE waf.alert_endpoints SET last_status_class = $3, last_delivery_at = $4, consecutive_failures = CASE WHEN $5 THEN 0 ELSE consecutive_failures + 1 END
			WHERE org_id = $1 AND id = $2`, org, endpoint, result.StatusClass, result.At, result.State == DeliveryDelivered)
		return err
	})
}

func (p *Postgres) Deliveries(ctx context.Context, org string, filter DeliveryFilter) ([]Delivery, error) {
	out := []Delivery{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		out = out[:0]
		rows, err := tx.Query(ctx, "SELECT "+deliveryColumns+` FROM waf.alert_deliveries d
			WHERE d.org_id = $1 AND ($2 = '' OR d.alert_id = $2) AND ($3 = '' OR d.endpoint_id = $3) AND ($4 = '' OR d.channel = $4) AND ($5 = '' OR d.state = $5)
				AND ($6 = '' OR d.seq < (SELECT c.seq FROM waf.alert_deliveries c WHERE c.org_id = $1 AND c.id = $6))
			ORDER BY d.seq DESC LIMIT $7`, org, filter.AlertID, filter.EndpointID, filter.Channel, filter.State, filter.After, max(filter.Limit, 1))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row Delivery
			var finished *time.Time
			if err := rows.Scan(deliveryTargets(&row, &finished)...); err != nil {
				return err
			}
			settleDelivery(&row, finished)
			out = append(out, row)
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) Purge(ctx context.Context, org string) error {
	return p.tx(ctx, org, func(tx pgx.Tx) error {
		for _, table := range []string{"alert_deliveries", "alerts", "alert_endpoints", "alert_rules", "alert_state"} {
			if _, err := tx.Exec(ctx, "DELETE FROM waf."+table+" WHERE org_id = $1", org); err != nil {
				return err
			}
		}
		return nil
	})
}

func (p *Postgres) PurgeDeleted(ctx context.Context) (int64, error) {
	var removed int64
	err := p.app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.alert_purge_deleted()").Scan(&removed)
	})
	return removed, err
}

func (p *Postgres) Cleanup(ctx context.Context, now time.Time, keep time.Duration) (int64, error) {
	var removed int64
	err := p.app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.alert_cleanup($1, $2::interval)", now, keep.String()).Scan(&removed)
	})
	return removed, err
}

type PostgresFleet struct {
	app *core.App
}

func NewPostgresFleet(app *core.App) *PostgresFleet {
	return &PostgresFleet{app: app}
}

func (f *PostgresFleet) Agents(ctx context.Context, org string) ([]AgentRecord, error) {
	out := []AgentRecord{}
	err := f.app.Tx(ctx, org, "", func(tx pgx.Tx) error {
		out = out[:0]
		rows, err := tx.Query(ctx, `SELECT a.id::text, a.site_id::text, a.enrolled_at, a.last_seen_at,
				(SELECT max(c.not_after) FROM waf.agent_certificates c WHERE c.org_id = a.org_id AND c.agent_id = a.id AND c.revoked_at IS NULL)
			FROM waf.agents a WHERE a.org_id = $1 AND a.status = 'active' ORDER BY a.id LIMIT $2`, org, agentRows)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var record AgentRecord
			var seen, expires *time.Time
			if err := rows.Scan(&record.AgentID, &record.SiteID, &record.EnrolledAt, &seen, &expires); err != nil {
				return err
			}
			record.EnrolledAt, record.LastSeen, record.CertificateNotAfter = record.EnrolledAt.UTC(), moment(seen), moment(expires)
			out = append(out, record)
		}
		return rows.Err()
	})
	return out, err
}

package usage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/usagewire"
)

type Postgres struct {
	app *core.App
}

func NewPostgres(app *core.App) *Postgres {
	return &Postgres{app: app}
}

func (p *Postgres) tx(ctx context.Context, org string, fn func(tx pgx.Tx) error) error {
	return p.app.Tx(ctx, org, "", fn)
}

var countColumns = []string{
	"allowed", "observed", "blocked_validation", "blocked_security", "blocked_policy", "blocked_restriction",
	"unavailable", "forwarded", "origin_failed", "response_held", "deferred_forwards",
}

var plainColumns = append(append([]string{"records"}, countColumns...), "decisions", "dropped_events", "dropped_samples")

var latencyColumns = []string{"engine", "total", "upstream"}

func placeholders(first, count int) string {
	parts := make([]string, count)
	for index := range parts {
		parts[index] = "$" + strconv.Itoa(first+index)
	}
	return strings.Join(parts, ", ")
}

func additions(alias string, columns []string) string {
	parts := make([]string, len(columns))
	for index, column := range columns {
		parts[index] = column + " = " + alias + "." + column + " + excluded." + column
	}
	return strings.Join(parts, ", ")
}

func sums(alias string) string {
	parts := []string{}
	for _, column := range plainColumns {
		parts = append(parts, "sum("+alias+"."+column+")::bigint")
	}
	for _, column := range latencyColumns {
		parts = append(parts, "waf.usage_cells_sum("+alias+"."+column+"_cells)", "sum("+alias+"."+column+"_sum_ns)")
	}
	return strings.Join(parts, ", ")
}

var upsertSiteMinute = func() string {
	columns := append([]string{"org_id", "site_id", "minute"}, plainColumns...)
	updates := []string{additions("t", plainColumns)}
	for _, column := range latencyColumns {
		columns = append(columns, column+"_cells", column+"_sum_ns")
		updates = append(updates, column+"_cells = waf.usage_cells_add(t."+column+"_cells, excluded."+column+"_cells)", column+"_sum_ns = t."+column+"_sum_ns + excluded."+column+"_sum_ns")
	}
	return "INSERT INTO waf.usage_site_minutes AS t (" + strings.Join(columns, ", ") + ") VALUES (" + placeholders(1, len(columns)) +
		") ON CONFLICT (org_id, site_id, minute) DO UPDATE SET " + strings.Join(updates, ", ")
}()

var upsertRouteMinutes = func() string {
	arrays := make([]string, len(countColumns))
	picks := make([]string, len(countColumns))
	for index, column := range countColumns {
		arrays[index] = "$" + strconv.Itoa(5+index) + "::bigint[]"
		picks[index] = "r." + column
	}
	return "INSERT INTO waf.usage_route_minutes AS t (org_id, site_id, minute, route_id, " + strings.Join(countColumns, ", ") + ") " +
		"SELECT $1::uuid, $2::uuid, $3::timestamptz, r.route_id, " + strings.Join(picks, ", ") +
		" FROM unnest($4::text[], " + strings.Join(arrays, ", ") + ") AS r(route_id, " + strings.Join(countColumns, ", ") + ") " +
		"ON CONFLICT (org_id, site_id, minute, route_id) DO UPDATE SET " + additions("t", countColumns)
}()

func signed(values []uint64) []int64 {
	out := make([]int64, len(values))
	for index, value := range values {
		out[index] = int64(value)
	}
	return out
}

func unsigned(values []int64) []uint64 {
	if len(values) == 0 {
		return nil
	}
	out := make([]uint64, len(values))
	for index, value := range values {
		out[index] = uint64(value)
	}
	return out
}

func countValues(c usagewire.Counts) []int64 {
	return []int64{
		int64(c.Allowed), int64(c.Observed), int64(c.BlockedValidation), int64(c.BlockedSecurity), int64(c.BlockedPolicy), int64(c.BlockedRestriction),
		int64(c.Unavailable), int64(c.Forwarded), int64(c.OriginFailed), int64(c.ResponseHeld), int64(c.Deferred),
	}
}

func countsOf(values []int64) usagewire.Counts {
	return usagewire.Counts{
		Allowed: uint64(values[0]), Observed: uint64(values[1]), BlockedValidation: uint64(values[2]), BlockedSecurity: uint64(values[3]), BlockedPolicy: uint64(values[4]),
		BlockedRestriction: uint64(values[5]), Unavailable: uint64(values[6]), Forwarded: uint64(values[7]), OriginFailed: uint64(values[8]), ResponseHeld: uint64(values[9]), Deferred: uint64(values[10]),
	}
}

func instant(at *time.Time) time.Time {
	if at == nil {
		return time.Time{}
	}
	return at.UTC()
}

func optional(at time.Time) *time.Time {
	if at.IsZero() {
		return nil
	}
	return &at
}

type streamState struct {
	exists      bool
	touched     bool
	planned     uint64
	maxSeq      uint64
	records     uint64
	headMinute  time.Time
	firstMinute time.Time
	lastMinute  time.Time
}

func (p *Postgres) flush(ctx context.Context, tx pgx.Tx, org, agent, epoch string, state *streamState, now time.Time) error {
	if !state.touched {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE waf.usage_streams s SET max_seq = $4, head_minute = $5, records = $6, last_seen = $7, first_minute = $8, last_minute = $9,
			contiguous = coalesce((SELECT min(g.from_seq) - 1 FROM waf.usage_gaps g WHERE g.org_id = s.org_id AND g.agent_id = s.agent_id AND g.epoch = s.epoch AND g.closed_at IS NULL), $4)
		WHERE s.org_id = $1 AND s.agent_id = $2 AND s.epoch = $3`,
		org, agent, epoch, int64(state.maxSeq), state.headMinute, int64(state.records), now, state.firstMinute, state.lastMinute)
	state.touched = false
	return err
}

func (p *Postgres) Ingest(ctx context.Context, org string, in Intake) (IngestResult, error) {
	var out IngestResult
	type item struct {
		minute  usagewire.Minute
		encoded []byte
		digest  [32]byte
	}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		out = IngestResult{Gaps: []usagewire.Gap{}}
		if _, err := tx.Exec(ctx, "INSERT INTO waf.usage_load (org_id) VALUES ($1) ON CONFLICT (org_id) DO NOTHING", org); err != nil {
			return err
		}
		var rows int64
		if err := tx.QueryRow(ctx, "SELECT minute_rows FROM waf.usage_load WHERE org_id = $1 FOR UPDATE", org).Scan(&rows); err != nil {
			return err
		}
		items := []item{}
		epochs := []string{}
		seqs := []int64{}
		states := map[string]*streamState{}
		order := []string{}
		for _, raw := range ordered(in.Minutes) {
			minute := canonical(raw)
			encoded, sum, err := encode(minute)
			if err != nil {
				return err
			}
			items = append(items, item{minute: minute, encoded: encoded, digest: sum})
			epochs, seqs = append(epochs, minute.Epoch), append(seqs, int64(minute.Seq))
			if states[minute.Epoch] != nil {
				continue
			}
			state := &streamState{}
			var maxSeq, records int64
			err = tx.QueryRow(ctx, "SELECT max_seq, records, head_minute, first_minute, last_minute FROM waf.usage_streams WHERE org_id = $1 AND agent_id = $2 AND epoch = $3", org, in.AgentID, minute.Epoch).
				Scan(&maxSeq, &records, &state.headMinute, &state.firstMinute, &state.lastMinute)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
			case err != nil:
				return err
			default:
				state.exists, state.maxSeq, state.records = true, uint64(maxSeq), uint64(records)
				state.headMinute, state.firstMinute, state.lastMinute = state.headMinute.UTC(), state.firstMinute.UTC(), state.lastMinute.UTC()
			}
			state.planned = state.maxSeq
			states[minute.Epoch] = state
			order = append(order, minute.Epoch)
		}
		type key struct {
			epoch string
			seq   uint64
		}
		stored := map[key][]byte{}
		known, err := tx.Query(ctx, `SELECT m.epoch, m.seq, m.digest FROM waf.usage_minutes m
			JOIN unnest($3::text[], $4::bigint[]) AS w(epoch, seq) ON w.epoch = m.epoch AND w.seq = m.seq
			WHERE m.org_id = $1 AND m.agent_id = $2`, org, in.AgentID, epochs, seqs)
		if err != nil {
			return err
		}
		for known.Next() {
			var epoch string
			var seq int64
			var digest []byte
			if err := known.Scan(&epoch, &seq, &digest); err != nil {
				known.Close()
				return err
			}
			stored[key{epoch, uint64(seq)}] = digest
		}
		known.Close()
		if err := known.Err(); err != nil {
			return err
		}
		fresh := []item{}
		conflicts := []item{}
		for _, entry := range items {
			if digest, found := stored[key{entry.minute.Epoch, entry.minute.Seq}]; found {
				if bytes.Equal(digest, entry.digest[:]) {
					out.Duplicates++
				} else {
					conflicts = append(conflicts, entry)
				}
				continue
			}
			state := states[entry.minute.Epoch]
			if entry.minute.Seq > state.planned+MaxSeqJump {
				return ErrSequence
			}
			if entry.minute.Seq > state.planned {
				state.planned = entry.minute.Seq
			}
			fresh = append(fresh, entry)
		}
		if len(conflicts) > 0 {
			out = IngestResult{Gaps: []usagewire.Gap{}}
			for _, entry := range conflicts {
				_, err := tx.Exec(ctx, `INSERT INTO waf.usage_conflicts AS c (org_id, agent_id, epoch, seq, site_id, minute, first_at, last_at, attempts)
					VALUES ($1, $2, $3, $4, $5, $6, $7, $7, 1)
					ON CONFLICT (org_id, agent_id, epoch, seq) DO UPDATE SET last_at = excluded.last_at, attempts = c.attempts + 1`,
					org, in.AgentID, entry.minute.Epoch, int64(entry.minute.Seq), in.SiteID, entry.minute.Minute, in.Now)
				if err != nil {
					return err
				}
				out.Conflicts = append(out.Conflicts, RecordKey{Epoch: entry.minute.Epoch, Seq: entry.minute.Seq})
			}
			return nil
		}
		if in.MaxRows > 0 && rows+int64(len(fresh)) > in.MaxRows {
			return ErrFull
		}
		flushAll := func() error {
			for _, epoch := range order {
				if err := p.flush(ctx, tx, org, in.AgentID, epoch, states[epoch], in.Now); err != nil {
					return err
				}
			}
			return nil
		}
		for _, entry := range fresh {
			minute := entry.minute
			state := states[minute.Epoch]
			if !state.exists {
				if err := flushAll(); err != nil {
					return err
				}
				var previous string
				var contiguous, maxSeq, missing int64
				var lastMinute time.Time
				err := tx.QueryRow(ctx, `SELECT s.epoch, s.contiguous, s.max_seq, s.last_minute,
						(SELECT coalesce(sum(g.to_seq - g.from_seq + 1), 0)::bigint FROM waf.usage_gaps g WHERE g.org_id = s.org_id AND g.agent_id = s.agent_id AND g.epoch = s.epoch AND g.closed_at IS NULL)
					FROM waf.usage_streams s WHERE s.org_id = $1 AND s.agent_id = $2 AND s.epoch <> $3
					ORDER BY s.last_seen DESC, s.first_seen DESC, s.epoch COLLATE "C" DESC LIMIT 1`, org, in.AgentID, minute.Epoch).
					Scan(&previous, &contiguous, &maxSeq, &lastMinute, &missing)
				switch {
				case errors.Is(err, pgx.ErrNoRows):
				case err != nil:
					return err
				default:
					tag, err := tx.Exec(ctx, `INSERT INTO waf.usage_epoch_changes (org_id, agent_id, site_id, previous_epoch, epoch, previous_contiguous, previous_max_seq, previous_missing, previous_last_minute, first_minute, detected_at)
						VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) ON CONFLICT (org_id, agent_id, epoch) DO NOTHING`,
						org, in.AgentID, in.SiteID, previous, minute.Epoch, contiguous, maxSeq, missing, lastMinute, minute.Minute, in.Now)
					if err != nil {
						return err
					}
					out.EpochChanges += int(tag.RowsAffected())
				}
				_, err = tx.Exec(ctx, `INSERT INTO waf.usage_streams (org_id, agent_id, epoch, site_id, first_seen, last_seen, first_minute, last_minute, head_minute)
					VALUES ($1, $2, $3, $4, $5, $5, $6, $6, $6)`, org, in.AgentID, minute.Epoch, in.SiteID, in.Now, minute.Minute)
				if err != nil {
					return err
				}
				state.exists, state.firstMinute, state.lastMinute, state.headMinute = true, minute.Minute, minute.Minute, minute.Minute
			}
			_, err := tx.Exec(ctx, "INSERT INTO waf.usage_minutes (org_id, agent_id, epoch, seq, site_id, minute, received_at, digest, record) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
				org, in.AgentID, minute.Epoch, int64(minute.Seq), in.SiteID, minute.Minute, in.Now, entry.digest[:], entry.encoded)
			if err != nil {
				return err
			}
			args := []any{org, in.SiteID, minute.Minute, int64(1)}
			for _, value := range countValues(minute.Totals) {
				args = append(args, value)
			}
			args = append(args, int64(minute.Decisions), int64(minute.Dropped.Events), int64(minute.Dropped.Samples),
				signed(minute.Engine.Cells), float64(minute.Engine.SumNS), signed(minute.Total.Cells), float64(minute.Total.SumNS), signed(minute.Upstream.Cells), float64(minute.Upstream.SumNS))
			if _, err := tx.Exec(ctx, upsertSiteMinute, args...); err != nil {
				return err
			}
			if len(minute.Routes) > 0 {
				names := make([]string, len(minute.Routes))
				columns := make([][]int64, len(countColumns))
				for index, route := range minute.Routes {
					names[index] = route.RouteID
					for column, value := range countValues(route.Counts) {
						columns[column] = append(columns[column], value)
					}
				}
				routeArgs := []any{org, in.SiteID, minute.Minute, names}
				for _, column := range columns {
					routeArgs = append(routeArgs, column)
				}
				if _, err := tx.Exec(ctx, upsertRouteMinutes, routeArgs...); err != nil {
					return err
				}
			}
			if minute.Seq > state.maxSeq {
				if minute.Seq > state.maxSeq+1 {
					var after *time.Time
					if state.maxSeq > 0 {
						after = &state.headMinute
					}
					_, err := tx.Exec(ctx, "INSERT INTO waf.usage_gaps (org_id, agent_id, epoch, site_id, from_seq, to_seq, opened_at, after_minute, before_minute) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
						org, in.AgentID, minute.Epoch, in.SiteID, int64(state.maxSeq+1), int64(minute.Seq-1), in.Now, after, minute.Minute)
					if err != nil {
						return err
					}
				}
				state.maxSeq, state.headMinute = minute.Seq, minute.Minute
			} else {
				var id, from, to int64
				var opened, before time.Time
				var after *time.Time
				err := tx.QueryRow(ctx, `SELECT id, from_seq, to_seq, opened_at, after_minute, before_minute FROM waf.usage_gaps
					WHERE org_id = $1 AND agent_id = $2 AND epoch = $3 AND closed_at IS NULL AND from_seq <= $4 AND to_seq >= $4`, org, in.AgentID, minute.Epoch, int64(minute.Seq)).
					Scan(&id, &from, &to, &opened, &after, &before)
				switch {
				case errors.Is(err, pgx.ErrNoRows):
				case err != nil:
					return err
				default:
					pieces := fill(span{From: uint64(from), To: uint64(to), OpenedAt: opened, After: instant(after), Before: before.UTC()}, minute.Seq, minute.Minute)
					if len(pieces) == 0 {
						if _, err := tx.Exec(ctx, "UPDATE waf.usage_gaps SET closed_at = $2 WHERE id = $1", id, in.Now); err != nil {
							return err
						}
					} else {
						if _, err := tx.Exec(ctx, "UPDATE waf.usage_gaps SET from_seq = $2, to_seq = $3, after_minute = $4, before_minute = $5 WHERE id = $1",
							id, int64(pieces[0].From), int64(pieces[0].To), optional(pieces[0].After), pieces[0].Before); err != nil {
							return err
						}
					}
					if len(pieces) == 2 {
						_, err := tx.Exec(ctx, "INSERT INTO waf.usage_gaps (org_id, agent_id, epoch, site_id, from_seq, to_seq, opened_at, after_minute, before_minute) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
							org, in.AgentID, minute.Epoch, in.SiteID, int64(pieces[1].From), int64(pieces[1].To), opened, optional(pieces[1].After), pieces[1].Before)
						if err != nil {
							return err
						}
					}
				}
			}
			state.records++
			state.touched = true
			if minute.Minute.Before(state.firstMinute) {
				state.firstMinute = minute.Minute
			}
			if minute.Minute.After(state.lastMinute) {
				state.lastMinute = minute.Minute
			}
			out.Accepted++
		}
		if err := flushAll(); err != nil {
			return err
		}
		if out.Accepted > 0 {
			if _, err := tx.Exec(ctx, "UPDATE waf.usage_load SET minute_rows = minute_rows + $2 WHERE org_id = $1", org, int64(out.Accepted)); err != nil {
				return err
			}
		}
		limit := in.MaxGaps
		if limit < 1 {
			limit = MaxReplyGaps
		}
		gaps, err := tx.Query(ctx, `SELECT epoch, from_seq, to_seq FROM waf.usage_gaps
			WHERE org_id = $1 AND agent_id = $2 AND epoch = ANY($3::text[]) AND closed_at IS NULL
			ORDER BY epoch COLLATE "C", from_seq LIMIT $4`, org, in.AgentID, order, limit)
		if err != nil {
			return err
		}
		defer gaps.Close()
		for gaps.Next() {
			var gap usagewire.Gap
			var from, to int64
			if err := gaps.Scan(&gap.Epoch, &from, &to); err != nil {
				return err
			}
			gap.From, gap.To = uint64(from), uint64(to)
			out.Gaps = append(out.Gaps, gap)
		}
		return gaps.Err()
	})
	if err != nil {
		return IngestResult{Gaps: []usagewire.Gap{}}, err
	}
	return out, nil
}

type conditions struct {
	where []string
	args  []any
}

func (c *conditions) add(condition string, value any) {
	c.args = append(c.args, value)
	c.where = append(c.where, strings.ReplaceAll(condition, "?", "$"+strconv.Itoa(len(c.args))))
}

func (c *conditions) sql() string {
	return strings.Join(c.where, " AND ")
}

func (c *conditions) place(alias, site, environment, agent string) {
	if site != "" {
		c.add(alias+".site_id = ?::uuid", site)
	}
	if agent != "" {
		c.add(alias+".agent_id = ?::uuid", agent)
	}
	if environment != "" {
		c.add(alias+".site_id IN (SELECT e.id FROM waf.sites e WHERE e.environment_id = ?::uuid)", environment)
	}
}

func scanTotals(rows pgx.Rows) (string, time.Time, Totals, error) {
	var site string
	var start time.Time
	plain := make([]int64, len(plainColumns))
	var engine, total, upstream []int64
	var totals Totals
	targets := []any{&site, &start}
	for index := range plain {
		targets = append(targets, &plain[index])
	}
	targets = append(targets, &engine, &totals.Engine.SumNS, &total, &totals.Total.SumNS, &upstream, &totals.Upstream.SumNS)
	if err := rows.Scan(targets...); err != nil {
		return site, start, totals, err
	}
	totals.Records = uint64(plain[0])
	totals.Counts = countsOf(plain[1 : 1+len(countColumns)])
	rest := plain[1+len(countColumns):]
	totals.Decisions, totals.DroppedEvents, totals.DroppedSamples = uint64(rest[0]), uint64(rest[1]), uint64(rest[2])
	totals.Engine.Cells, totals.Total.Cells, totals.Upstream.Cells = unsigned(engine), unsigned(total), unsigned(upstream)
	return site, start.UTC(), totals, nil
}

const epochStart = "timestamptz '1970-01-01 00:00:00+00'"

func hourly(query Query) bool {
	return query.Step != StepMinute && aligned(query.From, time.Hour) && aligned(query.To, time.Hour)
}

func (p *Postgres) Totals(ctx context.Context, org string, query Query) ([]Bucket, error) {
	if !validStep(query.Step) {
		return nil, fmt.Errorf("unknown step %q", query.Step)
	}
	set := newBucketSet(query)
	read := func(tx pgx.Tx, table, alias, at string) error {
		c := &conditions{}
		c.add(alias+".org_id = ?::uuid", org)
		c.add(at+" >= ?::timestamptz", query.From)
		c.add(at+" < ?::timestamptz", query.To)
		c.place(alias, query.Site, query.Environment, "")
		site, group := "''::text", []string{}
		if query.BySite {
			site = alias + ".site_id::text"
			group = append(group, alias+".site_id")
		}
		bucket := "$2::timestamptz"
		switch query.Step {
		case StepMinute:
			bucket = at
		case StepHour:
			bucket = "date_bin('1 hour', " + at + ", " + epochStart + ")"
		case StepDay:
			bucket = "date_bin('1 day', " + at + ", " + epochStart + ")"
		}
		if query.Step != "" {
			group = append(group, bucket)
		}
		statement := "SELECT " + site + ", " + bucket + ", " + sums(alias) + " FROM waf." + table + " " + alias + " WHERE " + c.sql()
		if len(group) > 0 {
			statement += " GROUP BY " + strings.Join(group, ", ")
		} else {
			statement += " HAVING count(*) > 0"
		}
		rows, err := tx.Query(ctx, statement, c.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			site, start, totals, err := scanTotals(rows)
			if err != nil {
				return err
			}
			set.add(site, start, totals)
		}
		return rows.Err()
	}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		set = newBucketSet(query)
		table, at := "usage_site_minutes", "m.minute"
		if hourly(query) {
			table, at = "usage_site_hours", "m.hour"
		}
		if err := read(tx, table, "m", at); err != nil {
			return err
		}
		if !query.Days {
			return nil
		}
		return read(tx, "usage_site_days", "d", "(d.day::timestamp AT TIME ZONE 'UTC')")
	})
	if err != nil {
		return nil, err
	}
	return set.list(), nil
}

func (p *Postgres) Routes(ctx context.Context, org string, query Query, limit int) ([]RouteTotal, error) {
	out := []RouteTotal{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		out = out[:0]
		table, at := "usage_route_minutes", "r.minute"
		if hourly(query) {
			table, at = "usage_route_hours", "r.hour"
		}
		c := &conditions{}
		c.add("r.org_id = ?::uuid", org)
		c.add(at+" >= ?::timestamptz", query.From)
		c.add(at+" < ?::timestamptz", query.To)
		c.place("r", query.Site, query.Environment, "")
		parts := make([]string, len(countColumns))
		for index, column := range countColumns {
			parts[index] = "sum(r." + column + ")::bigint"
		}
		volume := "sum(r.allowed + r.observed + r.blocked_validation + r.blocked_security + r.blocked_policy + r.blocked_restriction + r.unavailable + r.deferred_forwards)"
		c.args = append(c.args, scopeLimit(limit, MaxRoutes+1))
		rows, err := tx.Query(ctx, "SELECT r.site_id::text, r.route_id, "+strings.Join(parts, ", ")+" FROM waf."+table+" r WHERE "+c.sql()+
			" GROUP BY r.site_id, r.route_id ORDER BY "+volume+` DESC, r.site_id::text COLLATE "C", r.route_id COLLATE "C" LIMIT $`+strconv.Itoa(len(c.args)), c.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item RouteTotal
			values := make([]int64, len(countColumns))
			targets := []any{&item.SiteID, &item.RouteID}
			for index := range values {
				targets = append(targets, &values[index])
			}
			if err := rows.Scan(targets...); err != nil {
				return err
			}
			item.Counts = countsOf(values)
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) Streams(ctx context.Context, org string, scope Scope) ([]Stream, error) {
	out := []Stream{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		out = out[:0]
		c := &conditions{}
		c.add("u.org_id = ?::uuid", org)
		c.place("u", scope.Site, scope.Environment, scope.Agent)
		c.args = append(c.args, scopeLimit(scope.Limit, MaxStreams+1))
		rows, err := tx.Query(ctx, `SELECT u.agent_id::text, u.site_id::text, coalesce((SELECT e.environment_id::text FROM waf.sites e WHERE e.id = u.site_id), ''), u.epoch, u.contiguous, u.max_seq,
				coalesce(g.missing, 0), coalesce(g.gaps, 0), u.records, u.first_seen, u.last_seen, u.first_minute, u.last_minute
			FROM waf.usage_streams u
			LEFT JOIN LATERAL (
				SELECT sum(x.to_seq - x.from_seq + 1)::bigint AS missing, count(*) AS gaps FROM waf.usage_gaps x
				WHERE x.org_id = u.org_id AND x.agent_id = u.agent_id AND x.epoch = u.epoch AND x.closed_at IS NULL
			) g ON true
			WHERE `+c.sql()+` ORDER BY u.last_seen DESC, u.first_seen DESC, u.epoch COLLATE "C" DESC, u.agent_id::text COLLATE "C" LIMIT $`+strconv.Itoa(len(c.args)), c.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item Stream
			var contiguous, maxSeq, missing, open, records int64
			if err := rows.Scan(&item.AgentID, &item.SiteID, &item.EnvironmentID, &item.Epoch, &contiguous, &maxSeq, &missing, &open, &records,
				&item.FirstSeen, &item.LastSeen, &item.FirstMinute, &item.LastMinute); err != nil {
				return err
			}
			item.Contiguous, item.MaxSeq, item.Missing, item.OpenGaps, item.Records = uint64(contiguous), uint64(maxSeq), uint64(missing), int(open), uint64(records)
			item.FirstSeen, item.LastSeen, item.FirstMinute, item.LastMinute = item.FirstSeen.UTC(), item.LastSeen.UTC(), item.FirstMinute.UTC(), item.LastMinute.UTC()
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) Gaps(ctx context.Context, org string, scope Scope) ([]GapRecord, error) {
	out := []GapRecord{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		out = out[:0]
		c := &conditions{}
		c.add("g.org_id = ?::uuid", org)
		c.where = append(c.where, "g.closed_at IS NULL")
		c.place("g", scope.Site, scope.Environment, scope.Agent)
		if !scope.To.IsZero() {
			c.args = append(c.args, int(GapHorizon/time.Hour))
			horizon := "$" + strconv.Itoa(len(c.args))
			c.add("least(coalesce(g.after_minute, g.before_minute - make_interval(hours => "+horizon+"::int)), g.before_minute) < ?::timestamptz", scope.To)
		}
		if !scope.From.IsZero() {
			c.add("greatest(coalesce(g.after_minute, g.before_minute), g.before_minute) >= ?::timestamptz", scope.From)
		}
		c.args = append(c.args, scopeLimit(scope.Limit, MaxGapRows+1))
		rows, err := tx.Query(ctx, `SELECT g.agent_id::text, g.site_id::text, g.epoch, g.from_seq, g.to_seq, g.opened_at, g.after_minute, g.before_minute
			FROM waf.usage_gaps g WHERE `+c.sql()+` ORDER BY g.agent_id::text COLLATE "C", g.epoch COLLATE "C", g.from_seq LIMIT $`+strconv.Itoa(len(c.args)), c.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item GapRecord
			var from, to int64
			var after *time.Time
			if err := rows.Scan(&item.AgentID, &item.SiteID, &item.Epoch, &from, &to, &item.OpenedAt, &after, &item.Before); err != nil {
				return err
			}
			item.From, item.To, item.OpenedAt, item.After, item.Before = uint64(from), uint64(to), item.OpenedAt.UTC(), instant(after), item.Before.UTC()
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) EpochChanges(ctx context.Context, org string, scope Scope) ([]EpochChange, error) {
	out := []EpochChange{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		out = out[:0]
		c := &conditions{}
		c.add("c.org_id = ?::uuid", org)
		c.place("c", scope.Site, scope.Environment, scope.Agent)
		if !scope.To.IsZero() {
			c.add("least(c.previous_last_minute, c.first_minute) < ?::timestamptz", scope.To)
		}
		if !scope.From.IsZero() {
			c.add("greatest(c.previous_last_minute, c.first_minute) >= ?::timestamptz", scope.From)
		}
		c.args = append(c.args, scopeLimit(scope.Limit, MaxEpochChanges+1))
		rows, err := tx.Query(ctx, `SELECT c.agent_id::text, c.site_id::text, c.previous_epoch, c.epoch, c.previous_contiguous, c.previous_max_seq, c.previous_missing,
				c.previous_last_minute, c.first_minute, c.detected_at
			FROM waf.usage_epoch_changes c WHERE `+c.sql()+" ORDER BY c.detected_at DESC, c.id DESC LIMIT $"+strconv.Itoa(len(c.args)), c.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item EpochChange
			var contiguous, maxSeq, missing int64
			if err := rows.Scan(&item.AgentID, &item.SiteID, &item.PreviousEpoch, &item.Epoch, &contiguous, &maxSeq, &missing, &item.PreviousLastMinute, &item.FirstMinute, &item.DetectedAt); err != nil {
				return err
			}
			item.PreviousContiguous, item.PreviousMaxSeq, item.PreviousMissing = uint64(contiguous), uint64(maxSeq), uint64(missing)
			item.PreviousLastMinute, item.FirstMinute, item.DetectedAt = item.PreviousLastMinute.UTC(), item.FirstMinute.UTC(), item.DetectedAt.UTC()
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) Conflicts(ctx context.Context, org string, scope Scope) ([]Conflict, error) {
	out := []Conflict{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		out = out[:0]
		c := &conditions{}
		c.add("c.org_id = ?::uuid", org)
		c.place("c", scope.Site, scope.Environment, scope.Agent)
		if !scope.Since.IsZero() {
			c.add("c.last_at >= ?::timestamptz", scope.Since)
		}
		if !scope.From.IsZero() {
			c.add("c.minute >= ?::timestamptz", scope.From)
		}
		if !scope.To.IsZero() {
			c.add("c.minute < ?::timestamptz", scope.To)
		}
		c.args = append(c.args, scopeLimit(scope.Limit, MaxConflicts+1))
		rows, err := tx.Query(ctx, `SELECT c.agent_id::text, c.site_id::text, c.epoch, c.seq, c.minute, c.first_at, c.last_at, c.attempts
			FROM waf.usage_conflicts c WHERE `+c.sql()+` ORDER BY c.last_at DESC, c.agent_id::text COLLATE "C", c.epoch COLLATE "C", c.seq LIMIT $`+strconv.Itoa(len(c.args)), c.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item Conflict
			var seq int64
			if err := rows.Scan(&item.AgentID, &item.SiteID, &item.Epoch, &seq, &item.Minute, &item.FirstAt, &item.LastAt, &item.Attempts); err != nil {
				return err
			}
			item.Seq, item.Minute, item.FirstAt, item.LastAt = uint64(seq), item.Minute.UTC(), item.FirstAt.UTC(), item.LastAt.UTC()
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) Agents(ctx context.Context, org string) ([]AgentState, error) {
	out := []AgentState{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		out = out[:0]
		rows, err := tx.Query(ctx, `SELECT g.id::text, g.site_id::text, g.status = 'active', g.last_seen_at, u.last_seen, u.last_minute
			FROM waf.agents g
			LEFT JOIN LATERAL (
				SELECT max(s.last_seen) AS last_seen, max(s.last_minute) AS last_minute FROM waf.usage_streams s WHERE s.org_id = g.org_id AND s.agent_id = g.id
			) u ON true
			WHERE g.org_id = $1::uuid ORDER BY g.id::text COLLATE "C" LIMIT $2`, org, MaxAgents)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item AgentState
			var heartbeat, usage, minute *time.Time
			if err := rows.Scan(&item.AgentID, &item.SiteID, &item.Active, &heartbeat, &usage, &minute); err != nil {
				return err
			}
			item.LastHeartbeat, item.LastUsage, item.LastMinute = instant(heartbeat), instant(usage), instant(minute)
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) Events(ctx context.Context, org, site string, from, to time.Time) (EventCounts, error) {
	var out EventCounts
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		var validation, security, restriction, policy int64
		err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE origin = 'validation'), count(*) FILTER (WHERE origin = 'security'), count(*) FILTER (WHERE origin = 'active_restriction'),
				count(*) FILTER (WHERE origin NOT IN ('validation', 'security', 'active_restriction'))
			FROM waf.events WHERE org_id = $1::uuid AND site_id = $2::uuid AND at >= $3 AND at < $4 AND action <> 'allow'`, org, site, from, to).
			Scan(&validation, &security, &restriction, &policy)
		out = EventCounts{Validation: uint64(validation), Security: uint64(security), Restriction: uint64(restriction), Policy: uint64(policy)}
		return err
	})
	return out, err
}

func (p *Postgres) Site(ctx context.Context, org, site string) (string, bool, error) {
	environment, found := "", false
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "SELECT environment_id::text FROM waf.sites WHERE org_id = $1::uuid AND id = $2::uuid", org, site).Scan(&environment)
		if errors.Is(err, pgx.ErrNoRows) {
			found = false
			return nil
		}
		found = err == nil
		return err
	})
	return environment, found, err
}

const retentionColumns = "event_days, minute_days, summary_days, revision, updated_by, updated_at"

func scanRetention(row pgx.Row) (Retention, error) {
	var out Retention
	var updated *time.Time
	err := row.Scan(&out.EventDays, &out.MinuteDays, &out.SummaryDays, &out.Revision, &out.UpdatedBy, &updated)
	out.UpdatedAt = instant(updated)
	return out, err
}

func (p *Postgres) Retention(ctx context.Context, org string) (Retention, error) {
	out := DefaultRetention()
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		found, err := scanRetention(tx.QueryRow(ctx, "SELECT "+retentionColumns+" FROM waf.usage_settings WHERE org_id = $1::uuid", org))
		if errors.Is(err, pgx.ErrNoRows) {
			out = DefaultRetention()
			return nil
		}
		out = found
		return err
	})
	return out, err
}

func (p *Postgres) UpdateRetention(ctx context.Context, org string, change func(current Retention) (Retention, AuditEntry, error)) (Retention, error) {
	var out Retention
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO waf.usage_settings (org_id) VALUES ($1::uuid) ON CONFLICT (org_id) DO NOTHING", org); err != nil {
			return err
		}
		current, err := scanRetention(tx.QueryRow(ctx, "SELECT "+retentionColumns+" FROM waf.usage_settings WHERE org_id = $1::uuid FOR UPDATE", org))
		if err != nil {
			return err
		}
		next, entry, err := change(current)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `UPDATE waf.usage_settings SET event_days = $2, minute_days = $3, summary_days = $4, revision = revision + 1, updated_by = $5, updated_at = $6
			WHERE org_id = $1::uuid RETURNING revision`, org, next.EventDays, next.MinuteDays, next.SummaryDays, next.UpdatedBy, optional(next.UpdatedAt)).Scan(&next.Revision)
		if err != nil {
			return err
		}
		out = next
		if entry.Actor == nil || entry.Action == "" {
			return nil
		}
		return p.app.Audit(ctx, tx, entry.Actor, entry.Action, entry.TargetType, entry.TargetID, entry.Summary, entry.Reason)
	})
	return out, err
}

func (p *Postgres) Reasons(ctx context.Context, org string, query Query, limit int) ([]ReasonTotal, error) {
	out := []ReasonTotal{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		out = out[:0]
		c := &conditions{}
		c.add("e.org_id = ?::uuid", org)
		c.add("e.at >= ?::timestamptz", query.From)
		c.add("e.at < ?::timestamptz", query.To)
		if query.Site != "" {
			c.add("e.site_id = ?::uuid", query.Site)
		}
		if query.Environment != "" {
			c.add("e.environment_id = ?::uuid", query.Environment)
		}
		c.args = append(c.args, scopeLimit(limit, MaxReasons))
		rows, err := tx.Query(ctx, "SELECT e.reason_code, count(*) FROM waf.events e WHERE "+c.sql()+
			` AND e.action <> 'allow' GROUP BY e.reason_code ORDER BY count(*) DESC, e.reason_code COLLATE "C" LIMIT $`+strconv.Itoa(len(c.args)), c.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item ReasonTotal
			var count int64
			if err := rows.Scan(&item.ReasonCode, &count); err != nil {
				return err
			}
			item.Count = uint64(count)
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) StoredRows(ctx context.Context, org string) (int64, error) {
	var rows int64
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT coalesce((SELECT minute_rows FROM waf.usage_load WHERE org_id = $1::uuid), 0)", org).Scan(&rows)
	})
	return rows, err
}

func (p *Postgres) CleanupOrganisation(ctx context.Context, now time.Time, org string) (CleanupResult, error) {
	out := CleanupResult{Organisations: 1}
	err := p.app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT removed_events, folded_minutes, removed_records, folded_days, expired_days, removed_gaps, removed_streams FROM waf.usage_cleanup($1, $2::uuid)", now, org).
			Scan(&out.Events, &out.Minutes, &out.Records, &out.Days, &out.ExpiredDays, &out.Gaps, &out.Streams)
	})
	return out, err
}

func (p *Postgres) CleanupOrganisations(ctx context.Context, now time.Time, orgs []string) (CleanupResult, error) {
	var total CleanupResult
	var first error
	for _, org := range orgs {
		part, err := p.CleanupOrganisation(ctx, now, org)
		if err != nil {
			if first == nil {
				first = err
			}
			if ctx.Err() != nil {
				break
			}
			continue
		}
		total.add(part)
	}
	return total, first
}

func (p *Postgres) Cleanup(ctx context.Context, now time.Time) (CleanupResult, error) {
	orgs := []string{}
	err := p.app.System(ctx, func(tx pgx.Tx) error {
		orgs = orgs[:0]
		rows, err := tx.Query(ctx, "SELECT o::text FROM waf.usage_due() AS o")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var org string
			if err := rows.Scan(&org); err != nil {
				return err
			}
			orgs = append(orgs, org)
		}
		return rows.Err()
	})
	if err != nil {
		return CleanupResult{}, err
	}
	return p.CleanupOrganisations(ctx, now, orgs)
}

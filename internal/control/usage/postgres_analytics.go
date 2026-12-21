package usage

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

var refusalInner = `SELECT e.reason_code, e.origin, waf.rule_family(e.rule_id, e.origin) AS family, e.site_id::text AS site_id, e.route_id,
	host(e.client_address) AS address, e.rule_id, e.at FROM waf.events e WHERE `

const refusalMeasures = `count(*), count(*) FILTER (WHERE x.origin = 'security'), count(*) FILTER (WHERE x.origin = 'validation'),
	count(*) FILTER (WHERE x.origin NOT IN ('validation', 'security', 'active_restriction')), count(*) FILTER (WHERE x.origin = 'active_restriction'),
	count(DISTINCT x.address), count(DISTINCT x.site_id || '/' || x.route_id), count(DISTINCT nullif(x.rule_id, '')),
	coalesce(mode() WITHIN GROUP (ORDER BY x.rule_id COLLATE "C") FILTER (WHERE x.rule_id <> ''), ''),
	CASE WHEN count(DISTINCT x.reason_code) = 1 THEN min(x.reason_code) ELSE '' END,
	CASE WHEN count(DISTINCT x.origin) = 1 THEN min(x.origin) ELSE '' END,
	min(x.at), max(x.at)`

var refusalShapes = map[string]struct{ keys, tail string }{
	RefusalsTotal:    {"'', '', '', '', '', ''", ""},
	RefusalsByReason: {"x.reason_code, x.origin, '', '', '', ''", ` GROUP BY x.reason_code, x.origin ORDER BY count(*) DESC, x.reason_code COLLATE "C", x.origin COLLATE "C"`},
	RefusalsByFamily: {"'', '', x.family, '', '', ''", ` GROUP BY x.family ORDER BY count(*) DESC, x.family COLLATE "C"`},
	RefusalsByRoute: {"'', '', '', x.site_id, x.route_id, ''", ` GROUP BY x.site_id, x.route_id ORDER BY count(*) FILTER (WHERE x.origin = 'security') DESC, count(*) DESC,
		x.site_id COLLATE "C", x.route_id COLLATE "C"`},
	RefusalsBySource: {"'', '', '', '', '', x.address", ` WHERE x.address IS NOT NULL GROUP BY x.address ORDER BY count(*) DESC, x.address COLLATE "C"`},
}

const refusalWorkMem = "32MB"

const rollupMeasures = `coalesce(sum(x.refusals), 0)::bigint, coalesce(sum(x.refusals) FILTER (WHERE x.origin = 'security'), 0)::bigint,
	coalesce(sum(x.refusals) FILTER (WHERE x.origin = 'validation'), 0)::bigint,
	coalesce(sum(x.refusals) FILTER (WHERE x.origin NOT IN ('validation', 'security', 'active_restriction')), 0)::bigint,
	coalesce(sum(x.refusals) FILTER (WHERE x.origin = 'active_restriction'), 0)::bigint`

func rollupStatement(by string, where func(alias string) string, last string) string {
	hours := "SELECT h.reason_code, h.origin, h.family, h.site_id::text AS site_id, h.route_id, h.rule_id, h.refusals, h.first_at, h.last_at FROM waf.refusal_hours h WHERE " + where("h")
	sources := "FROM waf.refusal_source_hours s WHERE " + where("s")
	tail := `, CASE WHEN count(DISTINCT x.reason_code) = 1 THEN min(x.reason_code) ELSE '' END, CASE WHEN count(DISTINCT x.origin) = 1 THEN min(x.origin) ELSE '' END, min(x.first_at), max(x.last_at)`
	distinct := ", count(DISTINCT x.site_id || '/' || x.route_id), count(DISTINCT nullif(x.rule_id, ''))"
	switch by {
	case RefusalsTotal:
		return "SELECT '', '', '', '', '', '', " + rollupMeasures + ", 0" + distinct + ", ''" + tail + ", 1 FROM (" + hours + ") x LIMIT " + last
	case RefusalsByReason:
		return "SELECT x.reason_code, x.origin, '', '', '', '', " + rollupMeasures + ", 0" + distinct + ", ''" + tail + ", count(*) OVER () FROM (" + hours + `) x
			GROUP BY x.reason_code, x.origin ORDER BY sum(x.refusals) DESC, x.reason_code COLLATE "C", x.origin COLLATE "C" LIMIT ` + last
	case RefusalsByFamily:
		return "WITH x AS (" + hours + `), ranked AS (
				SELECT DISTINCT ON (r.family) r.family, r.rule_id FROM (SELECT x.family, x.rule_id, sum(x.refusals) AS refusals FROM x WHERE x.rule_id <> '' GROUP BY x.family, x.rule_id) r
				ORDER BY r.family, r.refusals DESC, r.rule_id COLLATE "C"
			)
			SELECT '', '', x.family, '', '', '', ` + rollupMeasures + ", 0" + distinct + ", coalesce((SELECT k.rule_id FROM ranked k WHERE k.family = x.family), '')" + tail + `, count(*) OVER ()
			FROM x GROUP BY x.family ORDER BY sum(x.refusals) DESC, x.family COLLATE "C" LIMIT ` + last
	case RefusalsByRoute:
		return "SELECT '', '', '', x.site_id, x.route_id, '', " + rollupMeasures + ", 0" + distinct + ", ''" + tail + ", count(*) OVER () FROM (" + hours + `) x GROUP BY x.site_id, x.route_id
			ORDER BY sum(x.refusals) FILTER (WHERE x.origin = 'security') DESC NULLS LAST, sum(x.refusals) DESC, x.site_id COLLATE "C", x.route_id COLLATE "C" LIMIT ` + last
	}
	return `SELECT '', '', '', '', '', host(s.client_address), sum(s.refusals)::bigint, coalesce(sum(s.refusals) FILTER (WHERE s.origin = 'security'), 0)::bigint,
			coalesce(sum(s.refusals) FILTER (WHERE s.origin = 'validation'), 0)::bigint,
			coalesce(sum(s.refusals) FILTER (WHERE s.origin NOT IN ('validation', 'security', 'active_restriction')), 0)::bigint,
			coalesce(sum(s.refusals) FILTER (WHERE s.origin = 'active_restriction'), 0)::bigint, 0, 0, 0, '', '', '', min(s.first_at), max(s.last_at), count(*) OVER ()
		` + sources + ` GROUP BY s.client_address ORDER BY sum(s.refusals) DESC, host(s.client_address) COLLATE "C" LIMIT ` + last
}

func (p *Postgres) Refusals(ctx context.Context, org string, query Query, by string, limit int) ([]RefusalRow, error) {
	shape, known := refusalShapes[by]
	if !known {
		return nil, fmt.Errorf("unknown refusal grouping %q", by)
	}
	out := []RefusalRow{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		out = out[:0]
		if _, err := tx.Exec(ctx, "SET LOCAL work_mem = '"+refusalWorkMem+"'"); err != nil {
			return err
		}
		rollup := hourly(query)
		where := func(alias string) (*conditions, string) {
			c := &conditions{}
			at := alias + ".at"
			if rollup {
				at = alias + ".hour"
			}
			c.add(alias+".org_id = ?::uuid", org)
			c.add(at+" >= ?::timestamptz", query.From)
			c.add(at+" < ?::timestamptz", query.To)
			if !rollup {
				c.where = append(c.where, alias+".action <> 'allow'")
			}
			if query.Site != "" {
				c.add(alias+".site_id = ?::uuid", query.Site)
			}
			if query.Environment != "" {
				c.add(alias+".environment_id = ?::uuid", query.Environment)
			}
			return c, c.sql()
		}
		c, clause := where("e")
		c.args = append(c.args, scopeLimit(limit, MaxRefusalRows+1))
		last := "$" + strconv.Itoa(len(c.args))
		statement := "SELECT " + shape.keys + ", " + refusalMeasures + ", count(*) OVER () FROM (" + refusalInner + clause + ") x" + shape.tail + " LIMIT " + last
		if rollup {
			statement = rollupStatement(by, func(alias string) string {
				_, text := where(alias)
				return text
			}, last)
		}
		rows, err := tx.Query(ctx, statement, c.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row RefusalRow
			var counts [8]int64
			var first, last *time.Time
			var groups int64
			if err := rows.Scan(&row.ReasonCode, &row.Origin, &row.Family, &row.SiteID, &row.RouteID, &row.Address,
				&counts[0], &counts[1], &counts[2], &counts[3], &counts[4], &counts[5], &counts[6], &counts[7], &row.TopRule, &row.OnlyReason, &row.OnlyOrigin, &first, &last, &groups); err != nil {
				return err
			}
			row.Refusals, row.Security, row.Validation, row.Policy = uint64(counts[0]), uint64(counts[1]), uint64(counts[2]), uint64(counts[3])
			row.Restriction, row.Sources, row.Routes, row.Rules = uint64(counts[4]), uint64(counts[5]), uint64(counts[6]), uint64(counts[7])
			row.FirstAt, row.LastAt, row.Groups = instant(first), instant(last), uint64(groups)
			out = append(out, row)
		}
		return rows.Err()
	})
	return out, err
}

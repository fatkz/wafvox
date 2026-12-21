package olap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

var countColumns = []string{
	"allowed", "observed", "blocked_validation", "blocked_security", "blocked_policy", "blocked_restriction",
	"unavailable", "forwarded", "origin_failed", "response_held", "deferred_forwards",
}

type SchemaPlan struct {
	Database       string
	Writer         string
	Reader         string
	WriterPassword string
	ReaderPassword string
	RetentionDays  int
}

type Executor interface {
	Exec(ctx context.Context, statement string) error
	Query(ctx context.Context, statement string) ([]byte, error)
}

func passwordHash(password string) string {
	sum := sha256.Sum256([]byte(password))
	return hex.EncodeToString(sum[:])
}

func (p SchemaPlan) valid() error {
	if !ValidName(p.Database) || !ValidName(p.Writer) || !ValidName(p.Reader) || p.Writer == p.Reader {
		return errors.New("analytics database, writer and reader names must be distinct lower-case identifiers")
	}
	if len(p.WriterPassword) < 16 || len(p.ReaderPassword) < 16 || p.WriterPassword == p.ReaderPassword {
		return errors.New("analytics writer and reader passwords must be different and at least 16 characters long")
	}
	if p.RetentionDays < 1 || p.RetentionDays > 3650 {
		return errors.New("analytics retention must be between 1 and 3650 days")
	}
	return nil
}

func (p SchemaPlan) retention() string {
	return "toIntervalDay(" + strconv.Itoa(p.RetentionDays) + ")"
}

func (p SchemaPlan) eventsTable() string {
	return "CREATE TABLE IF NOT EXISTS " + p.Database + "." + TableEvents + ` (
  event_id String,
  org_id UUID,
  environment_id UUID,
  site_id UUID,
  agent_id UUID,
  request_id String,
  decision_id String,
  route_id String,
  policy_version String,
  mode LowCardinality(String),
  action LowCardinality(String),
  would_action LowCardinality(String),
  origin LowCardinality(String),
  severity LowCardinality(String),
  reason_code LowCardinality(String),
  rule_id String,
  field String,
  http_status UInt16,
  client_network String,
  session_ref String,
  subject_ref String,
  at DateTime64(3, 'UTC'),
  received_at DateTime64(3, 'UTC'),
  late UInt8
) ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMM(at)
ORDER BY (org_id, site_id, at, event_id)
TTL toDateTime(at) + ` + p.retention()
}

func (p SchemaPlan) minutesTable() string {
	var columns strings.Builder
	for _, name := range countColumns {
		columns.WriteString("  " + name + " UInt64,\n")
	}
	var routes strings.Builder
	for _, name := range countColumns {
		routes.WriteString("  `routes." + name + "` Array(UInt64),\n")
	}
	return "CREATE TABLE IF NOT EXISTS " + p.Database + "." + TableMinutes + ` (
  record_id String,
  org_id UUID,
  environment_id UUID,
  site_id UUID,
  agent_id UUID,
  epoch String,
  seq UInt64,
  minute DateTime('UTC'),
  policy_version String,
` + columns.String() + `  decisions UInt64,
  dropped_events UInt64,
  dropped_samples UInt64,
  engine_cells Array(UInt64),
  engine_sum_ns UInt64,
  total_cells Array(UInt64),
  total_sum_ns UInt64,
  upstream_cells Array(UInt64),
  upstream_sum_ns UInt64,
  ` + "`routes.route_id`" + ` Array(String),
` + routes.String() + `  received_at DateTime64(3, 'UTC'),
  late UInt8
) ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMM(minute)
ORDER BY (org_id, site_id, minute, agent_id, epoch, seq)
TTL minute + ` + p.retention()
}

func (p SchemaPlan) views() []string {
	var sums, routeSums, joins strings.Builder
	for _, name := range countColumns {
		sums.WriteString(", sum(m." + name + ") AS " + name)
		routeSums.WriteString(", sum(route_" + name + ") AS " + name)
		joins.WriteString(", m.`routes." + name + "` AS route_" + name)
	}
	db := p.Database
	return []string{
		"CREATE OR REPLACE VIEW " + db + ".event_minute_totals AS SELECT e.org_id AS org_id, e.environment_id AS environment_id, e.site_id AS site_id, toStartOfMinute(e.at) AS minute, e.action AS action, count() AS events, max(e.late) AS corrected, max(e.received_at) AS last_received_at FROM " + db + "." + TableEvents + " AS e FINAL GROUP BY org_id, environment_id, site_id, minute, action",
		"CREATE OR REPLACE VIEW " + db + ".usage_minute_totals AS SELECT m.org_id AS org_id, m.environment_id AS environment_id, m.site_id AS site_id, m.minute AS minute, count() AS records" + sums.String() + ", sum(m.decisions) AS decisions, max(m.late) AS corrected, max(m.received_at) AS last_received_at FROM " + db + "." + TableMinutes + " AS m FINAL GROUP BY org_id, environment_id, site_id, minute",
		"CREATE OR REPLACE VIEW " + db + ".usage_route_minute_totals AS SELECT m.org_id AS org_id, m.environment_id AS environment_id, m.site_id AS site_id, m.minute AS minute, route_id" + routeSums.String() + " FROM " + db + "." + TableMinutes + " AS m FINAL ARRAY JOIN m.`routes.route_id` AS route_id" + joins.String() + " GROUP BY org_id, environment_id, site_id, minute, route_id",
	}
}

func (p SchemaPlan) accounts() []string {
	writer, reader := passwordHash(p.WriterPassword), passwordHash(p.ReaderPassword)
	return []string{
		"CREATE USER IF NOT EXISTS " + p.Writer + " IDENTIFIED WITH sha256_hash BY '" + writer + "'",
		"ALTER USER " + p.Writer + " IDENTIFIED WITH sha256_hash BY '" + writer + "'",
		"GRANT INSERT ON " + p.Database + "." + TableEvents + " TO " + p.Writer,
		"GRANT INSERT ON " + p.Database + "." + TableMinutes + " TO " + p.Writer,
		"CREATE USER IF NOT EXISTS " + p.Reader + " IDENTIFIED WITH sha256_hash BY '" + reader + "'",
		"ALTER USER " + p.Reader + " IDENTIFIED WITH sha256_hash BY '" + reader + "'",
		"GRANT SELECT ON " + p.Database + ".* TO " + p.Reader,
	}
}

func (p SchemaPlan) Statements() ([]string, error) {
	if err := p.valid(); err != nil {
		return nil, err
	}
	out := []string{"CREATE DATABASE IF NOT EXISTS " + p.Database, p.eventsTable(), p.minutesTable()}
	out = append(out, p.views()...)
	return append(out, p.accounts()...), nil
}

func ApplySchema(ctx context.Context, admin Executor, plan SchemaPlan) (int, error) {
	statements, err := plan.Statements()
	if err != nil {
		return 0, err
	}
	applied := 0
	for _, statement := range statements {
		if err := admin.Exec(ctx, statement); err != nil {
			return applied, err
		}
		applied++
	}
	expressions := map[string]string{TableEvents: "toDateTime(at) + " + plan.retention(), TableMinutes: "minute + " + plan.retention()}
	for _, table := range []string{TableEvents, TableMinutes} {
		current, err := admin.Query(ctx, "SELECT create_table_query FROM system.tables WHERE database = '"+plan.Database+"' AND name = '"+table+"' FORMAT TabSeparatedRaw")
		if err != nil {
			return applied, err
		}
		if strings.Contains(string(current), plan.retention()) {
			continue
		}
		if err := admin.Exec(ctx, "ALTER TABLE "+plan.Database+"."+table+" MODIFY TTL "+expressions[table]); err != nil {
			return applied, err
		}
		applied++
	}
	return applied, nil
}

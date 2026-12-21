CREATE OR REPLACE FUNCTION waf.usage_cells_add(a bigint[], b bigint[]) RETURNS bigint[]
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
  v_left integer := coalesce(cardinality(a), 0);
  v_right integer := coalesce(cardinality(b), 0);
BEGIN
  IF v_left = 0 THEN
    RETURN coalesce(b, '{}'::bigint[]);
  END IF;
  IF v_right = 0 THEN
    RETURN a;
  END IF;
  FOR i IN 1 .. greatest(v_left, v_right) LOOP
    a[i] := coalesce(a[i], 0) + coalesce(b[i], 0);
  END LOOP;
  RETURN a;
END
$$;

CREATE FUNCTION waf.usage_cells_neg(a bigint[]) RETURNS bigint[]
LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
  IF coalesce(cardinality(a), 0) = 0 THEN
    RETURN '{}'::bigint[];
  END IF;
  FOR i IN 1 .. cardinality(a) LOOP
    a[i] := -a[i];
  END LOOP;
  RETURN a;
END
$$;

CREATE FUNCTION waf.rule_family(p_rule text, p_origin text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN p_rule ~ '^(crs-)?[0-9]{6}$' THEN CASE
      WHEN substr(right(p_rule, 6), 1, 3)::int = 911 THEN 'protocol'
      WHEN substr(right(p_rule, 6), 1, 3)::int = 913 THEN 'scanner'
      WHEN substr(right(p_rule, 6), 1, 3)::int BETWEEN 920 AND 922 THEN 'protocol'
      WHEN substr(right(p_rule, 6), 1, 3)::int BETWEEN 930 AND 931 THEN 'file_path'
      WHEN substr(right(p_rule, 6), 1, 3)::int = 932 THEN 'command'
      WHEN substr(right(p_rule, 6), 1, 3)::int = 933 THEN 'php'
      WHEN substr(right(p_rule, 6), 1, 3)::int = 934 THEN 'node'
      WHEN substr(right(p_rule, 6), 1, 3)::int = 941 THEN 'xss'
      WHEN substr(right(p_rule, 6), 1, 3)::int = 942 THEN 'sql_injection'
      WHEN substr(right(p_rule, 6), 1, 3)::int = 943 THEN 'session_fixation'
      WHEN substr(right(p_rule, 6), 1, 3)::int = 944 THEN 'java'
      WHEN substr(right(p_rule, 6), 1, 3)::int = 949 THEN 'anomaly'
      WHEN substr(right(p_rule, 6), 1, 3)::int BETWEEN 950 AND 956 THEN 'data_leakage'
      WHEN substr(right(p_rule, 6), 1, 3)::int IN (959, 980) THEN 'anomaly'
      ELSE 'crs_other'
    END
    WHEN p_origin = 'validation' THEN 'contract'
    WHEN p_origin = 'active_restriction' THEN 'restriction'
    WHEN p_origin = 'security' THEN 'security_other'
    ELSE 'policy'
  END
$$;

CREATE TABLE waf.usage_site_hours (
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  hour timestamptz NOT NULL CHECK (date_bin('1 hour', hour, timestamptz '1970-01-01 00:00:00+00') = hour),
  minutes bigint NOT NULL DEFAULT 0,
  records bigint NOT NULL DEFAULT 0,
  allowed bigint NOT NULL DEFAULT 0,
  observed bigint NOT NULL DEFAULT 0,
  blocked_validation bigint NOT NULL DEFAULT 0,
  blocked_security bigint NOT NULL DEFAULT 0,
  blocked_policy bigint NOT NULL DEFAULT 0,
  blocked_restriction bigint NOT NULL DEFAULT 0,
  unavailable bigint NOT NULL DEFAULT 0,
  forwarded bigint NOT NULL DEFAULT 0,
  origin_failed bigint NOT NULL DEFAULT 0,
  response_held bigint NOT NULL DEFAULT 0,
  deferred_forwards bigint NOT NULL DEFAULT 0,
  decisions bigint NOT NULL DEFAULT 0,
  dropped_events bigint NOT NULL DEFAULT 0,
  dropped_samples bigint NOT NULL DEFAULT 0,
  engine_cells bigint[] NOT NULL DEFAULT '{}',
  engine_sum_ns double precision NOT NULL DEFAULT 0,
  total_cells bigint[] NOT NULL DEFAULT '{}',
  total_sum_ns double precision NOT NULL DEFAULT 0,
  upstream_cells bigint[] NOT NULL DEFAULT '{}',
  upstream_sum_ns double precision NOT NULL DEFAULT 0,
  PRIMARY KEY (org_id, site_id, hour),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX usage_site_hours_time ON waf.usage_site_hours (org_id, hour);

CREATE TABLE waf.usage_route_hours (
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  hour timestamptz NOT NULL CHECK (date_bin('1 hour', hour, timestamptz '1970-01-01 00:00:00+00') = hour),
  route_id text NOT NULL CHECK (char_length(route_id) BETWEEN 1 AND 100),
  minutes bigint NOT NULL DEFAULT 0,
  allowed bigint NOT NULL DEFAULT 0,
  observed bigint NOT NULL DEFAULT 0,
  blocked_validation bigint NOT NULL DEFAULT 0,
  blocked_security bigint NOT NULL DEFAULT 0,
  blocked_policy bigint NOT NULL DEFAULT 0,
  blocked_restriction bigint NOT NULL DEFAULT 0,
  unavailable bigint NOT NULL DEFAULT 0,
  forwarded bigint NOT NULL DEFAULT 0,
  origin_failed bigint NOT NULL DEFAULT 0,
  response_held bigint NOT NULL DEFAULT 0,
  deferred_forwards bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (org_id, site_id, hour, route_id),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX usage_route_hours_time ON waf.usage_route_hours (org_id, hour);

CREATE TABLE waf.refusal_hours (
  org_id uuid NOT NULL,
  environment_id uuid NOT NULL,
  site_id uuid NOT NULL,
  hour timestamptz NOT NULL CHECK (date_bin('1 hour', hour, timestamptz '1970-01-01 00:00:00+00') = hour),
  route_id text NOT NULL,
  origin text NOT NULL,
  reason_code text NOT NULL,
  rule_id text NOT NULL,
  family text NOT NULL,
  refusals bigint NOT NULL DEFAULT 0,
  first_at timestamptz NOT NULL,
  last_at timestamptz NOT NULL,
  PRIMARY KEY (org_id, site_id, hour, environment_id, route_id, origin, reason_code, rule_id),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX refusal_hours_time ON waf.refusal_hours (org_id, hour);

CREATE TABLE waf.refusal_source_hours (
  org_id uuid NOT NULL,
  environment_id uuid NOT NULL,
  site_id uuid NOT NULL,
  hour timestamptz NOT NULL CHECK (date_bin('1 hour', hour, timestamptz '1970-01-01 00:00:00+00') = hour),
  client_address inet NOT NULL,
  origin text NOT NULL,
  refusals bigint NOT NULL DEFAULT 0,
  first_at timestamptz NOT NULL,
  last_at timestamptz NOT NULL,
  PRIMARY KEY (org_id, site_id, hour, environment_id, client_address, origin),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX refusal_source_hours_time ON waf.refusal_source_hours (org_id, hour);

INSERT INTO waf.usage_site_hours (org_id, site_id, hour, minutes, records, allowed, observed, blocked_validation, blocked_security, blocked_policy, blocked_restriction, unavailable, forwarded, origin_failed, response_held, deferred_forwards, decisions, dropped_events, dropped_samples, engine_cells, engine_sum_ns, total_cells, total_sum_ns, upstream_cells, upstream_sum_ns)
SELECT m.org_id, m.site_id, date_bin('1 hour', m.minute, timestamptz '1970-01-01 00:00:00+00'), count(*), sum(m.records)::bigint, sum(m.allowed)::bigint, sum(m.observed)::bigint, sum(m.blocked_validation)::bigint, sum(m.blocked_security)::bigint, sum(m.blocked_policy)::bigint, sum(m.blocked_restriction)::bigint, sum(m.unavailable)::bigint, sum(m.forwarded)::bigint, sum(m.origin_failed)::bigint, sum(m.response_held)::bigint, sum(m.deferred_forwards)::bigint, sum(m.decisions)::bigint, sum(m.dropped_events)::bigint, sum(m.dropped_samples)::bigint, waf.usage_cells_sum(m.engine_cells), sum(m.engine_sum_ns), waf.usage_cells_sum(m.total_cells), sum(m.total_sum_ns), waf.usage_cells_sum(m.upstream_cells), sum(m.upstream_sum_ns)
FROM waf.usage_site_minutes m GROUP BY m.org_id, m.site_id, date_bin('1 hour', m.minute, timestamptz '1970-01-01 00:00:00+00');

INSERT INTO waf.usage_route_hours (org_id, site_id, hour, route_id, minutes, allowed, observed, blocked_validation, blocked_security, blocked_policy, blocked_restriction, unavailable, forwarded, origin_failed, response_held, deferred_forwards)
SELECT r.org_id, r.site_id, date_bin('1 hour', r.minute, timestamptz '1970-01-01 00:00:00+00'), r.route_id, count(*), sum(r.allowed)::bigint, sum(r.observed)::bigint, sum(r.blocked_validation)::bigint, sum(r.blocked_security)::bigint, sum(r.blocked_policy)::bigint, sum(r.blocked_restriction)::bigint, sum(r.unavailable)::bigint, sum(r.forwarded)::bigint, sum(r.origin_failed)::bigint, sum(r.response_held)::bigint, sum(r.deferred_forwards)::bigint
FROM waf.usage_route_minutes r GROUP BY r.org_id, r.site_id, date_bin('1 hour', r.minute, timestamptz '1970-01-01 00:00:00+00'), r.route_id;

INSERT INTO waf.refusal_hours (org_id, environment_id, site_id, hour, route_id, origin, reason_code, rule_id, family, refusals, first_at, last_at)
SELECT e.org_id, e.environment_id, e.site_id, date_bin('1 hour', e.at, timestamptz '1970-01-01 00:00:00+00'), e.route_id, e.origin, e.reason_code, e.rule_id, waf.rule_family(e.rule_id, e.origin), count(*), min(e.at), max(e.at)
FROM waf.events e WHERE e.action <> 'allow' GROUP BY e.org_id, e.environment_id, e.site_id, date_bin('1 hour', e.at, timestamptz '1970-01-01 00:00:00+00'), e.route_id, e.origin, e.reason_code, e.rule_id;

INSERT INTO waf.refusal_source_hours (org_id, environment_id, site_id, hour, client_address, origin, refusals, first_at, last_at)
SELECT e.org_id, e.environment_id, e.site_id, date_bin('1 hour', e.at, timestamptz '1970-01-01 00:00:00+00'), e.client_address, e.origin, count(*), min(e.at), max(e.at)
FROM waf.events e WHERE e.action <> 'allow' AND e.client_address IS NOT NULL GROUP BY e.org_id, e.environment_id, e.site_id, date_bin('1 hour', e.at, timestamptz '1970-01-01 00:00:00+00'), e.client_address, e.origin;

CREATE FUNCTION waf.usage_site_hours_sync() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    INSERT INTO usage_site_hours AS t (org_id, site_id, hour, minutes, records, allowed, observed, blocked_validation, blocked_security, blocked_policy, blocked_restriction, unavailable, forwarded, origin_failed, response_held, deferred_forwards, decisions, dropped_events, dropped_samples, engine_cells, engine_sum_ns, total_cells, total_sum_ns, upstream_cells, upstream_sum_ns)
    SELECT n.org_id, n.site_id, date_bin('1 hour', n.minute, timestamptz '1970-01-01 00:00:00+00'), count(*), sum(n.records)::bigint, sum(n.allowed)::bigint, sum(n.observed)::bigint, sum(n.blocked_validation)::bigint, sum(n.blocked_security)::bigint, sum(n.blocked_policy)::bigint, sum(n.blocked_restriction)::bigint, sum(n.unavailable)::bigint, sum(n.forwarded)::bigint, sum(n.origin_failed)::bigint, sum(n.response_held)::bigint, sum(n.deferred_forwards)::bigint, sum(n.decisions)::bigint, sum(n.dropped_events)::bigint, sum(n.dropped_samples)::bigint, waf.usage_cells_sum(n.engine_cells), sum(n.engine_sum_ns), waf.usage_cells_sum(n.total_cells), sum(n.total_sum_ns), waf.usage_cells_sum(n.upstream_cells), sum(n.upstream_sum_ns)
    FROM fresh n GROUP BY n.org_id, n.site_id, date_bin('1 hour', n.minute, timestamptz '1970-01-01 00:00:00+00')
    ON CONFLICT (org_id, site_id, hour) DO UPDATE SET minutes = t.minutes + excluded.minutes, records = t.records + excluded.records, allowed = t.allowed + excluded.allowed, observed = t.observed + excluded.observed, blocked_validation = t.blocked_validation + excluded.blocked_validation, blocked_security = t.blocked_security + excluded.blocked_security, blocked_policy = t.blocked_policy + excluded.blocked_policy, blocked_restriction = t.blocked_restriction + excluded.blocked_restriction, unavailable = t.unavailable + excluded.unavailable, forwarded = t.forwarded + excluded.forwarded, origin_failed = t.origin_failed + excluded.origin_failed, response_held = t.response_held + excluded.response_held, deferred_forwards = t.deferred_forwards + excluded.deferred_forwards, decisions = t.decisions + excluded.decisions, dropped_events = t.dropped_events + excluded.dropped_events, dropped_samples = t.dropped_samples + excluded.dropped_samples, engine_cells = waf.usage_cells_add(t.engine_cells, excluded.engine_cells), engine_sum_ns = t.engine_sum_ns + excluded.engine_sum_ns, total_cells = waf.usage_cells_add(t.total_cells, excluded.total_cells), total_sum_ns = t.total_sum_ns + excluded.total_sum_ns, upstream_cells = waf.usage_cells_add(t.upstream_cells, excluded.upstream_cells), upstream_sum_ns = t.upstream_sum_ns + excluded.upstream_sum_ns;
  ELSIF TG_OP = 'UPDATE' THEN
    INSERT INTO usage_site_hours AS t (org_id, site_id, hour, minutes, records, allowed, observed, blocked_validation, blocked_security, blocked_policy, blocked_restriction, unavailable, forwarded, origin_failed, response_held, deferred_forwards, decisions, dropped_events, dropped_samples, engine_cells, engine_sum_ns, total_cells, total_sum_ns, upstream_cells, upstream_sum_ns)
    SELECT n.org_id, n.site_id, date_bin('1 hour', n.minute, timestamptz '1970-01-01 00:00:00+00'), 0, sum(n.records - o.records)::bigint, sum(n.allowed - o.allowed)::bigint, sum(n.observed - o.observed)::bigint, sum(n.blocked_validation - o.blocked_validation)::bigint, sum(n.blocked_security - o.blocked_security)::bigint, sum(n.blocked_policy - o.blocked_policy)::bigint, sum(n.blocked_restriction - o.blocked_restriction)::bigint, sum(n.unavailable - o.unavailable)::bigint, sum(n.forwarded - o.forwarded)::bigint, sum(n.origin_failed - o.origin_failed)::bigint, sum(n.response_held - o.response_held)::bigint, sum(n.deferred_forwards - o.deferred_forwards)::bigint, sum(n.decisions - o.decisions)::bigint, sum(n.dropped_events - o.dropped_events)::bigint, sum(n.dropped_samples - o.dropped_samples)::bigint, waf.usage_cells_sum(waf.usage_cells_add(n.engine_cells, waf.usage_cells_neg(o.engine_cells))), sum(n.engine_sum_ns - o.engine_sum_ns), waf.usage_cells_sum(waf.usage_cells_add(n.total_cells, waf.usage_cells_neg(o.total_cells))), sum(n.total_sum_ns - o.total_sum_ns), waf.usage_cells_sum(waf.usage_cells_add(n.upstream_cells, waf.usage_cells_neg(o.upstream_cells))), sum(n.upstream_sum_ns - o.upstream_sum_ns)
    FROM fresh n JOIN stale o ON o.org_id = n.org_id AND o.site_id = n.site_id AND o.minute = n.minute
    GROUP BY n.org_id, n.site_id, date_bin('1 hour', n.minute, timestamptz '1970-01-01 00:00:00+00')
    ON CONFLICT (org_id, site_id, hour) DO UPDATE SET minutes = t.minutes + excluded.minutes, records = t.records + excluded.records, allowed = t.allowed + excluded.allowed, observed = t.observed + excluded.observed, blocked_validation = t.blocked_validation + excluded.blocked_validation, blocked_security = t.blocked_security + excluded.blocked_security, blocked_policy = t.blocked_policy + excluded.blocked_policy, blocked_restriction = t.blocked_restriction + excluded.blocked_restriction, unavailable = t.unavailable + excluded.unavailable, forwarded = t.forwarded + excluded.forwarded, origin_failed = t.origin_failed + excluded.origin_failed, response_held = t.response_held + excluded.response_held, deferred_forwards = t.deferred_forwards + excluded.deferred_forwards, decisions = t.decisions + excluded.decisions, dropped_events = t.dropped_events + excluded.dropped_events, dropped_samples = t.dropped_samples + excluded.dropped_samples, engine_cells = waf.usage_cells_add(t.engine_cells, excluded.engine_cells), engine_sum_ns = t.engine_sum_ns + excluded.engine_sum_ns, total_cells = waf.usage_cells_add(t.total_cells, excluded.total_cells), total_sum_ns = t.total_sum_ns + excluded.total_sum_ns, upstream_cells = waf.usage_cells_add(t.upstream_cells, excluded.upstream_cells), upstream_sum_ns = t.upstream_sum_ns + excluded.upstream_sum_ns;
  ELSE
    UPDATE usage_site_hours t SET minutes = t.minutes + d.minutes, records = t.records + d.records, allowed = t.allowed + d.allowed, observed = t.observed + d.observed, blocked_validation = t.blocked_validation + d.blocked_validation, blocked_security = t.blocked_security + d.blocked_security, blocked_policy = t.blocked_policy + d.blocked_policy, blocked_restriction = t.blocked_restriction + d.blocked_restriction, unavailable = t.unavailable + d.unavailable, forwarded = t.forwarded + d.forwarded, origin_failed = t.origin_failed + d.origin_failed, response_held = t.response_held + d.response_held, deferred_forwards = t.deferred_forwards + d.deferred_forwards, decisions = t.decisions + d.decisions, dropped_events = t.dropped_events + d.dropped_events, dropped_samples = t.dropped_samples + d.dropped_samples, engine_cells = waf.usage_cells_add(t.engine_cells, d.engine_cells), engine_sum_ns = t.engine_sum_ns + d.engine_sum_ns, total_cells = waf.usage_cells_add(t.total_cells, d.total_cells), total_sum_ns = t.total_sum_ns + d.total_sum_ns, upstream_cells = waf.usage_cells_add(t.upstream_cells, d.upstream_cells), upstream_sum_ns = t.upstream_sum_ns + d.upstream_sum_ns
    FROM (SELECT o.org_id, o.site_id, date_bin('1 hour', o.minute, timestamptz '1970-01-01 00:00:00+00') AS hour, -count(*) AS minutes, sum(-o.records)::bigint AS records, sum(-o.allowed)::bigint AS allowed, sum(-o.observed)::bigint AS observed, sum(-o.blocked_validation)::bigint AS blocked_validation, sum(-o.blocked_security)::bigint AS blocked_security, sum(-o.blocked_policy)::bigint AS blocked_policy, sum(-o.blocked_restriction)::bigint AS blocked_restriction, sum(-o.unavailable)::bigint AS unavailable, sum(-o.forwarded)::bigint AS forwarded, sum(-o.origin_failed)::bigint AS origin_failed, sum(-o.response_held)::bigint AS response_held, sum(-o.deferred_forwards)::bigint AS deferred_forwards, sum(-o.decisions)::bigint AS decisions, sum(-o.dropped_events)::bigint AS dropped_events, sum(-o.dropped_samples)::bigint AS dropped_samples, waf.usage_cells_sum(waf.usage_cells_neg(o.engine_cells)) AS engine_cells, sum(-o.engine_sum_ns) AS engine_sum_ns, waf.usage_cells_sum(waf.usage_cells_neg(o.total_cells)) AS total_cells, sum(-o.total_sum_ns) AS total_sum_ns, waf.usage_cells_sum(waf.usage_cells_neg(o.upstream_cells)) AS upstream_cells, sum(-o.upstream_sum_ns) AS upstream_sum_ns
      FROM stale o GROUP BY o.org_id, o.site_id, date_bin('1 hour', o.minute, timestamptz '1970-01-01 00:00:00+00')) d
    WHERE t.org_id = d.org_id AND t.site_id = d.site_id AND t.hour = d.hour;
    DELETE FROM usage_site_hours t USING (SELECT DISTINCT o.org_id, o.site_id, date_bin('1 hour', o.minute, timestamptz '1970-01-01 00:00:00+00') AS hour FROM stale o) d
    WHERE t.org_id = d.org_id AND t.site_id = d.site_id AND t.hour = d.hour AND t.minutes <= 0;
  END IF;
  RETURN NULL;
END
$$;

CREATE FUNCTION waf.usage_route_hours_sync() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    INSERT INTO usage_route_hours AS t (org_id, site_id, hour, route_id, minutes, allowed, observed, blocked_validation, blocked_security, blocked_policy, blocked_restriction, unavailable, forwarded, origin_failed, response_held, deferred_forwards)
    SELECT n.org_id, n.site_id, date_bin('1 hour', n.minute, timestamptz '1970-01-01 00:00:00+00'), n.route_id, count(*), sum(n.allowed)::bigint, sum(n.observed)::bigint, sum(n.blocked_validation)::bigint, sum(n.blocked_security)::bigint, sum(n.blocked_policy)::bigint, sum(n.blocked_restriction)::bigint, sum(n.unavailable)::bigint, sum(n.forwarded)::bigint, sum(n.origin_failed)::bigint, sum(n.response_held)::bigint, sum(n.deferred_forwards)::bigint
    FROM fresh n GROUP BY n.org_id, n.site_id, date_bin('1 hour', n.minute, timestamptz '1970-01-01 00:00:00+00'), n.route_id
    ON CONFLICT (org_id, site_id, hour, route_id) DO UPDATE SET minutes = t.minutes + excluded.minutes, allowed = t.allowed + excluded.allowed, observed = t.observed + excluded.observed, blocked_validation = t.blocked_validation + excluded.blocked_validation, blocked_security = t.blocked_security + excluded.blocked_security, blocked_policy = t.blocked_policy + excluded.blocked_policy, blocked_restriction = t.blocked_restriction + excluded.blocked_restriction, unavailable = t.unavailable + excluded.unavailable, forwarded = t.forwarded + excluded.forwarded, origin_failed = t.origin_failed + excluded.origin_failed, response_held = t.response_held + excluded.response_held, deferred_forwards = t.deferred_forwards + excluded.deferred_forwards;
  ELSIF TG_OP = 'UPDATE' THEN
    INSERT INTO usage_route_hours AS t (org_id, site_id, hour, route_id, minutes, allowed, observed, blocked_validation, blocked_security, blocked_policy, blocked_restriction, unavailable, forwarded, origin_failed, response_held, deferred_forwards)
    SELECT n.org_id, n.site_id, date_bin('1 hour', n.minute, timestamptz '1970-01-01 00:00:00+00'), n.route_id, 0, sum(n.allowed - o.allowed)::bigint, sum(n.observed - o.observed)::bigint, sum(n.blocked_validation - o.blocked_validation)::bigint, sum(n.blocked_security - o.blocked_security)::bigint, sum(n.blocked_policy - o.blocked_policy)::bigint, sum(n.blocked_restriction - o.blocked_restriction)::bigint, sum(n.unavailable - o.unavailable)::bigint, sum(n.forwarded - o.forwarded)::bigint, sum(n.origin_failed - o.origin_failed)::bigint, sum(n.response_held - o.response_held)::bigint, sum(n.deferred_forwards - o.deferred_forwards)::bigint
    FROM fresh n JOIN stale o ON o.org_id = n.org_id AND o.site_id = n.site_id AND o.minute = n.minute AND o.route_id = n.route_id
    GROUP BY n.org_id, n.site_id, date_bin('1 hour', n.minute, timestamptz '1970-01-01 00:00:00+00'), n.route_id
    ON CONFLICT (org_id, site_id, hour, route_id) DO UPDATE SET minutes = t.minutes + excluded.minutes, allowed = t.allowed + excluded.allowed, observed = t.observed + excluded.observed, blocked_validation = t.blocked_validation + excluded.blocked_validation, blocked_security = t.blocked_security + excluded.blocked_security, blocked_policy = t.blocked_policy + excluded.blocked_policy, blocked_restriction = t.blocked_restriction + excluded.blocked_restriction, unavailable = t.unavailable + excluded.unavailable, forwarded = t.forwarded + excluded.forwarded, origin_failed = t.origin_failed + excluded.origin_failed, response_held = t.response_held + excluded.response_held, deferred_forwards = t.deferred_forwards + excluded.deferred_forwards;
  ELSE
    UPDATE usage_route_hours t SET minutes = t.minutes + d.minutes, allowed = t.allowed + d.allowed, observed = t.observed + d.observed, blocked_validation = t.blocked_validation + d.blocked_validation, blocked_security = t.blocked_security + d.blocked_security, blocked_policy = t.blocked_policy + d.blocked_policy, blocked_restriction = t.blocked_restriction + d.blocked_restriction, unavailable = t.unavailable + d.unavailable, forwarded = t.forwarded + d.forwarded, origin_failed = t.origin_failed + d.origin_failed, response_held = t.response_held + d.response_held, deferred_forwards = t.deferred_forwards + d.deferred_forwards
    FROM (SELECT o.org_id, o.site_id, date_bin('1 hour', o.minute, timestamptz '1970-01-01 00:00:00+00') AS hour, o.route_id, -count(*) AS minutes, sum(-o.allowed)::bigint AS allowed, sum(-o.observed)::bigint AS observed, sum(-o.blocked_validation)::bigint AS blocked_validation, sum(-o.blocked_security)::bigint AS blocked_security, sum(-o.blocked_policy)::bigint AS blocked_policy, sum(-o.blocked_restriction)::bigint AS blocked_restriction, sum(-o.unavailable)::bigint AS unavailable, sum(-o.forwarded)::bigint AS forwarded, sum(-o.origin_failed)::bigint AS origin_failed, sum(-o.response_held)::bigint AS response_held, sum(-o.deferred_forwards)::bigint AS deferred_forwards
      FROM stale o GROUP BY o.org_id, o.site_id, date_bin('1 hour', o.minute, timestamptz '1970-01-01 00:00:00+00'), o.route_id) d
    WHERE t.org_id = d.org_id AND t.site_id = d.site_id AND t.hour = d.hour AND t.route_id = d.route_id;
    DELETE FROM usage_route_hours t USING (SELECT DISTINCT o.org_id, o.site_id, date_bin('1 hour', o.minute, timestamptz '1970-01-01 00:00:00+00') AS hour, o.route_id FROM stale o) d
    WHERE t.org_id = d.org_id AND t.site_id = d.site_id AND t.hour = d.hour AND t.route_id = d.route_id AND t.minutes <= 0;
  END IF;
  RETURN NULL;
END
$$;

CREATE FUNCTION waf.refusal_hours_sync() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    INSERT INTO refusal_hours AS t (org_id, environment_id, site_id, hour, route_id, origin, reason_code, rule_id, family, refusals, first_at, last_at)
    SELECT n.org_id, n.environment_id, n.site_id, date_bin('1 hour', n.at, timestamptz '1970-01-01 00:00:00+00'), n.route_id, n.origin, n.reason_code, n.rule_id, waf.rule_family(n.rule_id, n.origin), count(*), min(n.at), max(n.at)
    FROM fresh n WHERE n.action <> 'allow' GROUP BY n.org_id, n.environment_id, n.site_id, date_bin('1 hour', n.at, timestamptz '1970-01-01 00:00:00+00'), n.route_id, n.origin, n.reason_code, n.rule_id
    ON CONFLICT (org_id, site_id, hour, environment_id, route_id, origin, reason_code, rule_id) DO UPDATE SET
      refusals = t.refusals + excluded.refusals, first_at = least(t.first_at, excluded.first_at), last_at = greatest(t.last_at, excluded.last_at);
    INSERT INTO refusal_source_hours AS t (org_id, environment_id, site_id, hour, client_address, origin, refusals, first_at, last_at)
    SELECT n.org_id, n.environment_id, n.site_id, date_bin('1 hour', n.at, timestamptz '1970-01-01 00:00:00+00'), n.client_address, n.origin, count(*), min(n.at), max(n.at)
    FROM fresh n WHERE n.action <> 'allow' AND n.client_address IS NOT NULL GROUP BY n.org_id, n.environment_id, n.site_id, date_bin('1 hour', n.at, timestamptz '1970-01-01 00:00:00+00'), n.client_address, n.origin
    ON CONFLICT (org_id, site_id, hour, environment_id, client_address, origin) DO UPDATE SET
      refusals = t.refusals + excluded.refusals, first_at = least(t.first_at, excluded.first_at), last_at = greatest(t.last_at, excluded.last_at);
  ELSE
    UPDATE refusal_hours t SET refusals = t.refusals - d.refusals
    FROM (SELECT o.org_id, o.environment_id, o.site_id, date_bin('1 hour', o.at, timestamptz '1970-01-01 00:00:00+00') AS hour, o.route_id, o.origin, o.reason_code, o.rule_id, count(*) AS refusals
      FROM stale o WHERE o.action <> 'allow' GROUP BY o.org_id, o.environment_id, o.site_id, date_bin('1 hour', o.at, timestamptz '1970-01-01 00:00:00+00'), o.route_id, o.origin, o.reason_code, o.rule_id) d
    WHERE t.org_id = d.org_id AND t.site_id = d.site_id AND t.hour = d.hour AND t.environment_id = d.environment_id AND t.route_id = d.route_id
      AND t.origin = d.origin AND t.reason_code = d.reason_code AND t.rule_id = d.rule_id;
    DELETE FROM refusal_hours t USING (SELECT DISTINCT o.org_id, o.site_id, date_bin('1 hour', o.at, timestamptz '1970-01-01 00:00:00+00') AS hour FROM stale o) d
    WHERE t.org_id = d.org_id AND t.site_id = d.site_id AND t.hour = d.hour AND t.refusals <= 0;
    UPDATE refusal_source_hours t SET refusals = t.refusals - d.refusals
    FROM (SELECT o.org_id, o.environment_id, o.site_id, date_bin('1 hour', o.at, timestamptz '1970-01-01 00:00:00+00') AS hour, o.client_address, o.origin, count(*) AS refusals
      FROM stale o WHERE o.action <> 'allow' AND o.client_address IS NOT NULL GROUP BY o.org_id, o.environment_id, o.site_id, date_bin('1 hour', o.at, timestamptz '1970-01-01 00:00:00+00'), o.client_address, o.origin) d
    WHERE t.org_id = d.org_id AND t.site_id = d.site_id AND t.hour = d.hour AND t.environment_id = d.environment_id AND t.client_address = d.client_address
      AND t.origin = d.origin;
    DELETE FROM refusal_source_hours t USING (SELECT DISTINCT o.org_id, o.site_id, date_bin('1 hour', o.at, timestamptz '1970-01-01 00:00:00+00') AS hour FROM stale o) d
    WHERE t.org_id = d.org_id AND t.site_id = d.site_id AND t.hour = d.hour AND t.refusals <= 0;
  END IF;
  RETURN NULL;
END
$$;

CREATE TRIGGER usage_site_hours_insert AFTER INSERT ON waf.usage_site_minutes REFERENCING NEW TABLE AS fresh FOR EACH STATEMENT EXECUTE FUNCTION waf.usage_site_hours_sync();
CREATE TRIGGER usage_site_hours_update AFTER UPDATE ON waf.usage_site_minutes REFERENCING OLD TABLE AS stale NEW TABLE AS fresh FOR EACH STATEMENT EXECUTE FUNCTION waf.usage_site_hours_sync();
CREATE TRIGGER usage_site_hours_delete AFTER DELETE ON waf.usage_site_minutes REFERENCING OLD TABLE AS stale FOR EACH STATEMENT EXECUTE FUNCTION waf.usage_site_hours_sync();
CREATE TRIGGER usage_route_hours_insert AFTER INSERT ON waf.usage_route_minutes REFERENCING NEW TABLE AS fresh FOR EACH STATEMENT EXECUTE FUNCTION waf.usage_route_hours_sync();
CREATE TRIGGER usage_route_hours_update AFTER UPDATE ON waf.usage_route_minutes REFERENCING OLD TABLE AS stale NEW TABLE AS fresh FOR EACH STATEMENT EXECUTE FUNCTION waf.usage_route_hours_sync();
CREATE TRIGGER usage_route_hours_delete AFTER DELETE ON waf.usage_route_minutes REFERENCING OLD TABLE AS stale FOR EACH STATEMENT EXECUTE FUNCTION waf.usage_route_hours_sync();
CREATE TRIGGER refusal_hours_insert AFTER INSERT ON waf.events REFERENCING NEW TABLE AS fresh FOR EACH STATEMENT EXECUTE FUNCTION waf.refusal_hours_sync();
CREATE TRIGGER refusal_hours_delete AFTER DELETE ON waf.events REFERENCING OLD TABLE AS stale FOR EACH STATEMENT EXECUTE FUNCTION waf.refusal_hours_sync();

ALTER TABLE waf.usage_site_hours ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.usage_route_hours ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.refusal_hours ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.refusal_source_hours ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant ON waf.usage_site_hours TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.usage_route_hours TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.refusal_hours TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.refusal_source_hours TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());

GRANT SELECT ON waf.usage_site_hours, waf.usage_route_hours, waf.refusal_hours, waf.refusal_source_hours TO waf_app;

REVOKE ALL ON FUNCTION waf.usage_cells_neg(bigint[]), waf.rule_family(text, text), waf.usage_site_hours_sync(), waf.usage_route_hours_sync(), waf.refusal_hours_sync() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION waf.usage_cells_neg(bigint[]), waf.rule_family(text, text) TO waf_app;

CREATE TABLE waf.usage_settings (
  org_id uuid PRIMARY KEY REFERENCES waf.organizations (id) ON DELETE CASCADE,
  event_days integer NOT NULL DEFAULT 7 CHECK (event_days BETWEEN 1 AND 90),
  minute_days integer NOT NULL DEFAULT 90 CHECK (minute_days BETWEEN 7 AND 400),
  summary_days integer NOT NULL DEFAULT 400 CHECK (summary_days BETWEEN 90 AND 1100),
  revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
  updated_by text NOT NULL DEFAULT '' CHECK (char_length(updated_by) <= 64),
  updated_at timestamptz,
  CHECK (summary_days >= minute_days)
);

CREATE TABLE waf.usage_load (
  org_id uuid PRIMARY KEY REFERENCES waf.organizations (id) ON DELETE CASCADE,
  minute_rows bigint NOT NULL DEFAULT 0 CHECK (minute_rows >= 0)
);

CREATE TABLE waf.usage_streams (
  org_id uuid NOT NULL,
  agent_id uuid NOT NULL,
  epoch text NOT NULL CHECK (epoch ~ '^ep_[0-9A-HJKMNP-TV-Z]{26}$'),
  site_id uuid NOT NULL,
  contiguous bigint NOT NULL DEFAULT 0 CHECK (contiguous >= 0),
  max_seq bigint NOT NULL DEFAULT 0,
  records bigint NOT NULL DEFAULT 0 CHECK (records >= 0),
  first_seen timestamptz NOT NULL,
  last_seen timestamptz NOT NULL,
  first_minute timestamptz NOT NULL,
  last_minute timestamptz NOT NULL,
  head_minute timestamptz NOT NULL,
  PRIMARY KEY (org_id, agent_id, epoch),
  CHECK (max_seq >= contiguous),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, agent_id) REFERENCES waf.agents (org_id, id) ON DELETE CASCADE
);

CREATE INDEX usage_streams_site ON waf.usage_streams (org_id, site_id);
CREATE INDEX usage_streams_recent ON waf.usage_streams (org_id, last_seen DESC);

CREATE TABLE waf.usage_minutes (
  org_id uuid NOT NULL,
  agent_id uuid NOT NULL,
  epoch text NOT NULL,
  seq bigint NOT NULL CHECK (seq > 0),
  site_id uuid NOT NULL,
  minute timestamptz NOT NULL CHECK (date_bin('1 minute', minute, timestamptz '1970-01-01 00:00:00+00') = minute),
  received_at timestamptz NOT NULL,
  digest bytea NOT NULL CHECK (octet_length(digest) = 32),
  record jsonb NOT NULL CHECK (pg_column_size(record) <= 262144),
  PRIMARY KEY (org_id, agent_id, epoch, seq),
  FOREIGN KEY (org_id, agent_id, epoch) REFERENCES waf.usage_streams (org_id, agent_id, epoch) ON DELETE CASCADE
);

CREATE INDEX usage_minutes_time ON waf.usage_minutes (org_id, minute);

CREATE TABLE waf.usage_site_minutes (
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  minute timestamptz NOT NULL CHECK (date_bin('1 minute', minute, timestamptz '1970-01-01 00:00:00+00') = minute),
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
  engine_cells bigint[] NOT NULL DEFAULT '{}' CHECK (cardinality(engine_cells) IN (0, 33)),
  engine_sum_ns double precision NOT NULL DEFAULT 0,
  total_cells bigint[] NOT NULL DEFAULT '{}' CHECK (cardinality(total_cells) IN (0, 33)),
  total_sum_ns double precision NOT NULL DEFAULT 0,
  upstream_cells bigint[] NOT NULL DEFAULT '{}' CHECK (cardinality(upstream_cells) IN (0, 33)),
  upstream_sum_ns double precision NOT NULL DEFAULT 0,
  PRIMARY KEY (org_id, site_id, minute),
  CHECK (least(records, allowed, observed, blocked_validation, blocked_security, blocked_policy, blocked_restriction, unavailable, forwarded, origin_failed, response_held, deferred_forwards, decisions, dropped_events, dropped_samples) >= 0),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX usage_site_minutes_time ON waf.usage_site_minutes (org_id, minute);

CREATE TABLE waf.usage_site_days (
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  day date NOT NULL,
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
  engine_cells bigint[] NOT NULL DEFAULT '{}' CHECK (cardinality(engine_cells) IN (0, 33)),
  engine_sum_ns double precision NOT NULL DEFAULT 0,
  total_cells bigint[] NOT NULL DEFAULT '{}' CHECK (cardinality(total_cells) IN (0, 33)),
  total_sum_ns double precision NOT NULL DEFAULT 0,
  upstream_cells bigint[] NOT NULL DEFAULT '{}' CHECK (cardinality(upstream_cells) IN (0, 33)),
  upstream_sum_ns double precision NOT NULL DEFAULT 0,
  PRIMARY KEY (org_id, site_id, day),
  CHECK (least(records, allowed, observed, blocked_validation, blocked_security, blocked_policy, blocked_restriction, unavailable, forwarded, origin_failed, response_held, deferred_forwards, decisions, dropped_events, dropped_samples) >= 0),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE TABLE waf.usage_route_minutes (
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  minute timestamptz NOT NULL,
  route_id text NOT NULL CHECK (char_length(route_id) BETWEEN 1 AND 100),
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
  PRIMARY KEY (org_id, site_id, minute, route_id),
  CHECK (least(allowed, observed, blocked_validation, blocked_security, blocked_policy, blocked_restriction, unavailable, forwarded, origin_failed, response_held, deferred_forwards) >= 0),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX usage_route_minutes_time ON waf.usage_route_minutes (org_id, minute);

CREATE TABLE waf.usage_gaps (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id uuid NOT NULL,
  agent_id uuid NOT NULL,
  epoch text NOT NULL,
  site_id uuid NOT NULL,
  from_seq bigint NOT NULL CHECK (from_seq > 0),
  to_seq bigint NOT NULL,
  opened_at timestamptz NOT NULL,
  closed_at timestamptz,
  after_minute timestamptz,
  before_minute timestamptz NOT NULL,
  CHECK (to_seq >= from_seq),
  FOREIGN KEY (org_id, agent_id, epoch) REFERENCES waf.usage_streams (org_id, agent_id, epoch) ON DELETE CASCADE
);

CREATE INDEX usage_gaps_stream ON waf.usage_gaps (org_id, agent_id, epoch, from_seq);
CREATE INDEX usage_gaps_open ON waf.usage_gaps (org_id, opened_at) WHERE closed_at IS NULL;

CREATE TABLE waf.usage_epoch_changes (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id uuid NOT NULL,
  agent_id uuid NOT NULL,
  site_id uuid NOT NULL,
  previous_epoch text NOT NULL,
  epoch text NOT NULL,
  previous_contiguous bigint NOT NULL CHECK (previous_contiguous >= 0),
  previous_max_seq bigint NOT NULL CHECK (previous_max_seq >= 0),
  previous_missing bigint NOT NULL CHECK (previous_missing >= 0),
  previous_last_minute timestamptz NOT NULL,
  first_minute timestamptz NOT NULL,
  detected_at timestamptz NOT NULL,
  UNIQUE (org_id, agent_id, epoch),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, agent_id) REFERENCES waf.agents (org_id, id) ON DELETE CASCADE
);

CREATE INDEX usage_epoch_changes_site ON waf.usage_epoch_changes (org_id, site_id);
CREATE INDEX usage_epoch_changes_recent ON waf.usage_epoch_changes (org_id, detected_at DESC);

CREATE TABLE waf.usage_conflicts (
  org_id uuid NOT NULL,
  agent_id uuid NOT NULL,
  epoch text NOT NULL,
  seq bigint NOT NULL CHECK (seq > 0),
  site_id uuid NOT NULL,
  minute timestamptz NOT NULL,
  first_at timestamptz NOT NULL,
  last_at timestamptz NOT NULL,
  attempts integer NOT NULL DEFAULT 1 CHECK (attempts > 0),
  PRIMARY KEY (org_id, agent_id, epoch, seq),
  FOREIGN KEY (org_id, agent_id, epoch) REFERENCES waf.usage_streams (org_id, agent_id, epoch) ON DELETE CASCADE
);

CREATE INDEX usage_conflicts_recent ON waf.usage_conflicts (org_id, last_at DESC);

ALTER TABLE waf.usage_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.usage_load ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.usage_streams ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.usage_minutes ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.usage_site_minutes ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.usage_site_days ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.usage_route_minutes ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.usage_gaps ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.usage_epoch_changes ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.usage_conflicts ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant ON waf.usage_settings TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.usage_load TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.usage_streams TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.usage_minutes TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.usage_site_minutes TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.usage_site_days TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.usage_route_minutes TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.usage_gaps TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.usage_epoch_changes TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.usage_conflicts TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());

GRANT SELECT, INSERT, UPDATE ON waf.usage_settings, waf.usage_load, waf.usage_streams, waf.usage_minutes, waf.usage_site_minutes, waf.usage_route_minutes, waf.usage_gaps, waf.usage_epoch_changes, waf.usage_conflicts TO waf_app;
GRANT SELECT ON waf.usage_site_days TO waf_app;

CREATE FUNCTION waf.usage_cells_add(a bigint[], b bigint[]) RETURNS bigint[]
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN coalesce(cardinality(a), 0) = 0 THEN coalesce(b, '{}'::bigint[])
    WHEN coalesce(cardinality(b), 0) = 0 THEN a
    ELSE (SELECT array_agg(coalesce(u.x, 0) + coalesce(u.y, 0) ORDER BY u.i) FROM unnest(a, b) WITH ORDINALITY AS u(x, y, i))
  END
$$;

CREATE AGGREGATE waf.usage_cells_sum(bigint[]) (
  SFUNC = waf.usage_cells_add,
  STYPE = bigint[],
  INITCOND = '{}'
);

CREATE FUNCTION waf.usage_due() RETURNS SETOF uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
BEGIN
  IF waf.current_account() IS NOT NULL OR waf.current_org() IS NOT NULL THEN
    RETURN;
  END IF;
  RETURN QUERY SELECT o.id FROM organizations o ORDER BY o.id;
END
$$;

CREATE FUNCTION waf.usage_purge(p_org uuid) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_removed bigint := 0;
  v_part bigint;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = p_org AND o.status = 'deleted') THEN
    RETURN 0;
  END IF;
  DELETE FROM usage_streams s WHERE s.org_id = p_org;
  GET DIAGNOSTICS v_part = ROW_COUNT;
  v_removed := v_removed + v_part;
  DELETE FROM usage_site_minutes m WHERE m.org_id = p_org;
  GET DIAGNOSTICS v_part = ROW_COUNT;
  v_removed := v_removed + v_part;
  DELETE FROM usage_route_minutes r WHERE r.org_id = p_org;
  GET DIAGNOSTICS v_part = ROW_COUNT;
  v_removed := v_removed + v_part;
  DELETE FROM usage_site_days d WHERE d.org_id = p_org;
  GET DIAGNOSTICS v_part = ROW_COUNT;
  v_removed := v_removed + v_part;
  DELETE FROM usage_epoch_changes c WHERE c.org_id = p_org;
  GET DIAGNOSTICS v_part = ROW_COUNT;
  v_removed := v_removed + v_part;
  DELETE FROM usage_load l WHERE l.org_id = p_org;
  GET DIAGNOSTICS v_part = ROW_COUNT;
  v_removed := v_removed + v_part;
  DELETE FROM usage_settings s WHERE s.org_id = p_org;
  GET DIAGNOSTICS v_part = ROW_COUNT;
  v_removed := v_removed + v_part;
  RETURN v_removed;
END
$$;

CREATE FUNCTION waf.usage_cleanup(p_now timestamptz, p_org uuid)
RETURNS TABLE (removed_events bigint, folded_minutes bigint, removed_records bigint, folded_days bigint, expired_days bigint, removed_gaps bigint, removed_streams bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_event_days integer;
  v_minute_days integer;
  v_summary_days integer;
  v_today timestamptz := date_bin('1 day', p_now, timestamptz '1970-01-01 00:00:00+00');
  v_cut timestamptz;
  v_events bigint := 0;
  v_minutes bigint := 0;
  v_records bigint := 0;
  v_days bigint := 0;
  v_expired bigint := 0;
  v_gaps bigint := 0;
  v_streams bigint := 0;
BEGIN
  IF waf.current_account() IS NOT NULL OR waf.current_org() IS NOT NULL OR NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = p_org) THEN
    RETURN QUERY SELECT 0::bigint, 0::bigint, 0::bigint, 0::bigint, 0::bigint, 0::bigint, 0::bigint;
    RETURN;
  END IF;
  SELECT coalesce(max(s.event_days), 7), coalesce(max(s.minute_days), 90), coalesce(max(s.summary_days), 400)
  INTO v_event_days, v_minute_days, v_summary_days
  FROM usage_settings s WHERE s.org_id = p_org;
  DELETE FROM events e WHERE e.org_id = p_org AND e.at < p_now - make_interval(hours => 24 * v_event_days);
  GET DIAGNOSTICS v_events = ROW_COUNT;
  IF EXISTS (SELECT 1 FROM organizations o WHERE o.id = p_org AND o.status = 'deleted') THEN
    v_records := waf.usage_purge(p_org);
    RETURN QUERY SELECT v_events, 0::bigint, v_records, 0::bigint, 0::bigint, 0::bigint, 0::bigint;
    RETURN;
  END IF;
  PERFORM 1 FROM usage_load l WHERE l.org_id = p_org FOR UPDATE;
  v_cut := v_today - make_interval(hours => 24 * v_minute_days);
  WITH gone AS (
    DELETE FROM usage_site_minutes m WHERE m.org_id = p_org AND m.minute < v_cut RETURNING m.*
  ), folded AS (
    INSERT INTO usage_site_days AS d (org_id, site_id, day, records, allowed, observed, blocked_validation, blocked_security, blocked_policy, blocked_restriction,
      unavailable, forwarded, origin_failed, response_held, deferred_forwards, decisions, dropped_events, dropped_samples,
      engine_cells, engine_sum_ns, total_cells, total_sum_ns, upstream_cells, upstream_sum_ns)
    SELECT g.org_id, g.site_id, (g.minute AT TIME ZONE 'UTC')::date, sum(g.records)::bigint, sum(g.allowed)::bigint, sum(g.observed)::bigint,
      sum(g.blocked_validation)::bigint, sum(g.blocked_security)::bigint, sum(g.blocked_policy)::bigint, sum(g.blocked_restriction)::bigint,
      sum(g.unavailable)::bigint, sum(g.forwarded)::bigint, sum(g.origin_failed)::bigint, sum(g.response_held)::bigint, sum(g.deferred_forwards)::bigint,
      sum(g.decisions)::bigint, sum(g.dropped_events)::bigint, sum(g.dropped_samples)::bigint,
      waf.usage_cells_sum(g.engine_cells), sum(g.engine_sum_ns), waf.usage_cells_sum(g.total_cells), sum(g.total_sum_ns),
      waf.usage_cells_sum(g.upstream_cells), sum(g.upstream_sum_ns)
    FROM gone g
    GROUP BY g.org_id, g.site_id, (g.minute AT TIME ZONE 'UTC')::date
    ON CONFLICT (org_id, site_id, day) DO UPDATE SET
      records = d.records + excluded.records, allowed = d.allowed + excluded.allowed, observed = d.observed + excluded.observed,
      blocked_validation = d.blocked_validation + excluded.blocked_validation, blocked_security = d.blocked_security + excluded.blocked_security,
      blocked_policy = d.blocked_policy + excluded.blocked_policy, blocked_restriction = d.blocked_restriction + excluded.blocked_restriction,
      unavailable = d.unavailable + excluded.unavailable, forwarded = d.forwarded + excluded.forwarded, origin_failed = d.origin_failed + excluded.origin_failed,
      response_held = d.response_held + excluded.response_held, deferred_forwards = d.deferred_forwards + excluded.deferred_forwards,
      decisions = d.decisions + excluded.decisions, dropped_events = d.dropped_events + excluded.dropped_events, dropped_samples = d.dropped_samples + excluded.dropped_samples,
      engine_cells = waf.usage_cells_add(d.engine_cells, excluded.engine_cells), engine_sum_ns = d.engine_sum_ns + excluded.engine_sum_ns,
      total_cells = waf.usage_cells_add(d.total_cells, excluded.total_cells), total_sum_ns = d.total_sum_ns + excluded.total_sum_ns,
      upstream_cells = waf.usage_cells_add(d.upstream_cells, excluded.upstream_cells), upstream_sum_ns = d.upstream_sum_ns + excluded.upstream_sum_ns
    RETURNING 1
  )
  SELECT (SELECT count(*) FROM gone), (SELECT count(*) FROM folded) INTO v_minutes, v_days;
  DELETE FROM usage_route_minutes r WHERE r.org_id = p_org AND r.minute < v_cut;
  DELETE FROM usage_minutes u WHERE u.org_id = p_org AND u.minute < v_cut;
  GET DIAGNOSTICS v_records = ROW_COUNT;
  DELETE FROM usage_site_days d WHERE d.org_id = p_org AND d.day < ((v_today - make_interval(hours => 24 * v_summary_days)) AT TIME ZONE 'UTC')::date;
  GET DIAGNOSTICS v_expired = ROW_COUNT;
  DELETE FROM usage_gaps g WHERE g.org_id = p_org AND (g.closed_at IS NOT NULL OR g.before_minute < v_cut);
  GET DIAGNOSTICS v_gaps = ROW_COUNT;
  DELETE FROM usage_streams s WHERE s.org_id = p_org AND s.last_minute < v_cut
    AND EXISTS (
      SELECT 1 FROM usage_streams n
      WHERE n.org_id = s.org_id AND n.agent_id = s.agent_id AND n.epoch <> s.epoch
        AND (n.last_seen > s.last_seen OR n.last_seen = s.last_seen AND (n.first_seen > s.first_seen OR n.first_seen = s.first_seen AND n.epoch COLLATE "C" > s.epoch COLLATE "C"))
    );
  GET DIAGNOSTICS v_streams = ROW_COUNT;
  IF v_gaps > 0 THEN
    UPDATE usage_streams s SET contiguous = coalesce(
      (SELECT min(g.from_seq) - 1 FROM usage_gaps g WHERE g.org_id = s.org_id AND g.agent_id = s.agent_id AND g.epoch = s.epoch AND g.closed_at IS NULL), s.max_seq)
    WHERE s.org_id = p_org;
  END IF;
  DELETE FROM usage_epoch_changes c WHERE c.org_id = p_org AND c.detected_at < v_cut;
  DELETE FROM usage_conflicts c WHERE c.org_id = p_org AND c.last_at < v_cut;
  UPDATE usage_load l SET minute_rows = (SELECT count(*) FROM usage_minutes u WHERE u.org_id = p_org) WHERE l.org_id = p_org;
  RETURN QUERY SELECT v_events, v_minutes, v_records, v_days, v_expired, v_gaps, v_streams;
END
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA waf FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA waf TO waf_app;

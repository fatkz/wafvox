CREATE TABLE waf.alert_state (
  org_id uuid PRIMARY KEY REFERENCES waf.organizations (id) ON DELETE CASCADE,
  seeded boolean NOT NULL DEFAULT false,
  last_slot bigint NOT NULL DEFAULT 0 CHECK (last_slot >= 0),
  evaluated_at timestamptz
);

CREATE TABLE waf.alert_rules (
  id text PRIMARY KEY CHECK (id ~ '^rul_[0-9A-HJKMNP-TV-Z]{26}$'),
  seq bigint GENERATED ALWAYS AS IDENTITY,
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('agent_silent', 'agent_certificate_expiring', 'traffic_surge', 'refusal_series', 'usage_gap', 'usage_conflict',
    'usage_storage_full', 'usage_epoch_change', 'events_dropped', 'spend_cap', 'task_backlog', 'restriction_stuck', 'refusal_disputed')),
  enabled boolean NOT NULL DEFAULT true,
  severity text NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
  thresholds jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(thresholds) = 'object' AND pg_column_size(thresholds) <= 2048),
  cooldown_seconds integer NOT NULL CHECK (cooldown_seconds BETWEEN 60 AND 604800),
  resolve_after integer NOT NULL CHECK (resolve_after BETWEEN 1 AND 100),
  channels text[] NOT NULL CHECK (cardinality(channels) BETWEEN 1 AND 3 AND channels <@ ARRAY['in_app', 'webhook', 'email']::text[]),
  is_default boolean NOT NULL DEFAULT false,
  revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  updated_by text NOT NULL DEFAULT '' CHECK (char_length(updated_by) <= 64),
  UNIQUE (seq),
  UNIQUE (org_id, id)
);

CREATE INDEX alert_rules_list ON waf.alert_rules (org_id, seq);

CREATE TABLE waf.alert_endpoints (
  id text PRIMARY KEY CHECK (id ~ '^whk_[0-9A-HJKMNP-TV-Z]{26}$'),
  seq bigint GENERATED ALWAYS AS IDENTITY,
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  target text NOT NULL CHECK (char_length(target) BETWEEN 3 AND 261 AND target = lower(target) AND target ~ '^[^/?#@[:space:]]+:[0-9]{1,5}$'),
  sealed_url bytea NOT NULL CHECK (octet_length(sealed_url) BETWEEN 28 AND 4096),
  url_digest bytea NOT NULL CHECK (octet_length(url_digest) = 32),
  enabled boolean NOT NULL DEFAULT true,
  sealed_secret bytea NOT NULL CHECK (octet_length(sealed_secret) BETWEEN 16 AND 512),
  secret_version integer NOT NULL DEFAULT 1 CHECK (secret_version >= 1),
  consecutive_failures integer NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
  last_status_class text NOT NULL DEFAULT '' CHECK (last_status_class IN ('', '2xx', '3xx', '4xx', '5xx')),
  last_delivery_at timestamptz,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  updated_by text NOT NULL DEFAULT '' CHECK (char_length(updated_by) <= 64),
  UNIQUE (seq),
  UNIQUE (org_id, id)
);

CREATE INDEX alert_endpoints_list ON waf.alert_endpoints (org_id, seq);
CREATE UNIQUE INDEX alert_endpoints_address ON waf.alert_endpoints (org_id, url_digest);

CREATE TABLE waf.alerts (
  id text PRIMARY KEY CHECK (id ~ '^alt_[0-9A-HJKMNP-TV-Z]{26}$'),
  seq bigint GENERATED ALWAYS AS IDENTITY,
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  rule_id text NOT NULL,
  kind text NOT NULL CHECK (char_length(kind) BETWEEN 1 AND 40),
  severity text NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
  finding_key text NOT NULL CHECK (char_length(finding_key) BETWEEN 1 AND 160),
  site_id uuid,
  agent_id uuid,
  state text NOT NULL DEFAULT 'firing' CHECK (state IN ('firing', 'resolved')),
  resolution text NOT NULL DEFAULT '' CHECK (resolution IN ('', 'recovered', 'rule_disabled')),
  numbers jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(numbers) = 'object' AND pg_column_size(numbers) <= 4096),
  codes jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(codes) = 'object' AND pg_column_size(codes) <= 4096),
  occurrences bigint NOT NULL DEFAULT 1 CHECK (occurrences >= 1),
  misses integer NOT NULL DEFAULT 0 CHECK (misses >= 0),
  notices integer NOT NULL DEFAULT 0 CHECK (notices >= 0),
  first_seen timestamptz NOT NULL,
  last_seen timestamptz NOT NULL,
  opened_at timestamptz NOT NULL,
  resolved_at timestamptz,
  notified_at timestamptz,
  muted_until timestamptz,
  mute_reason text NOT NULL DEFAULT '' CHECK (char_length(mute_reason) <= 250),
  muted_by text NOT NULL DEFAULT '' CHECK (char_length(muted_by) <= 64),
  UNIQUE (seq),
  UNIQUE (org_id, id),
  CHECK ((state = 'resolved') = (resolved_at IS NOT NULL)),
  FOREIGN KEY (org_id, rule_id) REFERENCES waf.alert_rules (org_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX alerts_firing ON waf.alerts (org_id, rule_id, finding_key) WHERE state = 'firing';
CREATE INDEX alerts_list ON waf.alerts (org_id, seq DESC);
CREATE INDEX alerts_resolved ON waf.alerts (resolved_at) WHERE state = 'resolved';

CREATE TABLE waf.alert_deliveries (
  id text PRIMARY KEY CHECK (id ~ '^dlv_[0-9A-HJKMNP-TV-Z]{26}$'),
  seq bigint GENERATED ALWAYS AS IDENTITY,
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  alert_id text,
  rule_id text NOT NULL DEFAULT '' CHECK (char_length(rule_id) <= 30),
  endpoint_id text,
  channel text NOT NULL CHECK (channel IN ('webhook', 'email')),
  event text NOT NULL CHECK (event IN ('firing', 'resolved', 'test')),
  sequence integer NOT NULL DEFAULT 0 CHECK (sequence >= 0),
  body bytea CHECK (body IS NULL OR octet_length(body) <= 16384),
  state text NOT NULL CHECK (state IN ('queued', 'sending', 'delivered', 'failed', 'dropped', 'expired')),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  status_class text NOT NULL DEFAULT '' CHECK (status_class IN ('', '2xx', '3xx', '4xx', '5xx')),
  error_class text NOT NULL DEFAULT '' CHECK (char_length(error_class) <= 40),
  duration_ms bigint NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
  recipients integer NOT NULL DEFAULT 0 CHECK (recipients >= 0),
  created_at timestamptz NOT NULL,
  next_attempt_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  lease_until timestamptz,
  finished_at timestamptz,
  UNIQUE (seq),
  CHECK ((channel = 'webhook') = (endpoint_id IS NOT NULL)),
  CHECK ((event = 'test') = (alert_id IS NULL)),
  FOREIGN KEY (org_id, alert_id) REFERENCES waf.alerts (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, endpoint_id) REFERENCES waf.alert_endpoints (org_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX alert_deliveries_once ON waf.alert_deliveries (org_id, alert_id, sequence, channel, coalesce(endpoint_id, '')) WHERE alert_id IS NOT NULL;
CREATE INDEX alert_deliveries_due ON waf.alert_deliveries (next_attempt_at, seq) WHERE state IN ('queued', 'sending');
CREATE INDEX alert_deliveries_target ON waf.alert_deliveries (org_id, endpoint_id) WHERE state IN ('queued', 'sending');
CREATE INDEX alert_deliveries_list ON waf.alert_deliveries (org_id, seq DESC);
CREATE INDEX alert_deliveries_mail ON waf.alert_deliveries (org_id, created_at) WHERE channel = 'email';
CREATE INDEX alert_deliveries_finished ON waf.alert_deliveries (finished_at) WHERE state NOT IN ('queued', 'sending');

ALTER TABLE waf.alert_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.alert_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.alert_endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.alert_deliveries ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant ON waf.alert_state TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.alert_rules TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.alert_endpoints TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.alerts TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.alert_deliveries TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());

GRANT SELECT, INSERT, UPDATE, DELETE ON waf.alert_state, waf.alert_rules, waf.alert_endpoints, waf.alerts, waf.alert_deliveries TO waf_app;

CREATE FUNCTION waf.alert_organizations(p_every boolean) RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT o.id FROM organizations o
  WHERE o.status <> 'deleted' AND waf.current_org() IS NULL AND waf.current_account() IS NULL
    AND (
      p_every
      OR EXISTS (SELECT 1 FROM sites s WHERE s.org_id = o.id)
      OR EXISTS (SELECT 1 FROM alerts a WHERE a.org_id = o.id AND a.state = 'firing')
      OR EXISTS (SELECT 1 FROM ai_settings c WHERE c.org_id = o.id AND c.monthly_cap_nano > 0)
    )
  ORDER BY o.id
$$;

CREATE FUNCTION waf.alert_claim(p_now timestamptz, p_lease interval, p_per_org integer, p_per_org_target integer, p_per_target integer, p_max_attempts integer)
RETURNS TABLE (org_id uuid, id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_seq bigint;
BEGIN
  IF waf.current_org() IS NOT NULL OR waf.current_account() IS NOT NULL THEN
    RETURN;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('waf.alert_claim', 0));
  UPDATE alert_deliveries d
  SET state = 'expired', error_class = 'deadline', finished_at = p_now, lease_until = NULL, body = NULL
  WHERE d.state = 'queued' AND d.expires_at <= p_now;
  UPDATE alert_deliveries d
  SET state = 'failed', error_class = 'lease_lost', finished_at = p_now, lease_until = NULL, body = NULL
  WHERE d.state = 'sending' AND d.lease_until <= p_now AND (d.attempts >= p_max_attempts OR d.expires_at <= p_now OR d.event = 'test');
  WITH flying AS MATERIALIZED (
    SELECT f.org_id AS org, fe.target
    FROM alert_deliveries f
    JOIN alert_endpoints fe ON fe.org_id = f.org_id AND fe.id = f.endpoint_id
    WHERE f.state = 'sending' AND f.lease_until > p_now AND f.lease_until <= p_now + interval '1 hour'
  ), busy AS MATERIALIZED (
    SELECT x.org, count(*) AS held FROM flying x GROUP BY x.org
  )
  SELECT c.seq INTO v_seq
  FROM alert_deliveries c
  JOIN organizations o ON o.id = c.org_id AND o.status <> 'deleted'
  JOIN alert_endpoints e ON e.org_id = c.org_id AND e.id = c.endpoint_id
  LEFT JOIN busy b ON b.org = c.org_id
  WHERE c.channel = 'webhook'
    AND (c.state = 'queued' AND c.next_attempt_at <= p_now OR c.state = 'sending' AND c.lease_until <= p_now)
    AND coalesce(b.held, 0) < p_per_org
    AND (SELECT count(*) FROM flying x WHERE x.org = c.org_id AND x.target = e.target) < p_per_org_target
    AND (SELECT count(*) FROM flying x WHERE x.target = e.target) < p_per_target
  ORDER BY coalesce(b.held, 0), c.next_attempt_at, c.seq
  LIMIT 1;
  IF v_seq IS NULL THEN
    RETURN;
  END IF;
  RETURN QUERY
  UPDATE alert_deliveries d
  SET state = 'sending', attempts = d.attempts + 1, lease_until = p_now + p_lease
  WHERE d.seq = v_seq
  RETURNING d.org_id, d.id;
END
$$;

CREATE FUNCTION waf.alert_cleanup(p_now timestamptz, p_keep interval) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_alerts bigint;
  v_deliveries bigint;
BEGIN
  IF waf.current_org() IS NOT NULL OR waf.current_account() IS NOT NULL THEN
    RETURN 0;
  END IF;
  DELETE FROM alerts a WHERE a.state = 'resolved' AND a.resolved_at < p_now - p_keep;
  GET DIAGNOSTICS v_alerts = ROW_COUNT;
  DELETE FROM alert_deliveries d WHERE d.state NOT IN ('queued', 'sending') AND d.finished_at < p_now - p_keep;
  GET DIAGNOSTICS v_deliveries = ROW_COUNT;
  RETURN v_alerts + v_deliveries;
END
$$;

CREATE FUNCTION waf.alert_purge_deleted() RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_rows bigint;
  v_total bigint := 0;
BEGIN
  IF waf.current_org() IS NOT NULL OR waf.current_account() IS NOT NULL THEN
    RETURN 0;
  END IF;
  DELETE FROM alert_deliveries d USING organizations o WHERE o.id = d.org_id AND o.status = 'deleted';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_total := v_total + v_rows;
  DELETE FROM alerts a USING organizations o WHERE o.id = a.org_id AND o.status = 'deleted';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_total := v_total + v_rows;
  DELETE FROM alert_endpoints e USING organizations o WHERE o.id = e.org_id AND o.status = 'deleted';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_total := v_total + v_rows;
  DELETE FROM alert_rules r USING organizations o WHERE o.id = r.org_id AND o.status = 'deleted';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_total := v_total + v_rows;
  DELETE FROM alert_state s USING organizations o WHERE o.id = s.org_id AND o.status = 'deleted';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  RETURN v_total + v_rows;
END
$$;

CREATE TABLE waf.event_disputes (
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  event_id bigint NOT NULL,
  site_id uuid NOT NULL,
  route_id text NOT NULL CHECK (char_length(route_id) BETWEEN 1 AND 100),
  reason_code text NOT NULL CHECK (char_length(reason_code) BETWEEN 1 AND 64),
  field text NOT NULL DEFAULT '' CHECK (char_length(field) <= 200),
  note text NOT NULL DEFAULT '' CHECK (char_length(note) <= 500),
  disputed_by uuid NOT NULL REFERENCES waf.users (id),
  disputed_at timestamptz NOT NULL,
  PRIMARY KEY (org_id, event_id),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX event_disputes_recent ON waf.event_disputes (org_id, disputed_at DESC);

ALTER TABLE waf.event_disputes ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON waf.event_disputes TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
GRANT SELECT, INSERT, DELETE ON waf.event_disputes TO waf_app;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA waf FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA waf TO waf_app;

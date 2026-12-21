CREATE TABLE waf.ai_settings (
  org_id uuid PRIMARY KEY REFERENCES waf.organizations (id) ON DELETE CASCADE,
  provider text NOT NULL DEFAULT 'local' CHECK (provider IN ('local', 'celeris')),
  external_calls boolean NOT NULL DEFAULT false,
  privacy_confirmed boolean NOT NULL DEFAULT false,
  privacy_confirmed_by uuid REFERENCES waf.users (id),
  privacy_confirmed_at timestamptz,
  draft_assist boolean NOT NULL DEFAULT false,
  traffic_review boolean NOT NULL DEFAULT false,
  monthly_cap_nano bigint NOT NULL DEFAULT 0 CHECK (monthly_cap_nano BETWEEN 0 AND 1000000000000000),
  sampling jsonb NOT NULL DEFAULT '{"enabled":false,"random_per_million":0,"uncertain_per_million":0,"per_minute":0,"queue":0}'::jsonb,
  limits jsonb NOT NULL,
  revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
  updated_by uuid REFERENCES waf.users (id),
  updated_at timestamptz,
  CHECK (privacy_confirmed = (privacy_confirmed_at IS NOT NULL)),
  CHECK (privacy_confirmed = (privacy_confirmed_by IS NOT NULL))
);

CREATE TABLE waf.ai_health (
  org_id uuid PRIMARY KEY REFERENCES waf.organizations (id) ON DELETE CASCADE,
  state text NOT NULL DEFAULT '' CHECK (state IN ('', 'unauthorized', 'payment_required', 'rate_limited', 'unavailable')),
  halted boolean NOT NULL DEFAULT false,
  key_id text NOT NULL DEFAULT '' CHECK (char_length(key_id) <= 64),
  paused_until timestamptz,
  last_error_class text NOT NULL DEFAULT '' CHECK (char_length(last_error_class) <= 40),
  last_error_at timestamptz
);

CREATE TABLE waf.ai_samples (
  org_id uuid NOT NULL,
  id text NOT NULL CHECK (id ~ '^smp_[0-9A-HJKMNP-TV-Z]{26}$'),
  seq bigint GENERATED ALWAYS AS IDENTITY,
  site_id uuid NOT NULL,
  agent_id uuid NOT NULL,
  received_at timestamptz NOT NULL,
  sample jsonb NOT NULL CHECK (pg_column_size(sample) <= 32768),
  sample_trigger text NOT NULL CHECK (sample_trigger IN ('uncertain', 'random')),
  route_id text NOT NULL CHECK (char_length(route_id) BETWEEN 1 AND 64),
  field_location text NOT NULL CHECK (field_location IN ('query', 'path', 'body')),
  field_name text NOT NULL CHECK (char_length(field_name) BETWEEN 1 AND 64),
  state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'reviewing', 'reviewed', 'failed', 'expired', 'skipped_budget', 'skipped_provider')),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  lease_until timestamptz,
  scores jsonb,
  provider text NOT NULL DEFAULT '' CHECK (char_length(provider) <= 40),
  model text NOT NULL DEFAULT '' CHECK (char_length(model) <= 100),
  input_tokens bigint NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
  cached_input_tokens bigint NOT NULL DEFAULT 0 CHECK (cached_input_tokens >= 0),
  output_tokens bigint NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
  cost_nano bigint NOT NULL DEFAULT 0 CHECK (cost_nano >= 0),
  latency_ms bigint NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
  error_class text NOT NULL DEFAULT '' CHECK (char_length(error_class) <= 40),
  finished_at timestamptz,
  PRIMARY KEY (org_id, id),
  UNIQUE (seq),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX ai_samples_queue ON waf.ai_samples (received_at, seq) WHERE state IN ('queued', 'reviewing');
CREATE INDEX ai_samples_depth ON waf.ai_samples (org_id) WHERE state IN ('queued', 'reviewing');
CREATE INDEX ai_samples_list ON waf.ai_samples (org_id, seq DESC);
CREATE INDEX ai_samples_minute ON waf.ai_samples (org_id, received_at);
CREATE INDEX ai_samples_group ON waf.ai_samples (org_id, site_id, route_id, field_name, finished_at DESC) WHERE state = 'reviewed';

CREATE TABLE waf.ai_budget (
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  month text NOT NULL CHECK (month ~ '^[0-9]{4}-[0-9]{2}$'),
  spent_nano bigint NOT NULL DEFAULT 0 CHECK (spent_nano >= 0),
  unreconciled_nano bigint NOT NULL DEFAULT 0 CHECK (unreconciled_nano >= 0),
  PRIMARY KEY (org_id, month)
);

CREATE TABLE waf.ai_reservations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  month text NOT NULL,
  amount_nano bigint NOT NULL CHECK (amount_nano > 0),
  expires_at timestamptz NOT NULL,
  expired boolean NOT NULL DEFAULT false,
  FOREIGN KEY (org_id, month) REFERENCES waf.ai_budget (org_id, month) ON DELETE CASCADE
);

CREATE INDEX ai_reservations_month ON waf.ai_reservations (org_id, month);

CREATE TABLE waf.ai_recommendations (
  id text PRIMARY KEY CHECK (id ~ '^rec_[0-9A-HJKMNP-TV-Z]{26}$'),
  seq bigint GENERATED ALWAYS AS IDENTITY,
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  route_id text NOT NULL CHECK (char_length(route_id) BETWEEN 1 AND 64),
  field_location text NOT NULL CHECK (field_location IN ('query', 'path', 'body')),
  field_name text NOT NULL CHECK (char_length(field_name) BETWEEN 1 AND 64),
  kind text NOT NULL CHECK (kind IN ('rule_may_be_too_strict', 'field_accepts_contradicting_values')),
  provider text NOT NULL CHECK (char_length(provider) BETWEEN 1 AND 40),
  model text NOT NULL CHECK (char_length(model) BETWEEN 1 AND 100),
  model_version text NOT NULL DEFAULT '' CHECK (char_length(model_version) <= 40),
  method text NOT NULL CHECK (method IN ('GET', 'POST', 'PUT', 'PATCH', 'DELETE')),
  route text NOT NULL CHECK (char_length(route) BETWEEN 1 AND 256),
  evaluation jsonb NOT NULL,
  examples jsonb NOT NULL DEFAULT '[]'::jsonb,
  proposal jsonb,
  no_proposal_reason text NOT NULL DEFAULT '' CHECK (char_length(no_proposal_reason) <= 60),
  state text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'dismissed', 'approved')),
  feedback jsonb,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  decided_by text NOT NULL DEFAULT '' CHECK (char_length(decided_by) <= 64),
  decided_at timestamptz,
  decision_note text NOT NULL DEFAULT '' CHECK (char_length(decision_note) <= 250),
  draft_revision bigint NOT NULL DEFAULT 0,
  UNIQUE (seq),
  CHECK ((state = 'open') = (decided_at IS NULL)),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX ai_recommendations_open ON waf.ai_recommendations (org_id, site_id, route_id, field_location, field_name, kind, provider, model) WHERE state = 'open';
CREATE INDEX ai_recommendations_list ON waf.ai_recommendations (org_id, seq DESC);

ALTER TABLE waf.ai_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.ai_health ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.ai_samples ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.ai_budget ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.ai_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.ai_recommendations ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant ON waf.ai_settings TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.ai_health TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.ai_samples TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.ai_budget TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.ai_reservations TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.ai_recommendations TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());

GRANT SELECT, INSERT, UPDATE ON waf.ai_settings, waf.ai_health, waf.ai_samples, waf.ai_budget, waf.ai_recommendations TO waf_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON waf.ai_reservations TO waf_app;

CREATE FUNCTION waf.ai_claim(p_now timestamptz, p_lease interval)
RETURNS TABLE (org_id uuid, id text)
LANGUAGE sql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  UPDATE ai_samples s
  SET state = 'reviewing', attempts = s.attempts + 1, lease_until = p_now + p_lease
  WHERE s.seq = (
    SELECT c.seq FROM ai_samples c
    WHERE c.state IN ('queued', 'reviewing') AND (c.state = 'queued' OR c.lease_until <= p_now)
      AND c.received_at <= p_now
      AND NOT EXISTS (SELECT 1 FROM ai_health h WHERE h.org_id = c.org_id AND h.paused_until > p_now)
    ORDER BY c.received_at, c.seq
    LIMIT 1
    FOR UPDATE OF c SKIP LOCKED
  )
  RETURNING s.org_id, s.id
$$;

CREATE FUNCTION waf.ai_cleanup(p_now timestamptz, p_keep interval) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_removed bigint;
BEGIN
  DELETE FROM ai_reservations r WHERE r.expired AND r.expires_at < p_now - p_keep;
  DELETE FROM ai_samples s WHERE s.state NOT IN ('queued', 'reviewing') AND s.finished_at < p_now - p_keep;
  GET DIAGNOSTICS v_removed = ROW_COUNT;
  RETURN v_removed;
END
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA waf FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA waf TO waf_app;

ALTER TABLE waf.sites ADD COLUMN listener_port integer NOT NULL DEFAULT 443 CHECK (listener_port = 443 OR listener_port BETWEEN 1024 AND 65535);

CREATE TABLE waf.site_connection (
  site_id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  probe_path text NOT NULL DEFAULT '' CHECK (char_length(probe_path) <= 512),
  probe_content_type text NOT NULL DEFAULT 'application/json' CHECK (char_length(probe_content_type) BETWEEN 1 AND 100),
  probe_body text NOT NULL DEFAULT '' CHECK (octet_length(probe_body) <= 4096),
  counter_url text NOT NULL DEFAULT '' CHECK (char_length(counter_url) <= 2048),
  declared text[] NOT NULL DEFAULT '{}' CHECK (declared <@ ARRAY['edge_cache', 'static_files', 'cdn', 'proxy_refusals']::text[]),
  updated_by text NOT NULL DEFAULT '' CHECK (char_length(updated_by) <= 64),
  updated_at timestamptz NOT NULL,
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE TABLE waf.connection_tests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  command_id uuid NOT NULL,
  state text NOT NULL DEFAULT 'running' CHECK (state IN ('running', 'passed', 'failed')),
  failure_code text NOT NULL DEFAULT '' CHECK (char_length(failure_code) <= 100),
  request jsonb NOT NULL,
  result jsonb,
  created_by text NOT NULL DEFAULT '' CHECK (char_length(created_by) <= 64),
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  finished_at timestamptz,
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX connection_tests_site ON waf.connection_tests (org_id, site_id, created_at DESC);

CREATE TABLE waf.connection_probes (
  token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  test_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('allow', 'refuse')),
  arrived_at timestamptz,
  agent_id uuid,
  arrival jsonb,
  UNIQUE (test_id, kind),
  FOREIGN KEY (org_id, test_id) REFERENCES waf.connection_tests (org_id, id) ON DELETE CASCADE
);

CREATE TABLE waf.entry_traffic_hours (
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  hour timestamptz NOT NULL CHECK (date_bin('1 hour', hour, timestamptz '1970-01-01 00:00:00+00') = hour),
  agent_id uuid NOT NULL,
  entry text NOT NULL CHECK (entry IN ('inline', 'nginx', 'apache', 'adapter', 'proxy')),
  requests bigint NOT NULL DEFAULT 0 CHECK (requests >= 0),
  PRIMARY KEY (org_id, site_id, hour, agent_id, entry),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, agent_id) REFERENCES waf.agents (org_id, id) ON DELETE CASCADE
);

CREATE TABLE waf.entry_traffic_cursors (
  agent_id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  epoch text NOT NULL CHECK (char_length(epoch) BETWEEN 1 AND 64),
  counts jsonb NOT NULL,
  updated_at timestamptz NOT NULL,
  FOREIGN KEY (org_id, agent_id) REFERENCES waf.agents (org_id, id) ON DELETE CASCADE
);

ALTER TABLE waf.site_connection ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.connection_tests ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.connection_probes ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.entry_traffic_hours ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.entry_traffic_cursors ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant ON waf.site_connection TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.connection_tests TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.connection_probes TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.entry_traffic_hours TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.entry_traffic_cursors TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());

GRANT SELECT, INSERT, UPDATE ON waf.site_connection, waf.connection_tests, waf.connection_probes, waf.entry_traffic_cursors TO waf_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON waf.entry_traffic_hours TO waf_app;

CREATE FUNCTION waf.site_connectors_ready(p_site uuid) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT NOT EXISTS (
    SELECT 1 FROM waf.connectors c
    WHERE c.site_id = p_site AND c.state IN ('draft', 'active')
      AND NOT coalesce((
        SELECT coalesce((v.report ->> 'reachable')::boolean, false)
          AND coalesce((v.report ->> 'authorized')::boolean, false)
          AND coalesce((v.report ->> 'scope_ok')::boolean, false)
          AND CASE WHEN jsonb_typeof(v.report -> 'missing') = 'array' THEN jsonb_array_length(v.report -> 'missing') = 0 ELSE true END
        FROM waf.connector_versions v
        WHERE v.connector_id = c.id AND v.tested_at IS NOT NULL
        ORDER BY v.tested_at DESC, v.version DESC
        LIMIT 1), false)
  )
$$;

CREATE FUNCTION waf.site_enforcement_ready(p_site uuid, p_connection boolean) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT p_connection AND waf.site_connectors_ready(p_site)
$$;

GRANT EXECUTE ON FUNCTION waf.site_connectors_ready(uuid), waf.site_enforcement_ready(uuid, boolean) TO waf_app;

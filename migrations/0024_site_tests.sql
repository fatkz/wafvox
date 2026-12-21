CREATE TABLE waf.site_tests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  command_id uuid NOT NULL,
  state text NOT NULL DEFAULT 'running' CHECK (state IN ('running', 'finished', 'incomplete', 'failed')),
  failure_code text NOT NULL DEFAULT '' CHECK (char_length(failure_code) <= 100),
  list_version text NOT NULL CHECK (char_length(list_version) BETWEEN 1 AND 40),
  policy_label text NOT NULL DEFAULT '' CHECK (char_length(policy_label) <= 40),
  items jsonb NOT NULL CHECK (jsonb_typeof(items) = 'array' AND pg_column_size(items) <= 1048576),
  result jsonb CHECK (result IS NULL OR pg_column_size(result) <= 1048576),
  created_by text NOT NULL DEFAULT '' CHECK (char_length(created_by) <= 64),
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  finished_at timestamptz,
  UNIQUE (org_id, id),
  CHECK ((state = 'running') = (finished_at IS NULL)),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX site_tests_site ON waf.site_tests (org_id, site_id, created_at DESC);
CREATE UNIQUE INDEX site_tests_running ON waf.site_tests (site_id) WHERE state = 'running';

ALTER TABLE waf.site_tests ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant ON waf.site_tests TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());

GRANT SELECT, INSERT, UPDATE, DELETE ON waf.site_tests TO waf_app;

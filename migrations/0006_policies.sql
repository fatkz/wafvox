CREATE TABLE waf.policy_drafts (
  site_id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  routes jsonb NOT NULL DEFAULT '[]'::jsonb,
  paranoia integer NOT NULL DEFAULT 1 CHECK (paranoia BETWEEN 1 AND 4),
  anomaly_threshold integer NOT NULL DEFAULT 5 CHECK (anomaly_threshold BETWEEN 1 AND 100),
  revision bigint NOT NULL DEFAULT 1,
  updated_by uuid NOT NULL REFERENCES waf.users (id),
  updated_at timestamptz NOT NULL,
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE TABLE waf.policy_tests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
  request jsonb NOT NULL,
  expect_action text NOT NULL CHECK (expect_action IN ('allow', 'block')),
  expect_reason text NOT NULL DEFAULT '' CHECK (char_length(expect_reason) <= 100),
  created_by uuid NOT NULL REFERENCES waf.users (id),
  created_at timestamptz NOT NULL,
  UNIQUE (site_id, name),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE TABLE waf.policy_versions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  serial bigint NOT NULL CHECK (serial >= 1),
  label text NOT NULL CHECK (label ~ '^rev-[0-9]{1,12}$'),
  bundle jsonb NOT NULL,
  envelope bytea NOT NULL,
  checksum text NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
  state text NOT NULL CHECK (state IN ('built', 'tested', 'observing', 'approved', 'canary', 'active', 'superseded', 'failed')),
  source text NOT NULL CHECK (source IN ('draft', 'rollback')),
  rollback_of uuid REFERENCES waf.policy_versions (id),
  note text NOT NULL DEFAULT '' CHECK (char_length(note) <= 250),
  test_summary jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_by uuid NOT NULL REFERENCES waf.users (id),
  created_at timestamptz NOT NULL,
  tested_at timestamptz,
  approved_by uuid REFERENCES waf.users (id),
  approved_at timestamptz,
  activated_at timestamptz,
  UNIQUE (site_id, serial),
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX policy_versions_site ON waf.policy_versions (org_id, site_id, serial DESC);

CREATE TABLE waf.policy_rollout (
  site_id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  active_version uuid,
  canary_version uuid,
  shadow_version uuid,
  updated_at timestamptz NOT NULL,
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, active_version) REFERENCES waf.policy_versions (org_id, id),
  FOREIGN KEY (org_id, canary_version) REFERENCES waf.policy_versions (org_id, id),
  FOREIGN KEY (org_id, shadow_version) REFERENCES waf.policy_versions (org_id, id)
);

CREATE TABLE waf.policy_canary_agents (
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  agent_id uuid NOT NULL,
  PRIMARY KEY (site_id, agent_id),
  FOREIGN KEY (org_id, agent_id) REFERENCES waf.agents (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

ALTER TABLE waf.agents ADD COLUMN policy_serial bigint NOT NULL DEFAULT 0;
ALTER TABLE waf.agents ADD COLUMN policy_error text NOT NULL DEFAULT '' CHECK (char_length(policy_error) <= 200);

ALTER TABLE waf.policy_drafts ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.policy_tests ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.policy_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.policy_rollout ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.policy_canary_agents ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant ON waf.policy_drafts TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.policy_tests TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.policy_versions TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.policy_rollout TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.policy_canary_agents TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());

GRANT SELECT, INSERT, UPDATE, DELETE ON waf.policy_drafts, waf.policy_tests, waf.policy_rollout, waf.policy_canary_agents TO waf_app;
GRANT SELECT, INSERT, UPDATE ON waf.policy_versions TO waf_app;

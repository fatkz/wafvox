CREATE TABLE waf.connectors (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  slug text NOT NULL CHECK (slug ~ '^[a-z][a-z0-9_-]{2,63}$'),
  provider text NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_]{2,40}$'),
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
  region text NOT NULL DEFAULT '' CHECK (char_length(region) <= 64),
  agent_group text NOT NULL DEFAULT '' CHECK (char_length(agent_group) <= 64),
  latest_version integer NOT NULL DEFAULT 1 CHECK (latest_version >= 1),
  active_version integer CHECK (active_version >= 1),
  state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'active', 'disabled', 'deleted')),
  health text NOT NULL DEFAULT 'unknown' CHECK (health IN ('unknown', 'ok', 'degraded', 'failing')),
  last_test_at timestamptz,
  created_by uuid NOT NULL REFERENCES waf.users (id),
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  UNIQUE (site_id, slug),
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE TABLE waf.connector_versions (
  connector_id uuid NOT NULL,
  org_id uuid NOT NULL,
  version integer NOT NULL CHECK (version >= 1),
  mode text NOT NULL CHECK (mode IN ('dry_run', 'live')),
  scope jsonb NOT NULL,
  settings jsonb NOT NULL,
  template jsonb,
  automation jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'tested', 'active', 'superseded', 'failed')),
  report jsonb,
  tested_at timestamptz,
  tested_by uuid REFERENCES waf.users (id),
  created_by uuid NOT NULL REFERENCES waf.users (id),
  created_at timestamptz NOT NULL,
  PRIMARY KEY (connector_id, version),
  FOREIGN KEY (org_id, connector_id) REFERENCES waf.connectors (org_id, id) ON DELETE CASCADE
);

CREATE TABLE waf.agent_commands (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind ~ '^[a-z]+(\.[a-z_]+)+$'),
  payload jsonb NOT NULL,
  state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'delivered', 'done', 'failed', 'expired')),
  agent_id uuid,
  result jsonb,
  error_code text NOT NULL DEFAULT '' CHECK (char_length(error_code) <= 100),
  created_by uuid REFERENCES waf.users (id),
  created_at timestamptz NOT NULL,
  delivered_at timestamptz,
  finished_at timestamptz,
  expires_at timestamptz NOT NULL,
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX agent_commands_queue ON waf.agent_commands (site_id, created_at) WHERE state = 'queued';

CREATE TABLE waf.restriction_previews (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  actor_id uuid NOT NULL REFERENCES waf.users (id),
  digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
  request jsonb NOT NULL,
  result jsonb NOT NULL,
  approval_hash text NOT NULL CHECK (approval_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE TABLE waf.managed_restrictions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  preview_id uuid NOT NULL UNIQUE REFERENCES waf.restriction_previews (id),
  address inet NOT NULL,
  scope jsonb NOT NULL,
  route_id text NOT NULL CHECK (char_length(route_id) BETWEEN 1 AND 100),
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 5 AND 250),
  state text NOT NULL CHECK (state IN ('requested', 'active', 'partial', 'revoking', 'revoked', 'expired', 'failed')),
  local_id text NOT NULL DEFAULT '' CHECK (char_length(local_id) <= 80),
  actions jsonb NOT NULL DEFAULT '[]'::jsonb,
  expires_at timestamptz NOT NULL,
  created_by uuid NOT NULL REFERENCES waf.users (id),
  approved_by uuid NOT NULL REFERENCES waf.users (id),
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  revoke_reason text NOT NULL DEFAULT '' CHECK (char_length(revoke_reason) <= 250),
  revoked_by uuid REFERENCES waf.users (id),
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX managed_restrictions_site ON waf.managed_restrictions (org_id, site_id, created_at DESC);

ALTER TABLE waf.connectors ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.connector_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.agent_commands ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.restriction_previews ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.managed_restrictions ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant ON waf.connectors TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.connector_versions TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.agent_commands TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.restriction_previews TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.managed_restrictions TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());

GRANT SELECT, INSERT, UPDATE ON waf.connectors, waf.connector_versions, waf.agent_commands, waf.restriction_previews, waf.managed_restrictions TO waf_app;

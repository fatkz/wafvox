CREATE FUNCTION waf.current_org() RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT nullif(current_setting('waf.org_id', true), '')::uuid
$$;

CREATE FUNCTION waf.current_account() RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT nullif(current_setting('waf.user_id', true), '')::uuid
$$;

CREATE TABLE waf.organizations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  slug text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$'),
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
  created_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz
);

CREATE TABLE waf.users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email text NOT NULL UNIQUE CHECK (email = lower(email) AND char_length(email) BETWEEN 3 AND 254),
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
  password_hash text NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disabled', 'deleted')),
  email_verified_at timestamptz,
  mfa_secret bytea,
  mfa_enabled_at timestamptz,
  mfa_last_step bigint NOT NULL DEFAULT 0,
  password_changed_at timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz
);

CREATE TABLE waf.recovery_codes (
  user_id uuid NOT NULL REFERENCES waf.users (id) ON DELETE CASCADE,
  code_hash bytea NOT NULL,
  used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE waf.memberships (
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES waf.users (id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('owner', 'admin', 'security_analyst', 'developer', 'publisher', 'billing', 'read_only')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, user_id)
);

CREATE INDEX memberships_user ON waf.memberships (user_id);

CREATE TABLE waf.invitations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  email text NOT NULL CHECK (email = lower(email)),
  role text NOT NULL CHECK (role IN ('owner', 'admin', 'security_analyst', 'developer', 'publisher', 'billing', 'read_only')),
  token_hash bytea NOT NULL UNIQUE,
  invited_by uuid NOT NULL REFERENCES waf.users (id),
  expires_at timestamptz NOT NULL,
  accepted_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX invitations_org ON waf.invitations (org_id, created_at DESC);

CREATE TABLE waf.sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES waf.users (id) ON DELETE CASCADE,
  token_hash bytea NOT NULL UNIQUE,
  csrf_hash bytea NOT NULL,
  pending_mfa boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  idle_expires_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  reauth_at timestamptz,
  mfa_at timestamptz,
  revoked_at timestamptz,
  ip inet,
  user_agent text NOT NULL DEFAULT '' CHECK (char_length(user_agent) <= 300)
);

CREATE INDEX sessions_user ON waf.sessions (user_id, created_at DESC);

CREATE TABLE waf.email_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES waf.users (id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('verify', 'reset')),
  token_hash bytea NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE waf.mailbox (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  recipient text NOT NULL,
  kind text NOT NULL,
  subject text NOT NULL,
  body text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE waf.auth_attempts (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  bucket text NOT NULL,
  at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX auth_attempts_bucket ON waf.auth_attempts (bucket, at DESC);

CREATE TABLE waf.platform_staff (
  user_id uuid PRIMARY KEY REFERENCES waf.users (id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('operator', 'billing', 'support')),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE waf.projects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  UNIQUE (org_id, name)
);

CREATE TABLE waf.environments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  project_id uuid NOT NULL,
  name text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,38}$'),
  kind text NOT NULL CHECK (kind IN ('production', 'staging', 'test')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  UNIQUE (project_id, name),
  FOREIGN KEY (org_id, project_id) REFERENCES waf.projects (org_id, id) ON DELETE CASCADE
);

CREATE TABLE waf.sites (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  environment_id uuid NOT NULL,
  name text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,38}$'),
  hostname text NOT NULL CHECK (hostname = lower(hostname) AND char_length(hostname) BETWEEN 1 AND 253),
  profile text NOT NULL CHECK (profile IN ('inline', 'nginx', 'apache', 'adapter')),
  origin_url text NOT NULL CHECK (char_length(origin_url) BETWEEN 8 AND 2048),
  origin_server_name text NOT NULL DEFAULT '',
  ownership_token text NOT NULL,
  verification_method text NOT NULL DEFAULT 'none' CHECK (verification_method IN ('none', 'dns_txt', 'http_file', 'local_demo')),
  verified_at timestamptz,
  enforcement_ready boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  UNIQUE (environment_id, hostname),
  UNIQUE (environment_id, name),
  FOREIGN KEY (org_id, environment_id) REFERENCES waf.environments (org_id, id) ON DELETE CASCADE
);

CREATE TABLE waf.agents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  version text NOT NULL DEFAULT '',
  policy_version text NOT NULL DEFAULT '',
  health text NOT NULL DEFAULT 'unknown' CHECK (health IN ('unknown', 'ok', 'degraded', 'failing')),
  enrolled_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz,
  revoked_at timestamptz,
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX agents_site ON waf.agents (org_id, site_id);

CREATE TABLE waf.agent_certificates (
  serial text PRIMARY KEY CHECK (serial ~ '^[0-9a-f]{16,40}$'),
  org_id uuid NOT NULL,
  agent_id uuid NOT NULL,
  fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
  not_before timestamptz NOT NULL,
  not_after timestamptz NOT NULL,
  revoked_at timestamptz,
  revoke_reason text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (org_id, agent_id) REFERENCES waf.agents (org_id, id) ON DELETE CASCADE
);

CREATE INDEX agent_certificates_agent ON waf.agent_certificates (org_id, agent_id);

CREATE TABLE waf.enrollment_codes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  code_hash bytea NOT NULL UNIQUE,
  created_by uuid NOT NULL REFERENCES waf.users (id),
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  used_by_agent uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE TABLE waf.api_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  environment_id uuid,
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
  prefix text NOT NULL CHECK (prefix ~ '^wafk_[a-z0-9]{8}$'),
  key_hash bytea NOT NULL UNIQUE,
  permissions text[] NOT NULL CHECK (cardinality(permissions) BETWEEN 1 AND 32),
  created_by uuid NOT NULL REFERENCES waf.users (id),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  last_used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (org_id, environment_id) REFERENCES waf.environments (org_id, id) ON DELETE CASCADE
);

CREATE TABLE waf.audit_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  actor_type text NOT NULL CHECK (actor_type IN ('user', 'api_key', 'agent', 'staff', 'system')),
  actor_id text NOT NULL,
  action text NOT NULL CHECK (action ~ '^[a-z_]+\.[a-z_]+$'),
  target_type text NOT NULL,
  target_id text NOT NULL,
  summary jsonb NOT NULL DEFAULT '{}'::jsonb,
  reason text NOT NULL DEFAULT '' CHECK (char_length(reason) <= 250),
  ip inet,
  at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX audit_log_org ON waf.audit_log (org_id, id DESC);

CREATE TABLE waf.events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id uuid NOT NULL,
  environment_id uuid NOT NULL,
  site_id uuid NOT NULL,
  agent_id uuid NOT NULL,
  request_id text NOT NULL CHECK (request_id ~ '^[a-zA-Z0-9_-]{12,80}$'),
  decision_id text NOT NULL CHECK (decision_id ~ '^[a-zA-Z0-9_-]{12,80}$'),
  route_id text NOT NULL CHECK (char_length(route_id) BETWEEN 1 AND 100),
  policy_version text NOT NULL,
  mode text NOT NULL CHECK (mode IN ('observe', 'enforce')),
  action text NOT NULL CHECK (action IN ('allow', 'block', 'rate_limit')),
  would_action text NOT NULL CHECK (would_action IN ('allow', 'block', 'rate_limit')),
  origin text NOT NULL,
  severity text NOT NULL,
  reason_code text NOT NULL,
  rule_id text NOT NULL DEFAULT '',
  field text NOT NULL DEFAULT '',
  http_status integer NOT NULL CHECK (http_status BETWEEN 100 AND 599),
  client_address inet,
  session_ref text NOT NULL DEFAULT '',
  subject_ref text NOT NULL DEFAULT '',
  at timestamptz NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, agent_id, request_id),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, agent_id) REFERENCES waf.agents (org_id, id) ON DELETE CASCADE
);

CREATE INDEX events_org_time ON waf.events (org_id, at DESC, id DESC);
CREATE INDEX events_org_route ON waf.events (org_id, route_id, at DESC);

CREATE TABLE waf.exports (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  requested_by uuid NOT NULL REFERENCES waf.users (id),
  kind text NOT NULL CHECK (kind IN ('events')),
  filters jsonb NOT NULL DEFAULT '{}'::jsonb,
  row_count integer NOT NULL DEFAULT 0,
  content bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL
);

CREATE TABLE waf.support_grants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  staff_user_id uuid NOT NULL REFERENCES waf.platform_staff (user_id) ON DELETE CASCADE,
  granted_by uuid NOT NULL REFERENCES waf.users (id),
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 5 AND 250),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX support_grants_staff ON waf.support_grants (staff_user_id, expires_at DESC);

ALTER TABLE waf.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.recovery_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.email_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.mailbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.auth_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.platform_staff ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.environments ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.sites ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.agent_certificates ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.enrollment_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.events ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.exports ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.support_grants ENABLE ROW LEVEL SECURITY;

CREATE POLICY own_org ON waf.organizations FOR SELECT TO waf_app USING (id = waf.current_org());
CREATE POLICY own_org_update ON waf.organizations FOR UPDATE TO waf_app USING (id = waf.current_org()) WITH CHECK (id = waf.current_org());

CREATE POLICY membership_read ON waf.memberships FOR SELECT TO waf_app USING (org_id = waf.current_org() OR user_id = waf.current_account());
CREATE POLICY membership_insert ON waf.memberships FOR INSERT TO waf_app WITH CHECK (org_id = waf.current_org());
CREATE POLICY membership_update ON waf.memberships FOR UPDATE TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY membership_delete ON waf.memberships FOR DELETE TO waf_app USING (org_id = waf.current_org());

CREATE POLICY self_read ON waf.users FOR SELECT TO waf_app USING (
  id = waf.current_account()
  OR EXISTS (SELECT 1 FROM waf.memberships m WHERE m.user_id = users.id AND m.org_id = waf.current_org())
);
CREATE POLICY self_update ON waf.users FOR UPDATE TO waf_app USING (id = waf.current_account()) WITH CHECK (id = waf.current_account());

CREATE POLICY own_codes ON waf.recovery_codes TO waf_app USING (user_id = waf.current_account()) WITH CHECK (user_id = waf.current_account());
CREATE POLICY own_sessions ON waf.sessions TO waf_app USING (user_id = waf.current_account()) WITH CHECK (user_id = waf.current_account());
CREATE POLICY own_tokens ON waf.email_tokens TO waf_app USING (user_id = waf.current_account()) WITH CHECK (user_id = waf.current_account());
CREATE POLICY own_staff ON waf.platform_staff FOR SELECT TO waf_app USING (user_id = waf.current_account());

CREATE POLICY tenant ON waf.invitations TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.projects TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.environments TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.sites TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.agents TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.agent_certificates TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.enrollment_codes TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.api_keys TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant_read ON waf.audit_log FOR SELECT TO waf_app USING (org_id = waf.current_org());
CREATE POLICY tenant_append ON waf.audit_log FOR INSERT TO waf_app WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.events TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.exports TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.support_grants TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY staff_read ON waf.support_grants FOR SELECT TO waf_app USING (staff_user_id = waf.current_account());

GRANT SELECT, UPDATE ON waf.organizations TO waf_app;
GRANT SELECT, UPDATE ON waf.users TO waf_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON waf.recovery_codes, waf.memberships, waf.invitations, waf.sessions, waf.email_tokens TO waf_app;
GRANT SELECT ON waf.platform_staff TO waf_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON waf.projects, waf.environments, waf.sites, waf.agents, waf.agent_certificates, waf.enrollment_codes, waf.api_keys, waf.exports, waf.support_grants TO waf_app;
GRANT SELECT, INSERT ON waf.audit_log, waf.events TO waf_app;

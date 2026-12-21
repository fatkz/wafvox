CREATE TABLE waf.custom_roles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
  description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 200),
  permissions text[] NOT NULL CHECK (cardinality(permissions) BETWEEN 1 AND 64),
  created_by uuid NOT NULL REFERENCES waf.users (id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id)
);

CREATE UNIQUE INDEX custom_roles_name ON waf.custom_roles (org_id, lower(name));

ALTER TABLE waf.memberships ADD COLUMN custom_role_id uuid;
ALTER TABLE waf.memberships ADD COLUMN environment_id uuid;
ALTER TABLE waf.memberships ADD CONSTRAINT memberships_custom_role FOREIGN KEY (org_id, custom_role_id) REFERENCES waf.custom_roles (org_id, id);
ALTER TABLE waf.memberships ADD CONSTRAINT memberships_environment FOREIGN KEY (org_id, environment_id) REFERENCES waf.environments (org_id, id) ON DELETE CASCADE;
ALTER TABLE waf.memberships DROP CONSTRAINT memberships_role_check;
ALTER TABLE waf.memberships ADD CONSTRAINT memberships_role_check CHECK (role IN ('owner', 'admin', 'security_analyst', 'developer', 'publisher', 'read_only', 'custom'));
ALTER TABLE waf.memberships ADD CONSTRAINT memberships_custom_role_check CHECK ((role = 'custom') = (custom_role_id IS NOT NULL));
ALTER TABLE waf.memberships ADD CONSTRAINT memberships_owner_unscoped CHECK (role <> 'owner' OR environment_id IS NULL);
CREATE INDEX memberships_custom_role ON waf.memberships (org_id, custom_role_id) WHERE custom_role_id IS NOT NULL;

ALTER TABLE waf.invitations ADD COLUMN custom_role_id uuid;
ALTER TABLE waf.invitations ADD COLUMN environment_id uuid;
ALTER TABLE waf.invitations ADD CONSTRAINT invitations_custom_role FOREIGN KEY (org_id, custom_role_id) REFERENCES waf.custom_roles (org_id, id) ON DELETE CASCADE;
ALTER TABLE waf.invitations ADD CONSTRAINT invitations_environment FOREIGN KEY (org_id, environment_id) REFERENCES waf.environments (org_id, id) ON DELETE CASCADE;
ALTER TABLE waf.invitations DROP CONSTRAINT invitations_role_check;
ALTER TABLE waf.invitations ADD CONSTRAINT invitations_role_check CHECK (role IN ('owner', 'admin', 'security_analyst', 'developer', 'publisher', 'read_only', 'custom'));
ALTER TABLE waf.invitations ADD CONSTRAINT invitations_custom_role_check CHECK ((role = 'custom') = (custom_role_id IS NOT NULL));
ALTER TABLE waf.invitations ADD CONSTRAINT invitations_owner_unscoped CHECK (role <> 'owner' OR environment_id IS NULL);
CREATE INDEX invitations_custom_role ON waf.invitations (org_id, custom_role_id) WHERE custom_role_id IS NOT NULL;

ALTER TABLE waf.custom_roles ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant ON waf.custom_roles TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY holder_read ON waf.custom_roles FOR SELECT TO waf_app USING (
  EXISTS (SELECT 1 FROM waf.memberships m WHERE m.org_id = custom_roles.org_id AND m.custom_role_id = custom_roles.id AND m.user_id = waf.current_account())
);

GRANT SELECT, INSERT, UPDATE, DELETE ON waf.custom_roles TO waf_app;

CREATE FUNCTION waf.member_activity()
RETURNS TABLE (user_id uuid, last_sign_in_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT m.user_id, max(s.created_at)
  FROM memberships m JOIN sessions s ON s.user_id = m.user_id AND NOT s.pending_mfa
  WHERE m.org_id = waf.current_org()
    AND EXISTS (SELECT 1 FROM memberships c WHERE c.org_id = waf.current_org() AND c.user_id = waf.current_account())
  GROUP BY m.user_id
$$;

DROP FUNCTION waf.invitation_lookup(timestamptz, bytea);

CREATE FUNCTION waf.invitation_lookup(p_now timestamptz, p_token_hash bytea)
RETURNS TABLE (id uuid, org_id uuid, org_name text, email text, role text, role_name text, environment_name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT i.id, i.org_id, o.name, i.email, i.role, coalesce(r.name, i.role), e.name
  FROM invitations i JOIN organizations o ON o.id = i.org_id
  LEFT JOIN custom_roles r ON r.org_id = i.org_id AND r.id = i.custom_role_id
  LEFT JOIN environments e ON e.org_id = i.org_id AND e.id = i.environment_id
  WHERE i.token_hash = p_token_hash AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > p_now AND o.status = 'active'
$$;

CREATE OR REPLACE FUNCTION waf.invitation_accept(p_now timestamptz, p_token_hash bytea, p_user uuid) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_invite invitations%ROWTYPE;
  v_email text;
BEGIN
  SELECT * INTO v_invite FROM invitations
  WHERE token_hash = p_token_hash AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > p_now
  FOR UPDATE;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  SELECT email INTO v_email FROM users WHERE id = p_user AND status = 'active';
  IF v_email IS NULL OR v_email <> v_invite.email THEN
    RETURN NULL;
  END IF;
  INSERT INTO memberships (org_id, user_id, role, custom_role_id, environment_id) VALUES (v_invite.org_id, p_user, v_invite.role, v_invite.custom_role_id, v_invite.environment_id)
  ON CONFLICT (org_id, user_id) DO NOTHING;
  UPDATE invitations SET accepted_at = p_now WHERE id = v_invite.id;
  INSERT INTO audit_log (org_id, actor_type, actor_id, action, target_type, target_id, summary)
  VALUES (v_invite.org_id, 'user', p_user::text, 'invitation.accept', 'invitation', v_invite.id::text,
    jsonb_strip_nulls(jsonb_build_object('role', v_invite.role, 'custom_role_id', v_invite.custom_role_id, 'environment_id', v_invite.environment_id)));
  RETURN v_invite.org_id;
END
$$;

CREATE OR REPLACE FUNCTION waf.invitation_register(p_now timestamptz, p_token_hash bytea, p_name text, p_password_hash text)
RETURNS TABLE (user_id uuid, org_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_invite invitations%ROWTYPE;
  v_user uuid;
BEGIN
  SELECT * INTO v_invite FROM invitations
  WHERE token_hash = p_token_hash AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > p_now
  FOR UPDATE;
  IF NOT FOUND OR EXISTS (SELECT 1 FROM users u WHERE u.email = v_invite.email) THEN
    RETURN;
  END IF;
  INSERT INTO users (email, name, password_hash, status, email_verified_at)
  VALUES (v_invite.email, p_name, p_password_hash, 'active', p_now)
  RETURNING id INTO v_user;
  INSERT INTO memberships (org_id, user_id, role, custom_role_id, environment_id) VALUES (v_invite.org_id, v_user, v_invite.role, v_invite.custom_role_id, v_invite.environment_id);
  UPDATE invitations SET accepted_at = p_now WHERE id = v_invite.id;
  INSERT INTO audit_log (org_id, actor_type, actor_id, action, target_type, target_id, summary)
  VALUES (v_invite.org_id, 'user', v_user::text, 'invitation.accept', 'invitation', v_invite.id::text,
    jsonb_strip_nulls(jsonb_build_object('role', v_invite.role, 'new_account', true, 'custom_role_id', v_invite.custom_role_id, 'environment_id', v_invite.environment_id)));
  RETURN QUERY SELECT v_user, v_invite.org_id;
END
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA waf FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA waf TO waf_app;

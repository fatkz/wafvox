DROP POLICY own_org ON waf.organizations;

CREATE POLICY own_org ON waf.organizations FOR SELECT TO waf_app USING (
  id = waf.current_org()
  OR EXISTS (SELECT 1 FROM waf.memberships m WHERE m.org_id = organizations.id AND m.user_id = waf.current_account())
);

CREATE FUNCTION waf.bootstrap_needed() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT NOT EXISTS (SELECT 1 FROM users)
$$;

CREATE FUNCTION waf.signup(p_email text, p_name text, p_password_hash text, p_org_name text, p_org_slug text, p_verified boolean)
RETURNS TABLE (user_id uuid, org_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_user uuid;
  v_org uuid;
BEGIN
  INSERT INTO users (email, name, password_hash, status, email_verified_at)
  VALUES (p_email, p_name, p_password_hash, CASE WHEN p_verified THEN 'active' ELSE 'pending' END, CASE WHEN p_verified THEN now() END)
  RETURNING id INTO v_user;
  INSERT INTO organizations (slug, name) VALUES (p_org_slug, p_org_name) RETURNING id INTO v_org;
  INSERT INTO memberships (org_id, user_id, role) VALUES (v_org, v_user, 'owner');
  INSERT INTO audit_log (org_id, actor_type, actor_id, action, target_type, target_id)
  VALUES (v_org, 'user', v_user::text, 'organization.create', 'organization', v_org::text);
  RETURN QUERY SELECT v_user, v_org;
END
$$;

CREATE FUNCTION waf.user_for_login(p_email text)
RETURNS TABLE (id uuid, password_hash text, status text, mfa_enabled boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT u.id, u.password_hash, u.status, u.mfa_enabled_at IS NOT NULL FROM users u WHERE u.email = p_email
$$;

CREATE FUNCTION waf.session_create(p_now timestamptz, p_user uuid, p_token_hash bytea, p_csrf_hash bytea, p_pending_mfa boolean, p_idle interval, p_ttl interval, p_ip inet, p_user_agent text)
RETURNS uuid
LANGUAGE sql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  INSERT INTO sessions (user_id, token_hash, csrf_hash, pending_mfa, created_at, last_seen_at, idle_expires_at, expires_at, reauth_at, ip, user_agent)
  VALUES (p_user, p_token_hash, p_csrf_hash, p_pending_mfa, p_now, p_now, p_now + p_idle, p_now + p_ttl, CASE WHEN p_pending_mfa THEN NULL ELSE p_now END, p_ip, left(p_user_agent, 300))
  RETURNING id
$$;

CREATE FUNCTION waf.session_lookup(p_now timestamptz, p_token_hash bytea, p_idle interval)
RETURNS TABLE (session_id uuid, user_id uuid, csrf_hash bytea, pending_mfa boolean, reauth_at timestamptz, mfa_at timestamptz, expires_at timestamptz, email text, name text, mfa_enabled boolean, staff_role text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
BEGIN
  RETURN QUERY
  UPDATE sessions s
  SET last_seen_at = p_now, idle_expires_at = LEAST(p_now + p_idle, s.expires_at)
  FROM users u
  WHERE s.token_hash = p_token_hash
    AND s.revoked_at IS NULL
    AND s.idle_expires_at > p_now
    AND s.expires_at > p_now
    AND u.id = s.user_id
    AND u.status = 'active'
  RETURNING s.id, s.user_id, s.csrf_hash, s.pending_mfa, s.reauth_at, s.mfa_at, s.expires_at, u.email, u.name, u.mfa_enabled_at IS NOT NULL,
    (SELECT p.role FROM platform_staff p WHERE p.user_id = u.id);
END
$$;

CREATE FUNCTION waf.session_promote(p_now timestamptz, p_session uuid, p_token_hash bytea, p_csrf_hash bytea) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  UPDATE sessions SET pending_mfa = false, token_hash = p_token_hash, csrf_hash = p_csrf_hash, mfa_at = p_now, reauth_at = p_now
  WHERE id = p_session AND pending_mfa AND revoked_at IS NULL
$$;

CREATE FUNCTION waf.email_token_create(p_now timestamptz, p_user uuid, p_kind text, p_token_hash bytea, p_ttl interval) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
BEGIN
  UPDATE email_tokens SET used_at = p_now WHERE user_id = p_user AND kind = p_kind AND used_at IS NULL;
  INSERT INTO email_tokens (user_id, kind, token_hash, expires_at, created_at) VALUES (p_user, p_kind, p_token_hash, p_now + p_ttl, p_now);
END
$$;

CREATE FUNCTION waf.email_verify(p_now timestamptz, p_token_hash bytea) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_user uuid;
BEGIN
  UPDATE email_tokens SET used_at = p_now
  WHERE token_hash = p_token_hash AND kind = 'verify' AND used_at IS NULL AND expires_at > p_now
  RETURNING user_id INTO v_user;
  IF v_user IS NULL THEN
    RETURN NULL;
  END IF;
  UPDATE users SET email_verified_at = p_now, status = 'active' WHERE id = v_user AND status = 'pending';
  RETURN v_user;
END
$$;

CREATE FUNCTION waf.password_reset(p_now timestamptz, p_token_hash bytea, p_password_hash text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_user uuid;
BEGIN
  UPDATE email_tokens SET used_at = p_now
  WHERE token_hash = p_token_hash AND kind = 'reset' AND used_at IS NULL AND expires_at > p_now
  RETURNING user_id INTO v_user;
  IF v_user IS NULL THEN
    RETURN NULL;
  END IF;
  UPDATE users SET password_hash = p_password_hash, password_changed_at = p_now WHERE id = v_user AND status IN ('active', 'pending');
  UPDATE sessions SET revoked_at = p_now WHERE user_id = v_user AND revoked_at IS NULL;
  RETURN v_user;
END
$$;

CREATE FUNCTION waf.mail_put(p_recipient text, p_kind text, p_subject text, p_body text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  INSERT INTO mailbox (recipient, kind, subject, body) VALUES (lower(p_recipient), p_kind, p_subject, p_body)
$$;

CREATE FUNCTION waf.mail_list(p_recipient text, p_limit integer)
RETURNS TABLE (id bigint, recipient text, kind text, subject text, body text, created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT m.id, m.recipient, m.kind, m.subject, m.body, m.created_at FROM mailbox m
  WHERE m.recipient = lower(p_recipient) ORDER BY m.id DESC LIMIT LEAST(GREATEST(p_limit, 1), 100)
$$;

CREATE FUNCTION waf.attempt(p_now timestamptz, p_bucket text, p_window interval, p_max integer) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_count integer;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(p_bucket, 0));
  DELETE FROM auth_attempts WHERE bucket = p_bucket AND at <= p_now - p_window;
  SELECT count(*) INTO v_count FROM auth_attempts WHERE bucket = p_bucket;
  IF v_count >= p_max THEN
    RETURN false;
  END IF;
  INSERT INTO auth_attempts (bucket, at) VALUES (p_bucket, p_now);
  RETURN true;
END
$$;

CREATE FUNCTION waf.attempt_clear(p_bucket text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  DELETE FROM auth_attempts WHERE bucket = p_bucket
$$;

CREATE FUNCTION waf.invitation_lookup(p_now timestamptz, p_token_hash bytea)
RETURNS TABLE (id uuid, org_id uuid, org_name text, email text, role text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT i.id, i.org_id, o.name, i.email, i.role
  FROM invitations i JOIN organizations o ON o.id = i.org_id
  WHERE i.token_hash = p_token_hash AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > p_now AND o.status = 'active'
$$;

CREATE FUNCTION waf.invitation_accept(p_now timestamptz, p_token_hash bytea, p_user uuid) RETURNS uuid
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
  INSERT INTO memberships (org_id, user_id, role) VALUES (v_invite.org_id, p_user, v_invite.role)
  ON CONFLICT (org_id, user_id) DO NOTHING;
  UPDATE invitations SET accepted_at = p_now WHERE id = v_invite.id;
  INSERT INTO audit_log (org_id, actor_type, actor_id, action, target_type, target_id, summary)
  VALUES (v_invite.org_id, 'user', p_user::text, 'invitation.accept', 'invitation', v_invite.id::text, jsonb_build_object('role', v_invite.role));
  RETURN v_invite.org_id;
END
$$;

CREATE FUNCTION waf.invitation_register(p_now timestamptz, p_token_hash bytea, p_name text, p_password_hash text)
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
  INSERT INTO memberships (org_id, user_id, role) VALUES (v_invite.org_id, v_user, v_invite.role);
  UPDATE invitations SET accepted_at = p_now WHERE id = v_invite.id;
  INSERT INTO audit_log (org_id, actor_type, actor_id, action, target_type, target_id, summary)
  VALUES (v_invite.org_id, 'user', v_user::text, 'invitation.accept', 'invitation', v_invite.id::text, jsonb_build_object('role', v_invite.role, 'new_account', true));
  RETURN QUERY SELECT v_user, v_invite.org_id;
END
$$;

CREATE FUNCTION waf.enrollment_claim(p_now timestamptz, p_code_hash bytea, p_name text, p_version text)
RETURNS TABLE (agent_id uuid, org_id uuid, site_id uuid, environment_id uuid, hostname text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_code enrollment_codes%ROWTYPE;
  v_agent uuid;
BEGIN
  SELECT * INTO v_code FROM enrollment_codes c
  WHERE c.code_hash = p_code_hash AND c.used_at IS NULL AND c.expires_at > p_now
  FOR UPDATE;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = v_code.org_id AND o.status = 'active') THEN
    RETURN;
  END IF;
  INSERT INTO agents (org_id, site_id, name, version, enrolled_at) VALUES (v_code.org_id, v_code.site_id, p_name, left(p_version, 60), p_now) RETURNING id INTO v_agent;
  UPDATE enrollment_codes SET used_at = p_now, used_by_agent = v_agent WHERE id = v_code.id;
  INSERT INTO audit_log (org_id, actor_type, actor_id, action, target_type, target_id, summary)
  VALUES (v_code.org_id, 'agent', v_agent::text, 'agent.enroll', 'agent', v_agent::text, jsonb_build_object('site_id', v_code.site_id, 'name', p_name));
  RETURN QUERY SELECT v_agent, v_code.org_id, v_code.site_id, s.environment_id, s.hostname FROM sites s WHERE s.id = v_code.site_id;
END
$$;

CREATE FUNCTION waf.agent_identity(p_now timestamptz, p_serial text)
RETURNS TABLE (agent_id uuid, org_id uuid, site_id uuid, environment_id uuid, active boolean, not_after timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT a.id, a.org_id, a.site_id, s.environment_id,
    a.status = 'active' AND c.revoked_at IS NULL AND c.not_after > p_now AND c.not_before <= p_now AND o.status = 'active',
    c.not_after
  FROM agent_certificates c
  JOIN agents a ON a.id = c.agent_id AND a.org_id = c.org_id
  JOIN sites s ON s.id = a.site_id
  JOIN organizations o ON o.id = a.org_id
  WHERE c.serial = p_serial
$$;

CREATE FUNCTION waf.api_key_lookup(p_now timestamptz, p_key_hash bytea)
RETURNS TABLE (id uuid, org_id uuid, environment_id uuid, permissions text[], created_by uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
BEGIN
  RETURN QUERY
  UPDATE api_keys k SET last_used_at = p_now
  FROM organizations o
  WHERE k.key_hash = p_key_hash AND k.revoked_at IS NULL AND k.expires_at > p_now AND o.id = k.org_id AND o.status = 'active'
  RETURNING k.id, k.org_id, k.environment_id, k.permissions, k.created_by;
END
$$;

CREATE FUNCTION waf.staff_organizations()
RETURNS TABLE (id uuid, slug text, name text, status text, created_at timestamptz, members bigint, sites bigint, agents bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM platform_staff p WHERE p.user_id = waf.current_account()) THEN
    RETURN;
  END IF;
  RETURN QUERY
  SELECT o.id, o.slug, o.name, o.status, o.created_at,
    (SELECT count(*) FROM memberships m WHERE m.org_id = o.id),
    (SELECT count(*) FROM sites s WHERE s.org_id = o.id),
    (SELECT count(*) FROM agents a WHERE a.org_id = o.id AND a.status = 'active')
  FROM organizations o ORDER BY o.created_at DESC, o.id LIMIT 500;
END
$$;

CREATE FUNCTION waf.staff_grant(p_now timestamptz, p_org uuid) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT g.id FROM support_grants g
  WHERE g.org_id = p_org AND g.staff_user_id = waf.current_account() AND g.revoked_at IS NULL AND g.expires_at > p_now
  ORDER BY g.expires_at DESC LIMIT 1
$$;

CREATE FUNCTION waf.staff_by_email(p_email text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT p.user_id FROM platform_staff p JOIN users u ON u.id = p.user_id WHERE u.email = lower(p_email) AND u.status = 'active'
$$;

CREATE FUNCTION waf.staff_assign(p_email text, p_role text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_user uuid;
BEGIN
  IF waf.current_account() IS NOT NULL THEN
    RETURN NULL;
  END IF;
  SELECT id INTO v_user FROM users WHERE email = lower(p_email) AND status = 'active';
  IF v_user IS NULL THEN
    RETURN NULL;
  END IF;
  INSERT INTO platform_staff (user_id, role) VALUES (v_user, p_role)
  ON CONFLICT (user_id) DO UPDATE SET role = EXCLUDED.role;
  RETURN v_user;
END
$$;

CREATE FUNCTION waf.org_offboard(p_now timestamptz) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_org uuid := waf.current_org();
  v_revoked integer;
BEGIN
  IF v_org IS NULL OR NOT EXISTS (SELECT 1 FROM memberships m WHERE m.org_id = v_org AND m.user_id = waf.current_account() AND m.role = 'owner') THEN
    RETURN NULL;
  END IF;
  UPDATE organizations SET status = 'deleted', deleted_at = p_now WHERE id = v_org AND status <> 'deleted';
  UPDATE agent_certificates SET revoked_at = p_now, revoke_reason = 'organization_deleted' WHERE org_id = v_org AND revoked_at IS NULL;
  GET DIAGNOSTICS v_revoked = ROW_COUNT;
  UPDATE agents SET status = 'revoked', revoked_at = p_now WHERE org_id = v_org AND status = 'active';
  UPDATE api_keys SET revoked_at = p_now WHERE org_id = v_org AND revoked_at IS NULL;
  UPDATE invitations SET revoked_at = p_now WHERE org_id = v_org AND accepted_at IS NULL AND revoked_at IS NULL;
  UPDATE enrollment_codes SET used_at = p_now WHERE org_id = v_org AND used_at IS NULL;
  DELETE FROM exports WHERE org_id = v_org;
  INSERT INTO audit_log (org_id, actor_type, actor_id, action, target_type, target_id, summary)
  VALUES (v_org, 'user', waf.current_account()::text, 'organization.delete', 'organization', v_org::text, jsonb_build_object('revoked_certificates', v_revoked));
  RETURN v_revoked;
END
$$;

CREATE FUNCTION waf.account_delete(p_now timestamptz) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_user uuid := waf.current_account();
BEGIN
  IF v_user IS NULL THEN
    RETURN false;
  END IF;
  IF EXISTS (
    SELECT 1 FROM memberships m JOIN organizations o ON o.id = m.org_id
    WHERE m.user_id = v_user AND m.role = 'owner' AND o.status <> 'deleted'
      AND NOT EXISTS (SELECT 1 FROM memberships x WHERE x.org_id = m.org_id AND x.role = 'owner' AND x.user_id <> v_user)
  ) THEN
    RETURN false;
  END IF;
  INSERT INTO audit_log (org_id, actor_type, actor_id, action, target_type, target_id)
  SELECT m.org_id, 'user', v_user::text, 'member.leave', 'user', v_user::text FROM memberships m WHERE m.user_id = v_user;
  DELETE FROM memberships WHERE user_id = v_user;
  DELETE FROM sessions WHERE user_id = v_user;
  DELETE FROM recovery_codes WHERE user_id = v_user;
  DELETE FROM email_tokens WHERE user_id = v_user;
  DELETE FROM platform_staff WHERE user_id = v_user;
  UPDATE users SET status = 'deleted', deleted_at = p_now, email = 'deleted+' || id::text || '@invalid.example', name = 'Deleted account',
    password_hash = '', mfa_secret = NULL, mfa_enabled_at = NULL
  WHERE id = v_user;
  RETURN true;
END
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA waf FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA waf TO waf_app;

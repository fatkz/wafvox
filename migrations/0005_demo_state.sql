CREATE FUNCTION waf.demo_state(p_hostname text)
RETURNS TABLE (name text, status text, version text, policy_version text, health text, last_seen_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_site uuid;
BEGIN
  IF waf.current_account() IS NOT NULL OR waf.current_org() IS NOT NULL THEN
    RETURN;
  END IF;
  SELECT s.id INTO v_site FROM sites s JOIN organizations o ON o.id = s.org_id
  WHERE s.hostname = p_hostname AND s.verification_method = 'local_demo' AND o.status = 'active'
  ORDER BY s.created_at LIMIT 1;
  RETURN QUERY SELECT a.name, a.status, a.version, a.policy_version, a.health, a.last_seen_at FROM agents a WHERE a.site_id = v_site ORDER BY a.enrolled_at DESC LIMIT 50;
END
$$;

CREATE FUNCTION waf.pending_cleanup(p_now timestamptz, p_age interval) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_removed integer;
BEGIN
  IF waf.current_account() IS NOT NULL OR waf.current_org() IS NOT NULL THEN
    RETURN 0;
  END IF;
  CREATE TEMP TABLE stale_accounts ON COMMIT DROP AS
    SELECT u.id FROM users u WHERE u.status = 'pending' AND u.email_verified_at IS NULL AND u.created_at <= p_now - p_age;
  DELETE FROM organizations o
  WHERE EXISTS (SELECT 1 FROM memberships m JOIN stale_accounts s ON s.id = m.user_id WHERE m.org_id = o.id)
    AND NOT EXISTS (SELECT 1 FROM memberships m WHERE m.org_id = o.id AND m.user_id NOT IN (SELECT id FROM stale_accounts));
  DELETE FROM users u USING stale_accounts s WHERE u.id = s.id
    AND NOT EXISTS (SELECT 1 FROM invitations i WHERE i.invited_by = u.id)
    AND NOT EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = u.id);
  GET DIAGNOSTICS v_removed = ROW_COUNT;
  RETURN v_removed;
END
$$;

CREATE OR REPLACE FUNCTION waf.account_delete(p_now timestamptz) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_user uuid := waf.current_account();
BEGIN
  IF v_user IS NULL THEN
    RETURN false;
  END IF;
  PERFORM 1 FROM memberships m
  WHERE m.role = 'owner' AND m.org_id IN (SELECT x.org_id FROM memberships x WHERE x.user_id = v_user)
  ORDER BY m.org_id, m.user_id
  FOR UPDATE;
  IF EXISTS (
    SELECT 1 FROM memberships m JOIN organizations o ON o.id = m.org_id
    WHERE m.user_id = v_user AND m.role = 'owner' AND o.status <> 'deleted'
      AND NOT EXISTS (SELECT 1 FROM memberships x WHERE x.org_id = m.org_id AND x.role = 'owner' AND x.user_id <> v_user)
  ) THEN
    RETURN false;
  END IF;
  INSERT INTO audit_log (org_id, actor_type, actor_id, action, target_type, target_id, at)
  SELECT m.org_id, 'user', v_user::text, 'member.leave', 'user', v_user::text, p_now FROM memberships m WHERE m.user_id = v_user;
  UPDATE api_keys SET revoked_at = p_now WHERE created_by = v_user AND revoked_at IS NULL;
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

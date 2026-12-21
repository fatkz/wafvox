CREATE TABLE waf.setup_codes (
  code_hash bytea PRIMARY KEY,
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE waf.setup_codes ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION waf.setup_code_put(p_now timestamptz, p_code_hash bytea, p_ttl interval) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
BEGIN
  IF waf.current_account() IS NOT NULL OR waf.current_org() IS NOT NULL OR NOT waf.bootstrap_needed() THEN
    RETURN false;
  END IF;
  DELETE FROM setup_codes;
  INSERT INTO setup_codes (code_hash, expires_at, created_at) VALUES (p_code_hash, p_now + p_ttl, p_now);
  RETURN true;
END
$$;

CREATE FUNCTION waf.setup_code_use(p_now timestamptz, p_code_hash bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_found boolean;
BEGIN
  IF NOT waf.bootstrap_needed() THEN
    RETURN false;
  END IF;
  UPDATE setup_codes SET used_at = p_now
  WHERE code_hash = p_code_hash AND used_at IS NULL AND expires_at > p_now
  RETURNING true INTO v_found;
  RETURN coalesce(v_found, false);
END
$$;

CREATE FUNCTION waf.email_token_owner(p_now timestamptz, p_kind text, p_token_hash bytea)
RETURNS TABLE (user_id uuid, password_hash text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT u.id, u.password_hash FROM email_tokens t JOIN users u ON u.id = t.user_id
  WHERE t.token_hash = p_token_hash AND t.kind = p_kind AND t.used_at IS NULL AND t.expires_at > p_now
$$;

CREATE FUNCTION waf.pending_user(p_email text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT u.id FROM users u WHERE u.email = lower(p_email) AND u.status = 'pending'
$$;

CREATE FUNCTION waf.session_revoke(p_now timestamptz, p_session uuid) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  UPDATE sessions SET revoked_at = p_now WHERE id = p_session AND revoked_at IS NULL
$$;

CREATE FUNCTION waf.demo_site(p_now timestamptz, p_hostname text, p_origin_url text, p_origin_server_name text, p_ownership_token text)
RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_org uuid;
  v_owner uuid;
  v_project uuid;
  v_environment uuid;
  v_site uuid;
BEGIN
  IF waf.current_account() IS NOT NULL OR waf.current_org() IS NOT NULL THEN
    RETURN NULL;
  END IF;
  SELECT s.id INTO v_site FROM sites s WHERE s.hostname = p_hostname AND s.verification_method = 'local_demo' ORDER BY s.created_at LIMIT 1;
  IF v_site IS NOT NULL THEN
    RETURN v_site;
  END IF;
  SELECT o.id INTO v_org FROM organizations o WHERE o.status = 'active' ORDER BY o.created_at, o.id LIMIT 1;
  IF v_org IS NULL THEN
    RETURN NULL;
  END IF;
  SELECT m.user_id INTO v_owner FROM memberships m WHERE m.org_id = v_org AND m.role = 'owner' ORDER BY m.created_at LIMIT 1;
  INSERT INTO projects (org_id, name) VALUES (v_org, 'Demo shop')
  ON CONFLICT (org_id, name) DO UPDATE SET name = EXCLUDED.name
  RETURNING id INTO v_project;
  INSERT INTO environments (org_id, project_id, name, kind) VALUES (v_org, v_project, 'test', 'test')
  ON CONFLICT (project_id, name) DO UPDATE SET kind = EXCLUDED.kind
  RETURNING id INTO v_environment;
  INSERT INTO sites (org_id, environment_id, name, hostname, profile, origin_url, origin_server_name, ownership_token, verification_method, verified_at)
  VALUES (v_org, v_environment, 'shop', p_hostname, 'inline', p_origin_url, p_origin_server_name, p_ownership_token, 'local_demo', p_now)
  RETURNING id INTO v_site;
  INSERT INTO audit_log (org_id, actor_type, actor_id, action, target_type, target_id, summary, at)
  VALUES (v_org, 'system', 'demo', 'site.create', 'site', v_site::text, jsonb_build_object('hostname', p_hostname, 'verification', 'local_demo', 'owner', v_owner), p_now);
  RETURN v_site;
END
$$;

CREATE FUNCTION waf.demo_agent(p_now timestamptz, p_hostname text, p_name text, p_version text)
RETURNS TABLE (agent_id uuid, org_id uuid, site_id uuid, environment_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_site sites%ROWTYPE;
  v_agent uuid;
BEGIN
  IF waf.current_account() IS NOT NULL OR waf.current_org() IS NOT NULL THEN
    RETURN;
  END IF;
  SELECT s.* INTO v_site FROM sites s JOIN organizations o ON o.id = s.org_id
  WHERE s.hostname = p_hostname AND s.verification_method = 'local_demo' AND o.status = 'active'
  ORDER BY s.created_at LIMIT 1;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  UPDATE agent_certificates c SET revoked_at = p_now, revoke_reason = 'demo_reenrolled'
  FROM agents a WHERE a.id = c.agent_id AND a.site_id = v_site.id AND a.name = p_name AND c.revoked_at IS NULL;
  UPDATE agents a SET status = 'revoked', revoked_at = p_now WHERE a.site_id = v_site.id AND a.name = p_name AND a.status = 'active';
  INSERT INTO agents (org_id, site_id, name, version, enrolled_at) VALUES (v_site.org_id, v_site.id, p_name, left(p_version, 60), p_now) RETURNING id INTO v_agent;
  INSERT INTO audit_log (org_id, actor_type, actor_id, action, target_type, target_id, summary, at)
  VALUES (v_site.org_id, 'agent', v_agent::text, 'agent.enroll', 'agent', v_agent::text, jsonb_build_object('site_id', v_site.id, 'name', p_name, 'method', 'local_demo'), p_now);
  RETURN QUERY SELECT v_agent, v_site.org_id, v_site.id, v_site.environment_id;
END
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA waf FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA waf TO waf_app;

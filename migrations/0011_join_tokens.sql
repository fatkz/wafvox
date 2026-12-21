CREATE TABLE waf.join_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
  selector text NOT NULL UNIQUE CHECK (selector ~ '^[0-9a-f]{16}$'),
  secret_hash bytea NOT NULL CHECK (octet_length(secret_hash) = 32),
  max_uses integer CHECK (max_uses BETWEEN 1 AND 10000),
  uses integer NOT NULL DEFAULT 0 CHECK (uses >= 0),
  refusals bigint NOT NULL DEFAULT 0 CHECK (refusals >= 0),
  created_by uuid NOT NULL REFERENCES waf.users (id),
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  last_used_at timestamptz,
  last_refused_at timestamptz,
  revoked_at timestamptz,
  revoked_by uuid REFERENCES waf.users (id),
  UNIQUE (org_id, id),
  CHECK (max_uses IS NULL OR uses <= max_uses),
  CHECK (expires_at >= created_at + interval '1 hour' AND expires_at <= created_at + interval '90 days'),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX join_tokens_site ON waf.join_tokens (org_id, site_id, created_at DESC);

ALTER TABLE waf.agents ADD COLUMN join_token_id uuid;
ALTER TABLE waf.agents ADD CONSTRAINT agents_join_token FOREIGN KEY (org_id, join_token_id) REFERENCES waf.join_tokens (org_id, id) ON DELETE SET NULL (join_token_id);

CREATE INDEX agents_join_token ON waf.agents (org_id, join_token_id) WHERE join_token_id IS NOT NULL;

ALTER TABLE waf.join_tokens ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant ON waf.join_tokens TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());

GRANT SELECT (id, org_id, site_id, label, max_uses, uses, refusals, created_by, created_at, expires_at, last_used_at, last_refused_at, revoked_at, revoked_by) ON waf.join_tokens TO waf_app;
GRANT INSERT (id, org_id, site_id, label, selector, secret_hash, max_uses, created_by, created_at, expires_at) ON waf.join_tokens TO waf_app;
GRANT UPDATE (revoked_at, revoked_by) ON waf.join_tokens TO waf_app;

CREATE FUNCTION waf.join_token_secret(p_selector text) RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT t.secret_hash FROM join_tokens t
  WHERE t.selector = p_selector AND waf.current_org() IS NULL AND waf.current_account() IS NULL
$$;

CREATE FUNCTION waf.join_claim(p_now timestamptz, p_selector text, p_secret_hash bytea, p_name text, p_version text, p_ip inet)
RETURNS TABLE (agent_id uuid, org_id uuid, site_id uuid, environment_id uuid, hostname text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_token join_tokens%ROWTYPE;
  v_agent uuid;
BEGIN
  SELECT * INTO v_token FROM join_tokens t
  WHERE t.selector = p_selector AND t.secret_hash = p_secret_hash
  FOR UPDATE;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  IF v_token.revoked_at IS NOT NULL OR v_token.expires_at <= p_now
    OR (v_token.max_uses IS NOT NULL AND v_token.uses >= v_token.max_uses)
    OR NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = v_token.org_id AND o.status = 'active')
    OR NOT EXISTS (SELECT 1 FROM sites s WHERE s.id = v_token.site_id AND s.org_id = v_token.org_id AND s.verified_at IS NOT NULL) THEN
    UPDATE join_tokens SET refusals = refusals + 1, last_refused_at = p_now WHERE id = v_token.id;
    RETURN;
  END IF;
  INSERT INTO agents (org_id, site_id, name, version, enrolled_at, join_token_id)
  VALUES (v_token.org_id, v_token.site_id, p_name, left(p_version, 60), p_now, v_token.id)
  RETURNING id INTO v_agent;
  UPDATE join_tokens SET uses = uses + 1, last_used_at = p_now WHERE id = v_token.id;
  INSERT INTO audit_log (org_id, actor_type, actor_id, action, target_type, target_id, summary, ip, at)
  VALUES (v_token.org_id, 'agent', v_agent::text, 'agent.enroll', 'agent', v_agent::text,
    jsonb_build_object('site_id', v_token.site_id, 'name', p_name, 'join_token_id', v_token.id, 'join_token_label', v_token.label), p_ip, p_now);
  INSERT INTO audit_log (org_id, actor_type, actor_id, action, target_type, target_id, summary, ip, at)
  VALUES (v_token.org_id, 'agent', v_agent::text, 'join_token.use', 'join_token', v_token.id::text,
    jsonb_build_object('site_id', v_token.site_id, 'agent_id', v_agent, 'label', v_token.label, 'uses', v_token.uses + 1, 'max_uses', v_token.max_uses), p_ip, p_now);
  RETURN QUERY SELECT v_agent, v_token.org_id, v_token.site_id, s.environment_id, s.hostname FROM sites s WHERE s.id = v_token.site_id;
END
$$;

CREATE FUNCTION waf.agents_retire(p_now timestamptz, p_after interval, p_limit integer) RETURNS integer
LANGUAGE plpgsql SECURITY INVOKER SET search_path = waf, pg_temp AS $$
DECLARE
  v_org uuid := waf.current_org();
  v_cut timestamptz := p_now - greatest(p_after, interval '1 day');
  v_count integer := 0;
  v_row record;
BEGIN
  IF v_org IS NULL THEN
    RETURN 0;
  END IF;
  FOR v_row IN
    SELECT a.id, a.org_id, a.site_id, a.name, a.join_token_id, a.enrolled_at, a.last_seen_at
    FROM waf.agents a
    WHERE a.org_id = v_org
      AND a.status = 'active'
      AND a.enrolled_at < v_cut
      AND (a.last_seen_at IS NULL OR a.last_seen_at < v_cut)
      AND NOT EXISTS (SELECT 1 FROM waf.agent_certificates c WHERE c.org_id = a.org_id AND c.agent_id = a.id AND c.not_after >= v_cut)
      AND NOT EXISTS (SELECT 1 FROM waf.usage_streams u WHERE u.org_id = a.org_id AND u.agent_id = a.id)
    ORDER BY a.enrolled_at, a.id
    LIMIT greatest(1, least(coalesce(p_limit, 1), 1000))
    FOR UPDATE OF a SKIP LOCKED
  LOOP
    DELETE FROM waf.agents WHERE id = v_row.id;
    INSERT INTO waf.audit_log (org_id, actor_type, actor_id, action, target_type, target_id, summary, at)
    VALUES (v_row.org_id, 'system', 'agent-cleanup', 'agent.expire', 'agent', v_row.id::text,
      jsonb_build_object('site_id', v_row.site_id, 'name', v_row.name, 'join_token_id', v_row.join_token_id, 'enrolled_at', v_row.enrolled_at, 'last_seen_at', v_row.last_seen_at), p_now);
    v_count := v_count + 1;
  END LOOP;
  RETURN v_count;
END
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA waf FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA waf TO waf_app;

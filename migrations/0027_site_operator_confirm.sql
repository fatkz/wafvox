ALTER TABLE waf.sites DROP CONSTRAINT sites_verification_method_check;
ALTER TABLE waf.sites ADD CONSTRAINT sites_verification_method_check
  CHECK (verification_method IN ('none', 'dns_txt', 'http_file', 'local_demo', 'operator'));

CREATE FUNCTION waf.site_confirm(p_now timestamptz, p_hostname text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_hostname text := lower(p_hostname);
  v_ids uuid[];
  v_site sites%ROWTYPE;
BEGIN
  IF waf.current_account() IS NOT NULL OR waf.current_org() IS NOT NULL THEN
    RETURN 'refused';
  END IF;
  SELECT array_agg(c.id) INTO v_ids FROM (
    SELECT s.id FROM sites s WHERE s.hostname = v_hostname AND s.verified_at IS NULL ORDER BY s.id FOR UPDATE
  ) c;
  IF v_ids IS NULL THEN
    IF EXISTS (SELECT 1 FROM sites s WHERE s.hostname = v_hostname) THEN
      RETURN 'already';
    END IF;
    RETURN 'unknown';
  END IF;
  IF cardinality(v_ids) > 1 THEN
    RETURN 'ambiguous';
  END IF;
  UPDATE sites s SET verified_at = p_now, verification_method = 'operator'
  WHERE s.id = v_ids[1] AND s.verified_at IS NULL
  RETURNING s.* INTO v_site;
  IF NOT FOUND THEN
    RETURN 'already';
  END IF;
  INSERT INTO audit_log (org_id, actor_type, actor_id, action, target_type, target_id, summary, at)
  VALUES (v_site.org_id, 'system', 'operator', 'site.verify', 'site', v_site.id::text, jsonb_build_object('method', 'operator', 'hostname', v_site.hostname), p_now);
  RETURN 'confirmed';
END
$$;

REVOKE ALL ON FUNCTION waf.site_confirm(timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION waf.site_confirm(timestamptz, text) TO waf_app;

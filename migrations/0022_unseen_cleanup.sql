CREATE FUNCTION waf.unseen_cleanup(p_now timestamptz, p_keep interval) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_cutoff timestamptz;
  v_removed bigint;
BEGIN
  IF waf.current_org() IS NOT NULL OR waf.current_account() IS NOT NULL THEN
    RETURN 0;
  END IF;
  IF p_keep IS NULL OR p_keep < interval '1 day' THEN
    RAISE EXCEPTION 'retention must be at least one day';
  END IF;
  v_cutoff := least(p_now, now()) - p_keep;
  DELETE FROM unseen_losses l WHERE l.since < v_cutoff;
  DELETE FROM unseen_requests u WHERE u.last_seen < v_cutoff;
  GET DIAGNOSTICS v_removed = ROW_COUNT;
  RETURN v_removed;
END
$$;

REVOKE ALL ON FUNCTION waf.unseen_cleanup(timestamptz, interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION waf.unseen_cleanup(timestamptz, interval) TO waf_app;

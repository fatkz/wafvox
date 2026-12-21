ALTER TABLE waf.alert_endpoints ADD COLUMN kind text NOT NULL DEFAULT 'webhook' CHECK (kind IN ('webhook', 'slack', 'teams'));

DO $$
DECLARE
  v_name text;
BEGIN
  FOR v_name IN
    SELECT c.conname FROM pg_constraint c
    WHERE c.conrelid = 'waf.alert_deliveries'::regclass AND c.contype = 'c' AND pg_get_constraintdef(c.oid) LIKE '%channel%'
  LOOP
    EXECUTE format('ALTER TABLE waf.alert_deliveries DROP CONSTRAINT %I', v_name);
  END LOOP;
  FOR v_name IN
    SELECT c.conname FROM pg_constraint c
    WHERE c.conrelid = 'waf.alert_rules'::regclass AND c.contype = 'c' AND pg_get_constraintdef(c.oid) LIKE '%channels%'
  LOOP
    EXECUTE format('ALTER TABLE waf.alert_rules DROP CONSTRAINT %I', v_name);
  END LOOP;
END
$$;

ALTER TABLE waf.alert_deliveries ADD CONSTRAINT alert_deliveries_channel_kind CHECK (channel IN ('webhook', 'slack', 'teams', 'email'));
ALTER TABLE waf.alert_deliveries ADD CONSTRAINT alert_deliveries_channel_endpoint CHECK ((channel <> 'email') = (endpoint_id IS NOT NULL));

UPDATE waf.alert_rules SET channels = ARRAY['in_app', 'webhook', 'slack', 'teams', 'email']::text[], revision = revision + 1, updated_at = now()
WHERE is_default AND revision = 1 AND updated_by = ''
  AND channels @> ARRAY['in_app', 'webhook', 'email']::text[] AND channels <@ ARRAY['in_app', 'webhook', 'email']::text[];

ALTER TABLE waf.alert_rules ADD CONSTRAINT alert_rules_channel_list
  CHECK (cardinality(channels) BETWEEN 1 AND 5 AND channels <@ ARRAY['in_app', 'webhook', 'slack', 'teams', 'email']::text[]);

CREATE OR REPLACE FUNCTION waf.alert_claim(p_now timestamptz, p_lease interval, p_per_org integer, p_per_org_target integer, p_per_target integer, p_max_attempts integer)
RETURNS TABLE (org_id uuid, id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_seq bigint;
BEGIN
  IF waf.current_org() IS NOT NULL OR waf.current_account() IS NOT NULL THEN
    RETURN;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('waf.alert_claim', 0));
  UPDATE alert_deliveries d
  SET state = 'expired', error_class = 'deadline', finished_at = p_now, lease_until = NULL, body = NULL
  WHERE d.state = 'queued' AND d.expires_at <= p_now;
  UPDATE alert_deliveries d
  SET state = 'failed', error_class = 'lease_lost', finished_at = p_now, lease_until = NULL, body = NULL
  WHERE d.state = 'sending' AND d.lease_until <= p_now AND (d.attempts >= p_max_attempts OR d.expires_at <= p_now OR d.event = 'test');
  WITH flying AS MATERIALIZED (
    SELECT f.org_id AS org, fe.target
    FROM alert_deliveries f
    JOIN alert_endpoints fe ON fe.org_id = f.org_id AND fe.id = f.endpoint_id
    WHERE f.state = 'sending' AND f.lease_until > p_now AND f.lease_until <= p_now + interval '1 hour'
  ), busy AS MATERIALIZED (
    SELECT x.org, count(*) AS held FROM flying x GROUP BY x.org
  )
  SELECT c.seq INTO v_seq
  FROM alert_deliveries c
  JOIN organizations o ON o.id = c.org_id AND o.status <> 'deleted'
  JOIN alert_endpoints e ON e.org_id = c.org_id AND e.id = c.endpoint_id
  LEFT JOIN busy b ON b.org = c.org_id
  WHERE c.channel IN ('webhook', 'slack', 'teams')
    AND (c.state = 'queued' AND c.next_attempt_at <= p_now OR c.state = 'sending' AND c.lease_until <= p_now)
    AND coalesce(b.held, 0) < p_per_org
    AND (SELECT count(*) FROM flying x WHERE x.org = c.org_id AND x.target = e.target) < p_per_org_target
    AND (SELECT count(*) FROM flying x WHERE x.target = e.target) < p_per_target
  ORDER BY coalesce(b.held, 0), c.next_attempt_at, c.seq
  LIMIT 1;
  IF v_seq IS NULL THEN
    RETURN;
  END IF;
  RETURN QUERY
  UPDATE alert_deliveries d
  SET state = 'sending', attempts = d.attempts + 1, lease_until = p_now + p_lease
  WHERE d.seq = v_seq
  RETURNING d.org_id, d.id;
END
$$;

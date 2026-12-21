CREATE FUNCTION waf.staff_health(p_now timestamptz, p_seen interval, p_expiry interval, p_recent interval)
RETURNS TABLE (
  organizations_active bigint, organizations_suspended bigint, organizations_deleted bigint,
  agents_active bigint, agents_seen bigint, certificates_expiring bigint,
  deliveries_queued bigint, deliveries_sending bigint, deliveries_failed bigint,
  gaps_open bigint, usage_rows bigint,
  review_halted bigint, review_queued bigint, review_reviewing bigint
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM platform_staff p WHERE p.user_id = waf.current_account()) THEN
    RETURN;
  END IF;
  RETURN QUERY
  SELECT o.active, o.suspended, o.deleted, a.active, a.seen, a.expiring, d.queued, d.sending, f.failed, g.unclosed, u.minute_rows, h.halted, q.queued, q.reviewing
  FROM (
    SELECT count(*) FILTER (WHERE x.status = 'active') AS active, count(*) FILTER (WHERE x.status = 'suspended') AS suspended, count(*) FILTER (WHERE x.status = 'deleted') AS deleted
    FROM organizations x
  ) o
  CROSS JOIN (
    SELECT count(*) AS active, count(*) FILTER (WHERE x.last_seen_at >= p_now - p_seen) AS seen, count(*) FILTER (WHERE c.ends > p_now AND c.ends <= p_now + p_expiry) AS expiring
    FROM agents x
    LEFT JOIN LATERAL (
      SELECT max(k.not_after) AS ends FROM agent_certificates k WHERE k.org_id = x.org_id AND k.agent_id = x.id AND k.revoked_at IS NULL
    ) c ON true
    WHERE x.status = 'active'
  ) a
  CROSS JOIN (
    SELECT count(*) FILTER (WHERE x.state = 'queued') AS queued, count(*) FILTER (WHERE x.state = 'sending') AS sending
    FROM alert_deliveries x WHERE x.state IN ('queued', 'sending')
  ) d
  CROSS JOIN (
    SELECT count(*) AS failed FROM alert_deliveries x WHERE x.state NOT IN ('queued', 'sending') AND x.finished_at >= p_now - p_recent AND x.state = 'failed'
  ) f
  CROSS JOIN (
    SELECT count(*) AS unclosed FROM usage_gaps x WHERE x.closed_at IS NULL
  ) g
  CROSS JOIN (
    SELECT coalesce(sum(m.found), 0)::bigint AS minute_rows
    FROM organizations x
    CROSS JOIN LATERAL (SELECT count(*) AS found FROM usage_minutes r WHERE r.org_id = x.id AND r.minute >= p_now - p_recent) m
  ) u
  CROSS JOIN (
    SELECT count(*) AS halted FROM ai_health x WHERE x.halted
  ) h
  CROSS JOIN (
    SELECT count(*) FILTER (WHERE x.state = 'queued') AS queued, count(*) FILTER (WHERE x.state = 'reviewing') AS reviewing
    FROM ai_samples x WHERE x.state IN ('queued', 'reviewing')
  ) q;
END
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA waf FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA waf TO waf_app;

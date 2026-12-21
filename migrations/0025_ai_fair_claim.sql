DROP FUNCTION waf.ai_claim(timestamptz, interval);

CREATE SEQUENCE waf.ai_turn;

ALTER TABLE waf.ai_samples ADD COLUMN turn bigint NOT NULL DEFAULT 0 CHECK (turn >= 0);

CREATE INDEX ai_samples_ready ON waf.ai_samples (org_id, received_at, seq) WHERE state IN ('queued', 'reviewing');
CREATE INDEX ai_samples_leased ON waf.ai_samples (org_id, lease_until) WHERE state = 'reviewing';
CREATE INDEX ai_samples_turn ON waf.ai_samples (org_id, turn DESC);

CREATE FUNCTION waf.ai_claim(p_now timestamptz, p_lease interval, p_skip uuid[] DEFAULT '{}')
RETURNS TABLE (org_id uuid, id text)
LANGUAGE sql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  WITH RECURSIVE waiting AS (
    (SELECT q.org_id FROM ai_samples q WHERE q.state IN ('queued', 'reviewing') ORDER BY q.org_id LIMIT 1)
    UNION ALL
    SELECT (SELECT q.org_id FROM ai_samples q WHERE q.state IN ('queued', 'reviewing') AND q.org_id > w.org_id ORDER BY q.org_id LIMIT 1)
    FROM waiting w
    WHERE w.org_id IS NOT NULL
  ), pick AS (
    SELECT head.seq
    FROM waiting w
    CROSS JOIN LATERAL (
      SELECT c.seq, c.received_at FROM ai_samples c
      WHERE c.org_id = w.org_id AND c.state IN ('queued', 'reviewing') AND (c.state = 'queued' OR c.lease_until <= p_now)
        AND c.received_at <= p_now
      ORDER BY c.received_at, c.seq
      LIMIT 1
      FOR UPDATE OF c SKIP LOCKED
    ) head
    WHERE w.org_id IS NOT NULL AND w.org_id <> ALL (coalesce(p_skip, '{}'::uuid[]))
      AND NOT EXISTS (SELECT 1 FROM ai_health h WHERE h.org_id = w.org_id AND h.paused_until > p_now)
    ORDER BY (SELECT count(*) FROM ai_samples l WHERE l.org_id = w.org_id AND l.state = 'reviewing' AND l.lease_until > p_now),
      (SELECT coalesce(max(t.turn), 0) FROM ai_samples t WHERE t.org_id = w.org_id),
      head.received_at, head.seq
    LIMIT 1
  )
  UPDATE ai_samples s
  SET state = 'reviewing', attempts = s.attempts + 1, lease_until = p_now + p_lease, turn = nextval('waf.ai_turn')
  FROM pick
  WHERE s.seq = pick.seq
  RETURNING s.org_id, s.id
$$;

REVOKE ALL ON FUNCTION waf.ai_claim(timestamptz, interval, uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION waf.ai_claim(timestamptz, interval, uuid[]) TO waf_app;

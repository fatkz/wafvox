CREATE TABLE waf.mail_settings (
  org_id uuid PRIMARY KEY REFERENCES waf.organizations (id) ON DELETE CASCADE,
  host text NOT NULL CHECK (char_length(host) BETWEEN 1 AND 253),
  port integer NOT NULL CHECK (port IN (25, 465, 587, 2525)),
  security text NOT NULL CHECK (security IN ('starttls', 'tls', 'none')),
  username text NOT NULL DEFAULT '' CHECK (char_length(username) <= 254),
  sealed_password bytea CHECK (sealed_password IS NULL OR octet_length(sealed_password) BETWEEN 29 AND 2048),
  from_address text NOT NULL CHECK (char_length(from_address) BETWEEN 3 AND 254),
  from_name text NOT NULL DEFAULT '' CHECK (char_length(from_name) <= 100),
  revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  updated_by uuid REFERENCES waf.users (id) ON DELETE SET NULL,
  updated_at timestamptz NOT NULL
);

ALTER TABLE waf.mail_settings ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant ON waf.mail_settings TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());

GRANT SELECT, INSERT, UPDATE, DELETE ON waf.mail_settings TO waf_app;

ALTER TABLE waf.mailbox
  ADD COLUMN org_id uuid REFERENCES waf.organizations (id) ON DELETE SET NULL,
  ADD COLUMN server_org uuid REFERENCES waf.organizations (id) ON DELETE SET NULL,
  ADD COLUMN state text NOT NULL DEFAULT 'stored' CHECK (state IN ('stored', 'queued', 'sent', 'failed')),
  ADD COLUMN attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
  ADD COLUMN next_attempt_at timestamptz,
  ADD COLUMN last_attempt_at timestamptz,
  ADD COLUMN sent_at timestamptz,
  ADD COLUMN last_error text NOT NULL DEFAULT '' CHECK (char_length(last_error) <= 40),
  ADD CONSTRAINT mailbox_queue_check CHECK (state <> 'queued' OR next_attempt_at IS NOT NULL);

CREATE INDEX mailbox_due ON waf.mailbox (next_attempt_at, id) WHERE state = 'queued';
CREATE INDEX mailbox_server ON waf.mailbox (server_org, last_attempt_at DESC) WHERE server_org IS NOT NULL;

DROP FUNCTION waf.mail_put(text, text, text, text);

CREATE FUNCTION waf.mail_server_for(p_org uuid, p_recipient text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT CASE WHEN p_org IS NOT NULL THEN (
    SELECT s.org_id FROM mail_settings s JOIN organizations o ON o.id = s.org_id
    WHERE s.org_id = p_org AND o.status <> 'deleted'
  ) ELSE (
    SELECT m.org_id FROM users u
    JOIN memberships m ON m.user_id = u.id
    JOIN organizations o ON o.id = m.org_id
    JOIN mail_settings s ON s.org_id = m.org_id
    WHERE u.email = lower(p_recipient) AND o.status <> 'deleted'
    ORDER BY m.created_at, m.org_id LIMIT 1
  ) END
$$;

CREATE FUNCTION waf.mail_put(p_now timestamptz, p_org uuid, p_recipient text, p_kind text, p_subject text, p_body text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
DECLARE
  v_server uuid;
  v_id bigint;
BEGIN
  IF p_org IS NOT NULL AND waf.current_org() IS NOT NULL AND p_org <> waf.current_org() THEN
    RAISE EXCEPTION 'mail organization does not match the current organization' USING ERRCODE = '42501';
  END IF;
  v_server := waf.mail_server_for(p_org, p_recipient);
  INSERT INTO mailbox (recipient, kind, subject, body, org_id, server_org, state, next_attempt_at)
  VALUES (lower(p_recipient), p_kind, p_subject, p_body, p_org, v_server, CASE WHEN v_server IS NULL THEN 'stored' ELSE 'queued' END, CASE WHEN v_server IS NULL THEN NULL ELSE p_now END)
  RETURNING id INTO v_id;
  RETURN v_id;
END
$$;

CREATE FUNCTION waf.mail_claim(p_now timestamptz, p_lease interval)
RETURNS TABLE (id bigint, server_org uuid, recipient text, kind text, subject text, body text, attempts integer)
LANGUAGE sql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  UPDATE mailbox m SET attempts = m.attempts + 1, next_attempt_at = p_now + p_lease
  FROM (
    SELECT c.id FROM mailbox c
    WHERE c.state = 'queued' AND c.next_attempt_at <= p_now AND c.attempts < 5
      AND waf.current_account() IS NULL AND waf.current_org() IS NULL
    ORDER BY c.next_attempt_at, c.id LIMIT 1 FOR UPDATE SKIP LOCKED
  ) due
  WHERE m.id = due.id
  RETURNING m.id,
    CASE WHEN EXISTS (SELECT 1 FROM organizations o WHERE o.id = m.server_org AND o.status <> 'deleted') THEN m.server_org END,
    m.recipient, m.kind, m.subject, m.body, m.attempts
$$;

CREATE FUNCTION waf.mail_settle(p_now timestamptz, p_id bigint, p_attempt integer, p_state text, p_code text, p_next timestamptz) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  UPDATE mailbox SET
    state = p_state,
    last_error = CASE WHEN p_state = 'stored' THEN last_error ELSE p_code END,
    attempts = CASE WHEN p_state = 'stored' THEN attempts - 1 ELSE attempts END,
    last_attempt_at = CASE WHEN p_state = 'stored' THEN last_attempt_at ELSE p_now END,
    sent_at = CASE WHEN p_state = 'sent' THEN p_now END,
    next_attempt_at = CASE WHEN p_state = 'queued' THEN p_next END
  WHERE id = p_id AND attempts = p_attempt AND state = 'queued'
    AND waf.current_account() IS NULL AND waf.current_org() IS NULL
  RETURNING true
$$;

CREATE FUNCTION waf.mail_unqueue(p_org uuid) RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  WITH moved AS (
    UPDATE mailbox SET state = 'stored', next_attempt_at = NULL
    WHERE server_org = p_org AND state = 'queued' AND p_org = waf.current_org()
    RETURNING 1
  )
  SELECT count(*) FROM moved
$$;

CREATE FUNCTION waf.mail_record(p_now timestamptz, p_org uuid, p_recipient text, p_subject text, p_body text, p_state text, p_code text) RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  INSERT INTO mailbox (recipient, kind, subject, body, org_id, server_org, state, attempts, last_attempt_at, sent_at, last_error)
  SELECT lower(p_recipient), 'test', p_subject, p_body, p_org, p_org, p_state, 1, p_now, CASE WHEN p_state = 'sent' THEN p_now END, p_code
  WHERE p_org = waf.current_org() AND p_state IN ('sent', 'failed')
  RETURNING id
$$;

CREATE FUNCTION waf.mail_status(p_org uuid)
RETURNS TABLE (last_state text, last_at timestamptz, last_code text, queued bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT latest.state, latest.at, latest.code,
    (SELECT count(*) FROM mailbox q WHERE q.server_org = p_org AND q.state = 'queued')
  FROM (SELECT 1) one
  LEFT JOIN LATERAL (
    SELECT CASE WHEN m.state = 'sent' THEN 'sent' ELSE 'failed' END AS state, m.last_attempt_at AS at, m.last_error AS code
    FROM mailbox m WHERE m.server_org = p_org AND m.last_attempt_at IS NOT NULL
    ORDER BY m.last_attempt_at DESC, m.id DESC LIMIT 1
  ) latest ON true
  WHERE p_org = waf.current_org()
$$;

CREATE FUNCTION waf.mail_delivery(p_recipient text, p_limit integer)
RETURNS TABLE (id bigint, kind text, subject text, org_id uuid, server_org uuid, state text, attempts integer, last_error text, sent_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = waf, pg_temp AS $$
  SELECT m.id, m.kind, m.subject, m.org_id, m.server_org, m.state, m.attempts, m.last_error, m.sent_at FROM mailbox m
  WHERE m.recipient = lower(p_recipient) ORDER BY m.id DESC LIMIT LEAST(GREATEST(p_limit, 1), 100)
$$;

REVOKE ALL ON FUNCTION waf.mail_server_for(uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION waf.mail_put(timestamptz, uuid, text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION waf.mail_claim(timestamptz, interval) FROM PUBLIC;
REVOKE ALL ON FUNCTION waf.mail_settle(timestamptz, bigint, integer, text, text, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION waf.mail_unqueue(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION waf.mail_record(timestamptz, uuid, text, text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION waf.mail_status(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION waf.mail_delivery(text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION waf.mail_put(timestamptz, uuid, text, text, text, text) TO waf_app;
GRANT EXECUTE ON FUNCTION waf.mail_claim(timestamptz, interval) TO waf_app;
GRANT EXECUTE ON FUNCTION waf.mail_settle(timestamptz, bigint, integer, text, text, timestamptz) TO waf_app;
GRANT EXECUTE ON FUNCTION waf.mail_unqueue(uuid) TO waf_app;
GRANT EXECUTE ON FUNCTION waf.mail_record(timestamptz, uuid, text, text, text, text, text) TO waf_app;
GRANT EXECUTE ON FUNCTION waf.mail_status(uuid) TO waf_app;
GRANT EXECUTE ON FUNCTION waf.mail_delivery(text, integer) TO waf_app;

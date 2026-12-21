CREATE INDEX events_org_session ON waf.events (org_id, session_ref, at DESC, id DESC) WHERE session_ref <> '';

CREATE INDEX audit_log_policy ON waf.audit_log (org_id, at DESC) WHERE target_type = 'policy_version';

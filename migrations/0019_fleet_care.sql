ALTER TABLE waf.alert_rules DROP CONSTRAINT alert_rules_kind_check;
ALTER TABLE waf.alert_rules ADD CONSTRAINT alert_rules_kind_check CHECK (kind IN (
  'agent_silent', 'agent_certificate_expiring', 'traffic_surge', 'refusal_series', 'usage_gap', 'usage_conflict',
  'usage_storage_full', 'usage_epoch_change', 'events_dropped', 'spend_cap', 'task_backlog', 'restriction_stuck', 'refusal_disputed',
  'task_ownerless', 'response_withheld'));

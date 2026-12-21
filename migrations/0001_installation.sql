CREATE TABLE waf.installation (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  install_id uuid NOT NULL DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO waf.installation DEFAULT VALUES;

GRANT SELECT ON waf.installation TO waf_app;

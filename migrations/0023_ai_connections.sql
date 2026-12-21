ALTER TABLE waf.ai_settings DROP CONSTRAINT ai_settings_provider_check;
ALTER TABLE waf.ai_settings ADD CONSTRAINT ai_settings_provider_check CHECK (provider IN ('local', 'celeris', 'openai_compatible'));

CREATE TABLE waf.ai_connections (
  org_id uuid NOT NULL REFERENCES waf.organizations (id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('celeris', 'openai_compatible')),
  incarnation bigint GENERATED ALWAYS AS IDENTITY,
  address text NOT NULL DEFAULT '' CHECK (char_length(address) <= 512),
  decision_model text NOT NULL DEFAULT '' CHECK (char_length(decision_model) <= 100),
  draft_model text NOT NULL DEFAULT '' CHECK (char_length(draft_model) <= 100),
  input_price_nano bigint NOT NULL DEFAULT 0 CHECK (input_price_nano BETWEEN 0 AND 1000000000000000),
  output_price_nano bigint NOT NULL DEFAULT 0 CHECK (output_price_nano BETWEEN 0 AND 1000000000000000),
  sealed_key bytea CHECK (sealed_key IS NULL OR octet_length(sealed_key) BETWEEN 29 AND 2048),
  key_updated_at timestamptz,
  key_updated_by uuid REFERENCES waf.users (id),
  revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  updated_by uuid REFERENCES waf.users (id),
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (org_id, kind),
  UNIQUE (incarnation),
  CHECK ((sealed_key IS NULL) = (key_updated_at IS NULL)),
  CHECK (kind <> 'celeris' OR (address = '' AND decision_model = '' AND draft_model = '' AND sealed_key IS NOT NULL)),
  CHECK (kind <> 'openai_compatible' OR (address LIKE 'https://%' AND decision_model <> '' AND draft_model <> ''))
);

ALTER TABLE waf.ai_connections ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant ON waf.ai_connections TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());

GRANT SELECT, INSERT, UPDATE, DELETE ON waf.ai_connections TO waf_app;

CREATE TABLE waf.unseen_requests (
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  method text NOT NULL CHECK (method IN ('GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS')),
  path text NOT NULL CHECK (char_length(path) BETWEEN 1 AND 2048),
  hits bigint NOT NULL CHECK (hits > 0),
  shape jsonb NOT NULL CHECK (pg_column_size(shape) <= 16384),
  first_seen timestamptz NOT NULL,
  last_seen timestamptz NOT NULL,
  PRIMARY KEY (org_id, site_id, method, path),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

CREATE INDEX unseen_requests_recent ON waf.unseen_requests (site_id, last_seen DESC);

CREATE TABLE waf.unseen_losses (
  org_id uuid NOT NULL,
  site_id uuid NOT NULL,
  dropped bigint NOT NULL DEFAULT 0 CHECK (dropped >= 0),
  overflow bigint NOT NULL DEFAULT 0 CHECK (overflow >= 0),
  skipped bigint NOT NULL DEFAULT 0 CHECK (skipped >= 0),
  since timestamptz NOT NULL,
  PRIMARY KEY (org_id, site_id),
  FOREIGN KEY (org_id, site_id) REFERENCES waf.sites (org_id, id) ON DELETE CASCADE
);

ALTER TABLE waf.unseen_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE waf.unseen_losses ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant ON waf.unseen_requests TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());
CREATE POLICY tenant ON waf.unseen_losses TO waf_app USING (org_id = waf.current_org()) WITH CHECK (org_id = waf.current_org());

GRANT SELECT, INSERT, UPDATE, DELETE ON waf.unseen_requests, waf.unseen_losses TO waf_app;

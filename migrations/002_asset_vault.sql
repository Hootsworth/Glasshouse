-- Private Asset Vault tables and tenant/project RLS. Apply with the migration role after 001_security_foundation.sql.
-- Application roles (glasshouse_app) must not own these tables or hold BYPASSRLS.

CREATE TABLE assets (
  id uuid NOT NULL,
  organization_id uuid NOT NULL,
  project_id uuid NOT NULL,
  owner_id uuid NOT NULL REFERENCES users(id),
  media_type text NOT NULL CHECK (media_type IN ('text/plain', 'text/markdown', 'text/csv', 'application/json', 'application/pdf')),
  classification text NOT NULL CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
  status text NOT NULL CHECK (status IN ('quarantined', 'available', 'rejected', 'deleted')),
  current_version integer NOT NULL CHECK (current_version >= 1),
  retention_days integer CHECK (retention_days IS NULL OR (retention_days >= 1 AND retention_days <= 36500)),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz,
  PRIMARY KEY (organization_id, project_id, id),
  FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id) ON DELETE CASCADE,
  CHECK ((status = 'deleted') = (deleted_at IS NOT NULL))
);

CREATE TABLE asset_versions (
  organization_id uuid NOT NULL,
  project_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  version integer NOT NULL CHECK (version >= 1),
  media_type text NOT NULL CHECK (media_type IN ('text/plain', 'text/markdown', 'text/csv', 'application/json', 'application/pdf')),
  size_bytes integer NOT NULL CHECK (size_bytes > 0),
  checksum_sha256 text NOT NULL CHECK (checksum_sha256 ~ '^[0-9a-f]{64}$'),
  status text NOT NULL CHECK (status IN ('quarantined', 'available', 'rejected', 'deleted')),
  object_key text NOT NULL UNIQUE,
  encryption_algorithm text NOT NULL CHECK (encryption_algorithm IN ('AES-256-GCM')),
  encryption_nonce text NOT NULL,
  encryption_tag text NOT NULL,
  wrapped_data_key jsonb NOT NULL,
  key_version text NOT NULL,
  scan_engine text,
  scan_verdict text CHECK (scan_verdict IS NULL OR scan_verdict IN ('clean', 'infected', 'error')),
  scanned_at timestamptz,
  created_by uuid NOT NULL REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz,
  PRIMARY KEY (organization_id, project_id, asset_id, version),
  FOREIGN KEY (organization_id, project_id, asset_id) REFERENCES assets(organization_id, project_id, id) ON DELETE CASCADE,
  CHECK ((status = 'deleted') = (deleted_at IS NOT NULL))
);

CREATE INDEX assets_project_status ON assets (organization_id, project_id, status, created_at DESC);
CREATE INDEX asset_versions_key_version ON asset_versions (organization_id, key_version) WHERE status <> 'deleted';

ALTER TABLE assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE assets FORCE ROW LEVEL SECURITY;
CREATE POLICY assets_project_isolation ON assets
  USING (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = assets.organization_id
      AND m.project_id = assets.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
  ))
  WITH CHECK (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = assets.organization_id
      AND m.project_id = assets.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role IN ('owner', 'administrator', 'developer')
  ));

ALTER TABLE asset_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE asset_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY asset_versions_project_isolation ON asset_versions
  USING (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = asset_versions.organization_id
      AND m.project_id = asset_versions.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
  ))
  WITH CHECK (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = asset_versions.organization_id
      AND m.project_id = asset_versions.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role IN ('owner', 'administrator', 'developer')
  ));

GRANT SELECT, INSERT, UPDATE ON assets, asset_versions TO glasshouse_app;
REVOKE DELETE, TRUNCATE ON assets, asset_versions FROM glasshouse_app;

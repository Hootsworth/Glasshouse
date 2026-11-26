-- Phase 2 IP Intelligence tables (knowledge_units and knowledge_edges) with composite tenant FKs and FORCE RLS.
-- Apply with the migration role after 001_security_foundation.sql, 002_asset_vault.sql, and 003_identity_and_sessions.sql.
-- Sensitive content in normalized_data is intentionally unindexed.

CREATE TABLE knowledge_units (
  id uuid NOT NULL,
  organization_id uuid NOT NULL,
  project_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  version integer NOT NULL CHECK (version >= 1),
  kind text NOT NULL CHECK (kind IN ('section', 'passage', 'code_block', 'record', 'attribute', 'entity', 'event', 'constraint')),
  normalized_data jsonb NOT NULL,
  sensitivity text NOT NULL CHECK (sensitivity IN ('public', 'internal', 'confidential', 'restricted')),
  categories text[] NOT NULL DEFAULT '{}',
  evidence jsonb NOT NULL DEFAULT '[]'::jsonb,
  confidence double precision NOT NULL CHECK (confidence > 0 AND confidence <= 1),
  source_locator jsonb NOT NULL,
  provenance jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz,
  PRIMARY KEY (organization_id, project_id, id),
  FOREIGN KEY (organization_id, project_id, asset_id, version)
    REFERENCES asset_versions(organization_id, project_id, asset_id, version) ON DELETE CASCADE
);

CREATE TABLE knowledge_edges (
  id uuid NOT NULL,
  organization_id uuid NOT NULL,
  project_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  version integer NOT NULL CHECK (version >= 1),
  source_unit_id uuid NOT NULL,
  relation text NOT NULL CHECK (relation IN ('contains', 'references', 'depends_on', 'mentions', 'precedes')),
  target_unit_id uuid NOT NULL,
  confidence double precision NOT NULL CHECK (confidence > 0 AND confidence <= 1),
  provenance jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz,
  PRIMARY KEY (organization_id, project_id, id),
  CHECK (source_unit_id <> target_unit_id),
  FOREIGN KEY (organization_id, project_id, asset_id, version)
    REFERENCES asset_versions(organization_id, project_id, asset_id, version) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, project_id, source_unit_id)
    REFERENCES knowledge_units(organization_id, project_id, id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, project_id, target_unit_id)
    REFERENCES knowledge_units(organization_id, project_id, id) ON DELETE CASCADE
);

-- Metadata-only indexes; normalized_data is intentionally not indexed.
CREATE INDEX knowledge_units_asset_version_active
  ON knowledge_units (organization_id, project_id, asset_id, version)
  WHERE deleted_at IS NULL;

CREATE INDEX knowledge_units_project_sensitivity
  ON knowledge_units (organization_id, project_id, sensitivity, kind)
  WHERE deleted_at IS NULL;

CREATE INDEX knowledge_edges_asset_version_active
  ON knowledge_edges (organization_id, project_id, asset_id, version)
  WHERE deleted_at IS NULL;

ALTER TABLE knowledge_units ENABLE ROW LEVEL SECURITY;
ALTER TABLE knowledge_units FORCE ROW LEVEL SECURITY;
CREATE POLICY knowledge_units_project_isolation ON knowledge_units
  USING (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = knowledge_units.organization_id
      AND m.project_id = knowledge_units.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
  ))
  WITH CHECK (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = knowledge_units.organization_id
      AND m.project_id = knowledge_units.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role IN ('owner', 'administrator', 'developer')
  ));

ALTER TABLE knowledge_edges ENABLE ROW LEVEL SECURITY;
ALTER TABLE knowledge_edges FORCE ROW LEVEL SECURITY;
CREATE POLICY knowledge_edges_project_isolation ON knowledge_edges
  USING (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = knowledge_edges.organization_id
      AND m.project_id = knowledge_edges.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
  ))
  WITH CHECK (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = knowledge_edges.organization_id
      AND m.project_id = knowledge_edges.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role IN ('owner', 'administrator', 'developer')
  ));

GRANT SELECT, INSERT, UPDATE ON knowledge_units, knowledge_edges TO glasshouse_app;
REVOKE DELETE, TRUNCATE ON knowledge_units, knowledge_edges FROM glasshouse_app;

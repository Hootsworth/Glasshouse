-- Phase 3 & 4 tables: tasks, disclosure_receipts, temporary_mappings, provider_configs.
-- Apply with the migration role after 001..004.
-- disclosure_receipts never store raw transformed content; provider_configs store secret references only.

CREATE TABLE tasks (
  id uuid NOT NULL,
  organization_id uuid NOT NULL,
  project_id uuid NOT NULL,
  requester_id uuid NOT NULL REFERENCES users(id),
  status text NOT NULL CHECK (status IN ('planned', 'approval_required', 'insufficient_information', 'blocked', 'completed', 'failed')),
  operation text NOT NULL CHECK (operation IN ('structure_outline', 'risk_summary', 'entity_analysis', 'selective_review', 'verbatim_edit')),
  policy_version text NOT NULL,
  provider_id text,
  model_id text,
  disclosure_level text NOT NULL CHECK (disclosure_level IN ('structural', 'abstracted', 'pseudonymized', 'selective', 'original')),
  decision_code text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  PRIMARY KEY (organization_id, project_id, id),
  FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE disclosure_receipts (
  id uuid NOT NULL,
  task_id uuid NOT NULL,
  organization_id uuid NOT NULL,
  project_id uuid NOT NULL,
  transformation_types text[] NOT NULL DEFAULT '{}',
  categories_used text[] NOT NULL DEFAULT '{}',
  categories_withheld text[] NOT NULL DEFAULT '{}',
  validation_result text NOT NULL CHECK (validation_result IN ('passed', 'failed', 'skipped')),
  metadata_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, project_id, id),
  UNIQUE (organization_id, project_id, task_id),
  FOREIGN KEY (organization_id, project_id, task_id)
    REFERENCES tasks(organization_id, project_id, id) ON DELETE CASCADE
);

CREATE TABLE temporary_mappings (
  task_id uuid NOT NULL,
  organization_id uuid NOT NULL,
  project_id uuid NOT NULL,
  encryption_algorithm text NOT NULL CHECK (encryption_algorithm IN ('AES-256-GCM')),
  encryption_nonce text NOT NULL,
  encryption_tag text NOT NULL,
  wrapped_data_key jsonb NOT NULL,
  mapping_ciphertext text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (organization_id, project_id, task_id),
  CHECK (expires_at > created_at),
  FOREIGN KEY (organization_id, project_id, task_id)
    REFERENCES tasks(organization_id, project_id, id) ON DELETE CASCADE
);

CREATE TABLE provider_configs (
  id uuid NOT NULL,
  organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  provider text NOT NULL,
  region text NOT NULL,
  enabled boolean NOT NULL DEFAULT true,
  model_allowlist text[] NOT NULL,
  secret_reference text NOT NULL,
  terms_evidence jsonb NOT NULL,
  retention_claim text NOT NULL CHECK (retention_claim IN ('zero_data_retention', 'ephemeral_abuse_window', 'retained_by_default', 'unknown')),
  training_claim text NOT NULL CHECK (training_claim IN ('no_training', 'opt_out_training', 'may_train', 'unknown')),
  zdr_evidence jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, id),
  UNIQUE (organization_id, provider)
);

CREATE INDEX tasks_project_created ON tasks (organization_id, project_id, created_at DESC);
CREATE INDEX temporary_mappings_expiry ON temporary_mappings (expires_at);

ALTER TABLE tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE tasks FORCE ROW LEVEL SECURITY;
CREATE POLICY tasks_project_isolation ON tasks
  USING (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = tasks.organization_id
      AND m.project_id = tasks.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
  ))
  WITH CHECK (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = tasks.organization_id
      AND m.project_id = tasks.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role IN ('owner', 'administrator', 'developer', 'analyst')
  ));

ALTER TABLE disclosure_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE disclosure_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY disclosure_receipts_project_isolation ON disclosure_receipts
  USING (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = disclosure_receipts.organization_id
      AND m.project_id = disclosure_receipts.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
  ))
  WITH CHECK (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = disclosure_receipts.organization_id
      AND m.project_id = disclosure_receipts.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role IN ('owner', 'administrator', 'developer', 'analyst')
  ));

ALTER TABLE temporary_mappings ENABLE ROW LEVEL SECURITY;
ALTER TABLE temporary_mappings FORCE ROW LEVEL SECURITY;
CREATE POLICY temporary_mappings_project_isolation ON temporary_mappings
  USING (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = temporary_mappings.organization_id
      AND m.project_id = temporary_mappings.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role IN ('owner', 'administrator', 'developer', 'analyst')
  ))
  WITH CHECK (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = temporary_mappings.organization_id
      AND m.project_id = temporary_mappings.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role IN ('owner', 'administrator', 'developer', 'analyst')
  ));

ALTER TABLE provider_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE provider_configs FORCE ROW LEVEL SECURITY;
CREATE POLICY provider_configs_org_isolation ON provider_configs
  USING (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = provider_configs.organization_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
  ))
  WITH CHECK (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = provider_configs.organization_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role IN ('owner', 'administrator')
  ));

GRANT SELECT, INSERT, UPDATE ON tasks, disclosure_receipts, temporary_mappings, provider_configs TO glasshouse_app;
GRANT DELETE ON temporary_mappings TO glasshouse_app;
REVOKE DELETE, TRUNCATE ON tasks, disclosure_receipts, provider_configs FROM glasshouse_app;
REVOKE TRUNCATE ON temporary_mappings FROM glasshouse_app;

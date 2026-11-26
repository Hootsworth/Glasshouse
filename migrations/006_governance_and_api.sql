-- Phase 8 & 9 tables: policies, deletion_jobs, idempotency_records, webhook_endpoints, webhook_deliveries.
-- Apply with the migration role after 001..005.
-- Stores metadata, immutable policy versions, idempotency fingerprints, and webhook secret hashes only.

CREATE TABLE policies (
  id uuid NOT NULL,
  organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id uuid,
  scope_type text NOT NULL CHECK (scope_type IN ('organization', 'project', 'asset', 'task')),
  scope_id text NOT NULL,
  version text NOT NULL,
  policy_json jsonb NOT NULL,
  created_by uuid NOT NULL REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, id),
  UNIQUE (organization_id, scope_type, scope_id),
  FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE deletion_jobs (
  id uuid NOT NULL,
  organization_id uuid NOT NULL,
  project_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  requested_by uuid NOT NULL REFERENCES users(id),
  status text NOT NULL CHECK (status IN ('pending', 'completed', 'partial', 'failed')),
  purged_object_count integer NOT NULL DEFAULT 0 CHECK (purged_object_count >= 0),
  pending_purge_count integer NOT NULL DEFAULT 0 CHECK (pending_purge_count >= 0),
  purged_knowledge_units integer NOT NULL DEFAULT 0 CHECK (purged_knowledge_units >= 0),
  requested_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  error_code text,
  PRIMARY KEY (organization_id, project_id, id),
  FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE idempotency_records (
  organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  actor_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  method text NOT NULL CHECK (method IN ('POST', 'PUT', 'PATCH', 'DELETE')),
  path text NOT NULL,
  idempotency_key text NOT NULL,
  request_hash text NOT NULL,
  status text NOT NULL CHECK (status IN ('in_progress', 'completed')),
  response_status integer,
  response_headers jsonb,
  response_body text,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (organization_id, actor_user_id, method, path, idempotency_key),
  CHECK (expires_at > created_at)
);

CREATE TABLE webhook_endpoints (
  id uuid NOT NULL,
  organization_id uuid NOT NULL,
  project_id uuid NOT NULL,
  url text NOT NULL,
  events text[] NOT NULL,
  signing_secret_hash text NOT NULL,
  signing_secret_preview text NOT NULL,
  active boolean NOT NULL DEFAULT true,
  created_by uuid NOT NULL REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, project_id, id),
  FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE webhook_deliveries (
  id uuid NOT NULL,
  organization_id uuid NOT NULL,
  project_id uuid NOT NULL,
  endpoint_id uuid NOT NULL,
  event_id uuid NOT NULL,
  event_type text NOT NULL,
  status text NOT NULL CHECK (status IN ('delivered', 'failed')),
  attempt_count integer NOT NULL CHECK (attempt_count >= 1),
  http_status integer,
  error_code text,
  delivered_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, project_id, id),
  FOREIGN KEY (organization_id, project_id, endpoint_id)
    REFERENCES webhook_endpoints(organization_id, project_id, id) ON DELETE CASCADE
);

CREATE INDEX policies_org_project ON policies (organization_id, project_id, updated_at DESC);
CREATE INDEX deletion_jobs_project_requested ON deletion_jobs (organization_id, project_id, requested_at DESC);
CREATE INDEX idempotency_records_expiry ON idempotency_records (expires_at);
CREATE INDEX webhook_deliveries_project_created ON webhook_deliveries (organization_id, project_id, created_at DESC);

ALTER TABLE policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE policies FORCE ROW LEVEL SECURITY;
CREATE POLICY policies_tenant_isolation ON policies
  USING (
    organization_id = glasshouse_current_org()
    AND EXISTS (
      SELECT 1 FROM project_memberships m
      WHERE m.organization_id = policies.organization_id
        AND (policies.scope_type = 'organization' OR m.project_id = policies.project_id)
        AND m.user_id = glasshouse_current_user()
        AND m.revoked_at IS NULL
    )
  )
  WITH CHECK (
    organization_id = glasshouse_current_org()
    AND EXISTS (
      SELECT 1 FROM project_memberships m
      WHERE m.organization_id = policies.organization_id
        AND (policies.scope_type = 'organization' OR m.project_id = policies.project_id)
        AND m.user_id = glasshouse_current_user()
        AND m.revoked_at IS NULL
        AND m.role IN ('owner', 'administrator')
    )
  );

ALTER TABLE deletion_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE deletion_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY deletion_jobs_project_isolation ON deletion_jobs
  USING (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = deletion_jobs.organization_id
      AND m.project_id = deletion_jobs.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
  ))
  WITH CHECK (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = deletion_jobs.organization_id
      AND m.project_id = deletion_jobs.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role IN ('owner', 'administrator')
  ));

ALTER TABLE idempotency_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE idempotency_records FORCE ROW LEVEL SECURITY;
CREATE POLICY idempotency_records_actor_isolation ON idempotency_records
  USING (
    organization_id = glasshouse_current_org()
    AND actor_user_id = glasshouse_current_user()
  )
  WITH CHECK (
    organization_id = glasshouse_current_org()
    AND actor_user_id = glasshouse_current_user()
  );

ALTER TABLE webhook_endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_endpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY webhook_endpoints_project_isolation ON webhook_endpoints
  USING (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = webhook_endpoints.organization_id
      AND m.project_id = webhook_endpoints.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
  ))
  WITH CHECK (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = webhook_endpoints.organization_id
      AND m.project_id = webhook_endpoints.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role IN ('owner', 'administrator')
  ));

ALTER TABLE webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_deliveries FORCE ROW LEVEL SECURITY;
CREATE POLICY webhook_deliveries_project_isolation ON webhook_deliveries
  USING (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = webhook_deliveries.organization_id
      AND m.project_id = webhook_deliveries.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
  ))
  WITH CHECK (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = webhook_deliveries.organization_id
      AND m.project_id = webhook_deliveries.project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role IN ('owner', 'administrator', 'developer', 'analyst')
  ));

GRANT SELECT, INSERT, UPDATE ON policies, deletion_jobs, webhook_endpoints TO glasshouse_app;
GRANT SELECT, INSERT ON webhook_deliveries TO glasshouse_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON idempotency_records TO glasshouse_app;
REVOKE DELETE, TRUNCATE ON policies, deletion_jobs, webhook_endpoints, webhook_deliveries FROM glasshouse_app;
REVOKE UPDATE ON webhook_deliveries FROM glasshouse_app;
REVOKE TRUNCATE ON idempotency_records FROM glasshouse_app;

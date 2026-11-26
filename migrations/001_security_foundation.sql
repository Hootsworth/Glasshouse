-- PostgreSQL foundation. Apply with a migration role; application roles must not own these tables.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

DO $$ BEGIN
  CREATE ROLE glasshouse_authenticator NOLOGIN NOBYPASSRLS;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
DO $$ BEGIN
  CREATE ROLE glasshouse_app NOLOGIN NOBYPASSRLS;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

CREATE TABLE organizations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  external_subject text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  disabled_at timestamptz
);

CREATE TABLE projects (
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, id)
);

CREATE TABLE project_memberships (
  organization_id uuid NOT NULL,
  project_id uuid NOT NULL,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('owner', 'administrator', 'developer', 'analyst', 'viewer')),
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  PRIMARY KEY (organization_id, project_id, user_id),
  FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE api_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash bytea NOT NULL UNIQUE,
  organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scopes text[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz
);

CREATE TABLE audit_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  request_id text NOT NULL,
  organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id uuid,
  actor_id uuid,
  action text NOT NULL,
  provider_id text,
  model_id text,
  disclosure_level text,
  policy_decision text CHECK (policy_decision IN ('allow', 'deny', 'approval_required')),
  duration_ms integer CHECK (duration_ms IS NULL OR duration_ms >= 0),
  token_usage integer CHECK (token_usage IS NULL OR token_usage >= 0),
  error_category text,
  occurred_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id)
);

CREATE INDEX api_tokens_active_lookup ON api_tokens (token_hash) WHERE revoked_at IS NULL;
CREATE INDEX memberships_user_project ON project_memberships (user_id, organization_id, project_id) WHERE revoked_at IS NULL;
CREATE INDEX audit_events_org_time ON audit_events (organization_id, occurred_at DESC);

-- Application code sets both values with SET LOCAL only after authenticating the caller.
-- These policies are defense in depth; role-aware project checks remain mandatory in the service layer.
CREATE FUNCTION glasshouse_current_org() RETURNS uuid
LANGUAGE sql STABLE AS $$ SELECT NULLIF(current_setting('glasshouse.organization_id', true), '')::uuid $$;
CREATE FUNCTION glasshouse_current_user() RETURNS uuid
LANGUAGE sql STABLE AS $$ SELECT NULLIF(current_setting('glasshouse.user_id', true), '')::uuid $$;

ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;
CREATE POLICY organizations_member_isolation ON organizations
  USING (id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = organizations.id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
  ));

ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects FORCE ROW LEVEL SECURITY;
CREATE POLICY projects_org_isolation ON projects
  USING (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = projects.organization_id
      AND m.project_id = projects.id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
  ))
  WITH CHECK (organization_id = glasshouse_current_org() AND EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = projects.organization_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role IN ('owner', 'administrator')
  ));

ALTER TABLE project_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE project_memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY memberships_org_isolation ON project_memberships
  USING (organization_id = glasshouse_current_org() AND user_id = glasshouse_current_user())
  WITH CHECK (organization_id = glasshouse_current_org() AND user_id = glasshouse_current_user());

ALTER TABLE api_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY api_tokens_org_isolation ON api_tokens
  USING (organization_id = glasshouse_current_org() AND user_id = glasshouse_current_user())
  WITH CHECK (organization_id = glasshouse_current_org() AND user_id = glasshouse_current_user());
CREATE POLICY api_tokens_auth_lookup ON api_tokens FOR SELECT TO glasshouse_authenticator USING (true);
GRANT USAGE ON SCHEMA public TO glasshouse_authenticator;
GRANT SELECT (id, token_hash, organization_id, user_id, scopes, expires_at, revoked_at)
  ON api_tokens TO glasshouse_authenticator;

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_events_org_isolation ON audit_events
  USING (organization_id = glasshouse_current_org() AND (
    actor_id = glasshouse_current_user() OR EXISTS (
      SELECT 1 FROM project_memberships m
      WHERE m.organization_id = audit_events.organization_id
        AND m.project_id = audit_events.project_id
        AND m.user_id = glasshouse_current_user()
        AND m.revoked_at IS NULL
        AND m.role IN ('owner', 'administrator')
    )
  ))
  WITH CHECK (organization_id = glasshouse_current_org() AND actor_id = glasshouse_current_user());

-- The runtime role is intentionally not a table owner and cannot bypass RLS.
GRANT USAGE ON SCHEMA public TO glasshouse_app;
GRANT SELECT ON organizations, users, projects, project_memberships, api_tokens, audit_events TO glasshouse_app;
GRANT INSERT, UPDATE ON organizations, users, projects, project_memberships, api_tokens TO glasshouse_app;
GRANT INSERT ON audit_events TO glasshouse_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM glasshouse_app;

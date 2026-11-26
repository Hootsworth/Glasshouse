-- Identity, server-side sessions, and administrative membership RLS policies.
-- Apply with a BYPASSRLS migration role after 001_security_foundation.sql and 002_asset_vault.sql.
-- glasshouse_app and glasshouse_authenticator remain NOLOGIN NOBYPASSRLS.

CREATE TABLE sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash bytea NOT NULL UNIQUE,
  organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  CHECK (expires_at > created_at)
);

CREATE INDEX sessions_active_lookup ON sessions (token_hash) WHERE revoked_at IS NULL;

ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY sessions_org_isolation ON sessions
  USING (organization_id = glasshouse_current_org() AND user_id = glasshouse_current_user())
  WITH CHECK (organization_id = glasshouse_current_org() AND user_id = glasshouse_current_user());
CREATE POLICY sessions_auth_lookup ON sessions FOR SELECT TO glasshouse_authenticator USING (true);

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
CREATE POLICY users_self_isolation ON users
  USING (id = glasshouse_current_user())
  WITH CHECK (id = glasshouse_current_user());
CREATE POLICY users_auth_lookup ON users FOR SELECT TO glasshouse_authenticator USING (true);

-- Owned by the BYPASSRLS migration role so project_memberships RLS checks do not recurse under FORCE ROW LEVEL SECURITY.
CREATE FUNCTION glasshouse_is_project_admin(target_org_id uuid, target_project_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_catalog AS $$
  SELECT EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = target_org_id
      AND m.project_id = target_project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role IN ('owner', 'administrator')
  )
$$;

CREATE FUNCTION glasshouse_is_project_owner(target_org_id uuid, target_project_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_catalog AS $$
  SELECT EXISTS (
    SELECT 1 FROM project_memberships m
    WHERE m.organization_id = target_org_id
      AND m.project_id = target_project_id
      AND m.user_id = glasshouse_current_user()
      AND m.revoked_at IS NULL
      AND m.role = 'owner'
  )
$$;

REVOKE ALL ON FUNCTION glasshouse_is_project_admin(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION glasshouse_is_project_owner(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION glasshouse_is_project_admin(uuid, uuid) TO glasshouse_app;
GRANT EXECUTE ON FUNCTION glasshouse_is_project_owner(uuid, uuid) TO glasshouse_app;

DROP POLICY memberships_org_isolation ON project_memberships;
CREATE POLICY memberships_org_isolation ON project_memberships
  USING (
    organization_id = glasshouse_current_org()
    AND (
      user_id = glasshouse_current_user()
      OR glasshouse_is_project_admin(organization_id, project_id)
    )
  )
  WITH CHECK (
    organization_id = glasshouse_current_org()
    AND (
      (user_id = glasshouse_current_user() AND revoked_at IS NOT NULL)
      OR glasshouse_is_project_owner(organization_id, project_id)
      OR (glasshouse_is_project_admin(organization_id, project_id) AND role <> 'owner')
    )
  );

GRANT SELECT (id, token_hash, organization_id, user_id, created_at, expires_at, revoked_at)
  ON sessions TO glasshouse_authenticator;
GRANT SELECT (id, disabled_at) ON users TO glasshouse_authenticator;

GRANT SELECT, INSERT, UPDATE ON sessions TO glasshouse_app;
REVOKE DELETE, TRUNCATE ON sessions, project_memberships, api_tokens FROM glasshouse_app;

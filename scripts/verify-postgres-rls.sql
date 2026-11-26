-- Disposable-database PostgreSQL RLS and least-privilege verification script.
-- Run after applying migrations/001_security_foundation.sql, 002_asset_vault.sql, and 003_identity_and_sessions.sql:
--   psql -v ON_ERROR_STOP=1 -f scripts/verify-postgres-rls.sql

DO $$ BEGIN
  CREATE ROLE glasshouse_verify_app LOGIN PASSWORD 'verify-app-only' NOBYPASSRLS;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
DO $$ BEGIN
  CREATE ROLE glasshouse_verify_auth LOGIN PASSWORD 'verify-auth-only' NOBYPASSRLS;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

GRANT glasshouse_app TO glasshouse_verify_app;
GRANT glasshouse_authenticator TO glasshouse_verify_auth;

INSERT INTO organizations (id, name) VALUES
  ('11111111-1111-4111-8111-111111111111', 'Org One'),
  ('22222222-2222-4222-8222-222222222222', 'Org Two');

INSERT INTO users (id, external_subject) VALUES
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1', 'oidc|org1-owner'),
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2', 'oidc|org1-admin'),
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3', 'oidc|org1-viewer'),
  ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1', 'oidc|org2-owner');

INSERT INTO projects (id, organization_id, name) VALUES
  ('33333333-3333-4333-8333-333333333331', '11111111-1111-4111-8111-111111111111', 'Project One'),
  ('33333333-3333-4333-8333-333333333332', '22222222-2222-4222-8222-222222222222', 'Project Two');

INSERT INTO project_memberships (organization_id, project_id, user_id, role) VALUES
  ('11111111-1111-4111-8111-111111111111', '33333333-3333-4333-8333-333333333331', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1', 'owner'),
  ('11111111-1111-4111-8111-111111111111', '33333333-3333-4333-8333-333333333331', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2', 'administrator'),
  ('11111111-1111-4111-8111-111111111111', '33333333-3333-4333-8333-333333333331', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3', 'viewer'),
  ('22222222-2222-4222-8222-222222222222', '33333333-3333-4333-8333-333333333332', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1', 'owner');

INSERT INTO api_tokens (id, token_hash, organization_id, user_id, scopes, expires_at) VALUES
  ('44444444-4444-4444-8444-444444444441', decode(repeat('aa', 32), 'hex'), '11111111-1111-4111-8111-111111111111', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1', ARRAY['assets:read'], now() + interval '1 day');

INSERT INTO sessions (id, token_hash, organization_id, user_id, expires_at) VALUES
  ('55555555-5555-4555-8555-555555555551', decode(repeat('bb', 32), 'hex'), '11111111-1111-4111-8111-111111111111', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1', now() + interval '1 day');

INSERT INTO assets (id, organization_id, project_id, owner_id, media_type, classification, status, current_version) VALUES
  ('66666666-6666-4666-8666-666666666661', '11111111-1111-4111-8111-111111111111', '33333333-3333-4333-8333-333333333331', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1', 'text/plain', 'restricted', 'available', 1);

INSERT INTO asset_versions (
  organization_id, project_id, asset_id, version, media_type, size_bytes, checksum_sha256,
  status, object_key, encryption_algorithm, encryption_nonce, encryption_tag, wrapped_data_key,
  key_version, created_by
) VALUES (
  '11111111-1111-4111-8111-111111111111', '33333333-3333-4333-8333-333333333331',
  '66666666-6666-4666-8666-666666666661', 1, 'text/plain', 12, repeat('a', 64),
  'available', 'orgs/org1/projects/p1/assets/a1/v1.enc', 'AES-256-GCM', 'nonce', 'tag',
  '{"provider":"local-aes-gcm","keyId":"k1","nonce":"n","ciphertext":"c","tag":"t"}'::jsonb,
  'k1', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1'
);

INSERT INTO audit_events (request_id, organization_id, project_id, actor_id, action, policy_decision) VALUES
  ('req-seed', '11111111-1111-4111-8111-111111111111', '33333333-3333-4333-8333-333333333331', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1', 'asset.upload', 'allow');

INSERT INTO knowledge_units (
  id, organization_id, project_id, asset_id, version, kind, normalized_data,
  sensitivity, categories, evidence, confidence, source_locator, provenance
) VALUES (
  '77777777-7777-4777-8777-777777777771',
  '11111111-1111-4111-8111-111111111111',
  '33333333-3333-4333-8333-333333333331',
  '66666666-6666-4666-8666-666666666661',
  1,
  'passage',
  '{"text":"sample"}'::jsonb,
  'restricted',
  ARRAY['ip_marker'],
  '[]'::jsonb,
  0.95,
  '{"assetId":"66666666-6666-4666-8666-666666666661","version":1,"mediaType":"text/plain"}'::jsonb,
  '{"parserId":"glasshouse-text-parser","parserVersion":"1.0.0","extractedAt":"2026-11-25T00:00:00.000Z","sourceChecksumSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'::jsonb
);

INSERT INTO tasks (
  id, organization_id, project_id, requester_id, status, operation, policy_version,
  disclosure_level, decision_code
) VALUES (
  '88888888-8888-4888-8888-888888888881',
  '11111111-1111-4111-8111-111111111111',
  '33333333-3333-4333-8333-333333333331',
  'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
  'completed',
  'risk_summary',
  'v1',
  'abstracted',
  'allowed'
);

INSERT INTO disclosure_receipts (
  id, task_id, organization_id, project_id, transformation_types, categories_used,
  categories_withheld, validation_result, metadata_json
) VALUES (
  '99999999-9999-4999-8999-999999999991',
  '88888888-8888-4888-8888-888888888881',
  '11111111-1111-4111-8111-111111111111',
  '33333333-3333-4333-8333-333333333331',
  ARRAY['abstracted_summary'],
  ARRAY['ip_marker'],
  ARRAY[]::text[],
  'passed',
  '{"operation":"risk_summary"}'::jsonb
);

INSERT INTO provider_configs (
  id, organization_id, provider, region, enabled, model_allowlist, secret_reference,
  terms_evidence, retention_claim, training_claim, zdr_evidence
) VALUES (
  '12121212-1212-4121-8121-121212121211',
  '11111111-1111-4111-8111-111111111111',
  'openai',
  'us',
  true,
  ARRAY['gpt-4o-mini'],
  'secret://org1/openai',
  '{"contractReference":"msa-2026","reviewedAt":"2026-11-25"}'::jsonb,
  'zero_data_retention',
  'no_training',
  '{"zdrVerified":true}'::jsonb
);

INSERT INTO policies (
  id, organization_id, project_id, scope_type, scope_id, version, policy_json, created_by
) VALUES (
  '13131313-1313-4131-8131-131313131311',
  '11111111-1111-4111-8111-111111111111',
  NULL,
  'organization',
  '11111111-1111-4111-8111-111111111111',
  'v1',
  '{"maxDisclosure":"pseudonymized","allowedCategories":["architecture"],"prohibitedCategories":["credential_secret"],"allowedProviders":["openai"],"requireHumanApproval":false}'::jsonb,
  'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1'
);

INSERT INTO deletion_jobs (
  id, organization_id, project_id, asset_id, requested_by, status
) VALUES (
  '14141414-1414-4141-8141-141414141411',
  '11111111-1111-4111-8111-111111111111',
  '33333333-3333-4333-8333-333333333331',
  '66666666-6666-4666-8666-666666666661',
  'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
  'completed'
);

INSERT INTO idempotency_records (
  organization_id, actor_user_id, method, path, idempotency_key,
  request_hash, status, expires_at
) VALUES (
  '11111111-1111-4111-8111-111111111111',
  'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
  'POST',
  '/v1/projects/33333333-3333-4333-8333-333333333331/policies',
  'idem-seed-001',
  repeat('b', 64),
  'completed',
  now() + interval '1 day'
);

INSERT INTO webhook_endpoints (
  id, organization_id, project_id, url, events, signing_secret_hash, signing_secret_preview, created_by
) VALUES (
  '15151515-1515-4151-8151-151515151511',
  '11111111-1111-4111-8111-111111111111',
  '33333333-3333-4333-8333-333333333331',
  'https://hooks.example.invalid/glasshouse',
  ARRAY['task.completed'],
  repeat('c', 64),
  'whsec_...1234',
  'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1'
);

INSERT INTO webhook_deliveries (
  id, organization_id, project_id, endpoint_id, event_id, event_type, status, attempt_count, http_status
) VALUES (
  '16161616-1616-4161-8161-161616161611',
  '11111111-1111-4111-8111-111111111111',
  '33333333-3333-4333-8333-333333333331',
  '15151515-1515-4151-8151-151515151511',
  '17171717-1717-4171-8171-171717171711',
  'task.completed',
  'delivered',
  1,
  200
);

-- 1. Cross-tenant isolation and least privilege as Org Two owner under glasshouse_app
BEGIN;
SET LOCAL ROLE glasshouse_verify_app;
SELECT set_config('glasshouse.organization_id', '22222222-2222-4222-8222-222222222222', true);
SELECT set_config('glasshouse.user_id', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1', true);

DO $$
DECLARE
  cnt integer;
BEGIN
  SELECT count(*) INTO cnt FROM organizations WHERE id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in organizations'; END IF;

  SELECT count(*) INTO cnt FROM projects WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in projects'; END IF;

  SELECT count(*) INTO cnt FROM project_memberships WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in project_memberships'; END IF;

  SELECT count(*) INTO cnt FROM api_tokens WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in api_tokens'; END IF;

  SELECT count(*) INTO cnt FROM sessions WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in sessions'; END IF;

  SELECT count(*) INTO cnt FROM assets WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in assets'; END IF;

  SELECT count(*) INTO cnt FROM asset_versions WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in asset_versions'; END IF;

  SELECT count(*) INTO cnt FROM audit_events WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in audit_events'; END IF;

  SELECT count(*) INTO cnt FROM knowledge_units WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in knowledge_units'; END IF;

  SELECT count(*) INTO cnt FROM knowledge_edges WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in knowledge_edges'; END IF;

  SELECT count(*) INTO cnt FROM tasks WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in tasks'; END IF;

  SELECT count(*) INTO cnt FROM disclosure_receipts WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in disclosure_receipts'; END IF;

  SELECT count(*) INTO cnt FROM temporary_mappings WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in temporary_mappings'; END IF;

  SELECT count(*) INTO cnt FROM provider_configs WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in provider_configs'; END IF;

  SELECT count(*) INTO cnt FROM policies WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in policies'; END IF;

  SELECT count(*) INTO cnt FROM deletion_jobs WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in deletion_jobs'; END IF;

  SELECT count(*) INTO cnt FROM idempotency_records WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in idempotency_records'; END IF;

  SELECT count(*) INTO cnt FROM webhook_endpoints WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in webhook_endpoints'; END IF;

  SELECT count(*) INTO cnt FROM webhook_deliveries WHERE organization_id = '11111111-1111-4111-8111-111111111111';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw Org One in webhook_deliveries'; END IF;

  SELECT count(*) INTO cnt FROM users WHERE id <> 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Org Two saw another user in users'; END IF;

  BEGIN
    INSERT INTO assets (id, organization_id, project_id, owner_id, media_type, classification, status, current_version)
    VALUES ('66666666-6666-4666-8666-666666666662', '11111111-1111-4111-8111-111111111111', '33333333-3333-4333-8333-333333333331', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1', 'text/plain', 'internal', 'quarantined', 1);
    RAISE EXCEPTION 'Cross-tenant asset insert unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END $$;
COMMIT;

-- 2. Viewer read allowed, viewer write denied, and audit_events immutable
BEGIN;
SET LOCAL ROLE glasshouse_verify_app;
SELECT set_config('glasshouse.organization_id', '11111111-1111-4111-8111-111111111111', true);
SELECT set_config('glasshouse.user_id', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3', true);

DO $$
DECLARE
  cnt integer;
BEGIN
  SELECT count(*) INTO cnt FROM assets WHERE id = '66666666-6666-4666-8666-666666666661';
  IF cnt <> 1 THEN RAISE EXCEPTION 'Active viewer could not read project asset'; END IF;

  SELECT count(*) INTO cnt FROM knowledge_units WHERE id = '77777777-7777-4777-8777-777777777771';
  IF cnt <> 1 THEN RAISE EXCEPTION 'Active viewer could not read project knowledge_units'; END IF;

  BEGIN
    INSERT INTO knowledge_units (
      id, organization_id, project_id, asset_id, version, kind, normalized_data,
      sensitivity, categories, evidence, confidence, source_locator, provenance
    ) VALUES (
      '77777777-7777-4777-8777-777777777772',
      '11111111-1111-4111-8111-111111111111',
      '33333333-3333-4333-8333-333333333331',
      '66666666-6666-4666-8666-666666666661',
      1, 'passage', '{}'::jsonb, 'internal', ARRAY[]::text[], '[]'::jsonb, 1.0, '{}'::jsonb, '{}'::jsonb
    );
    RAISE EXCEPTION 'Viewer knowledge_units insert unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    INSERT INTO assets (id, organization_id, project_id, owner_id, media_type, classification, status, current_version)
    VALUES ('66666666-6666-4666-8666-666666666663', '11111111-1111-4111-8111-111111111111', '33333333-3333-4333-8333-333333333331', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3', 'text/plain', 'internal', 'quarantined', 1);
    RAISE EXCEPTION 'Viewer asset insert unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    DELETE FROM audit_events;
    RAISE EXCEPTION 'audit_events delete unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END $$;
COMMIT;

-- 3. Administrator anti-escalation (cannot insert owner) and admin revocation taking immediate effect
BEGIN;
SET LOCAL ROLE glasshouse_verify_app;
SELECT set_config('glasshouse.organization_id', '11111111-1111-4111-8111-111111111111', true);
SELECT set_config('glasshouse.user_id', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2', true);

DO $$
BEGIN
  BEGIN
    INSERT INTO project_memberships (organization_id, project_id, user_id, role)
    VALUES ('11111111-1111-4111-8111-111111111111', '33333333-3333-4333-8333-333333333331', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3', 'owner')
    ON CONFLICT (organization_id, project_id, user_id) DO UPDATE SET role = 'owner', revoked_at = NULL;
    RAISE EXCEPTION 'Administrator escalated a user to owner';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END $$;

UPDATE project_memberships
SET revoked_at = now()
WHERE organization_id = '11111111-1111-4111-8111-111111111111'
  AND project_id = '33333333-3333-4333-8333-333333333331'
  AND user_id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3';
COMMIT;

BEGIN;
SET LOCAL ROLE glasshouse_verify_app;
SELECT set_config('glasshouse.organization_id', '11111111-1111-4111-8111-111111111111', true);
SELECT set_config('glasshouse.user_id', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3', true);

DO $$
DECLARE
  cnt integer;
BEGIN
  SELECT count(*) INTO cnt FROM assets WHERE id = '66666666-6666-4666-8666-666666666661';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Revoked viewer still saw project assets'; END IF;

  SELECT count(*) INTO cnt FROM knowledge_units WHERE id = '77777777-7777-4777-8777-777777777771';
  IF cnt <> 0 THEN RAISE EXCEPTION 'Revoked viewer still saw project knowledge_units'; END IF;
END $$;
COMMIT;

-- 4. Authenticator role isolation (token/session lookup only, no asset or PII access)
BEGIN;
SET LOCAL ROLE glasshouse_verify_auth;
DO $$
DECLARE
  cnt integer;
BEGIN
  SELECT count(*) INTO cnt FROM api_tokens;
  IF cnt < 1 THEN RAISE EXCEPTION 'Authenticator could not read api_tokens'; END IF;
  SELECT count(*) INTO cnt FROM sessions;
  IF cnt < 1 THEN RAISE EXCEPTION 'Authenticator could not read sessions'; END IF;
  SELECT count(*) INTO cnt FROM users WHERE disabled_at IS NULL;
  IF cnt < 1 THEN RAISE EXCEPTION 'Authenticator could not read users disabled_at'; END IF;

  BEGIN
    PERFORM external_subject FROM users LIMIT 1;
    RAISE EXCEPTION 'Authenticator unexpectedly read external_subject';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    PERFORM id FROM assets LIMIT 1;
    RAISE EXCEPTION 'Authenticator unexpectedly read assets';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    PERFORM id FROM knowledge_units LIMIT 1;
    RAISE EXCEPTION 'Authenticator unexpectedly read knowledge_units';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    PERFORM id FROM tasks LIMIT 1;
    RAISE EXCEPTION 'Authenticator unexpectedly read tasks';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    PERFORM id FROM provider_configs LIMIT 1;
    RAISE EXCEPTION 'Authenticator unexpectedly read provider_configs';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    PERFORM id FROM policies LIMIT 1;
    RAISE EXCEPTION 'Authenticator unexpectedly read policies';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    PERFORM id FROM deletion_jobs LIMIT 1;
    RAISE EXCEPTION 'Authenticator unexpectedly read deletion_jobs';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    PERFORM id FROM webhook_endpoints LIMIT 1;
    RAISE EXCEPTION 'Authenticator unexpectedly read webhook_endpoints';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END $$;
COMMIT;

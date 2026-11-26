import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { PostgresIdempotencyStore, PostgresWebhookRepository } from "../src/api/postgres-api.ts";
import { PostgresGovernanceRepository } from "../src/governance/postgres.ts";
import {
  InMemoryTemporaryMappingRepository,
  TemporaryMappingVault,
} from "../src/disclosure/mapping-vault.ts";
import { InMemoryGovernanceRepository } from "../src/governance/repository.ts";
import { GovernanceService } from "../src/governance/service.ts";
import { GovernanceError } from "../src/governance/types.ts";
import { InMemoryKnowledgeRepository } from "../src/intelligence/repository.ts";
import { IntelligenceService } from "../src/intelligence/service.ts";
import { InMemoryAuditSink } from "../src/security/audit.ts";
import { InMemoryMembershipRepository } from "../src/security/authorization.ts";
import {
  EnvelopeCrypto,
  LocalAesKeyEncryptionProvider,
} from "../src/security/envelope-crypto.ts";
import type { SqlClient, SqlPool, SqlQueryResult } from "../src/security/postgres.ts";
import { AuthorizationError } from "../src/security/types.ts";
import { InMemoryObjectStore } from "../src/vault/object-store.ts";
import { InMemoryAssetRepository } from "../src/vault/repository.ts";
import type { MalwareScanner } from "../src/vault/scanner.ts";
import { AssetVaultService } from "../src/vault/service.ts";

function buildGovernanceFixture() {
  let tick = 1_700_000_000_000;
  const now = () => {
    tick += 1000;
    return new Date(tick);
  };

  const memberships = new InMemoryMembershipRepository();
  memberships.grant("admin-1", "org-1", "proj-1", "administrator");
  memberships.grant("viewer-1", "org-1", "proj-1", "viewer");
  memberships.grant("analyst-1", "org-1", "proj-1", "analyst");
  memberships.grant("other-admin", "org-2", "proj-2", "administrator");

  const auditSink = new InMemoryAuditSink();
  const keyProviderV1 = new LocalAesKeyEncryptionProvider(randomBytes(32), "kms-v1");
  const keyProviderV2 = new LocalAesKeyEncryptionProvider(randomBytes(32), "kms-v2");
  const crypto = new EnvelopeCrypto(keyProviderV1);

  const scanner: MalwareScanner = {
    async scan() {
      return { verdict: "clean", engine: "test-scanner" };
    },
  };

  const objectStore = new InMemoryObjectStore();
  const assetRepo = new InMemoryAssetRepository();
  const vault = new AssetVaultService({
    memberships,
    repository: assetRepo,
    objectStore,
    crypto,
    auditSink,
    scanner,
    now,
  });

  const knowledgeRepo = new InMemoryKnowledgeRepository();
  const intelligence = new IntelligenceService({
    memberships,
    vault,
    repository: knowledgeRepo,
    auditSink,
    now,
  });

  const mappingVault = new TemporaryMappingVault({
    crypto,
    repository: new InMemoryTemporaryMappingRepository(),
    now,
  });

  const govRepo = new InMemoryGovernanceRepository(auditSink);
  const governance = new GovernanceService({
    memberships,
    repository: govRepo,
    vault,
    intelligence,
    mappingVault,
    auditSink,
    now,
  });

  return {
    governance,
    vault,
    intelligence,
    auditSink,
    keyProviderV2,
    memberships,
    ctxAdmin: {
      organizationId: "org-1",
      projectId: "proj-1",
      actorUserId: "admin-1",
      requestId: "req-admin-1",
    },
    ctxViewer: {
      organizationId: "org-1",
      projectId: "proj-1",
      actorUserId: "viewer-1",
      requestId: "req-viewer-1",
    },
    ctxAnalyst: {
      organizationId: "org-1",
      projectId: "proj-1",
      actorUserId: "analyst-1",
      requestId: "req-analyst-1",
    },
  };
}

test("governance publishes hierarchical policies and resolves restrictive inheritance fail-closed", async () => {
  const { governance, ctxAdmin, ctxViewer, ctxAnalyst } = buildGovernanceFixture();

  await assert.rejects(
    () =>
      governance.resolveEffectiveScopePolicy(ctxAnalyst),
    (err: unknown) => err instanceof GovernanceError && err.code === "policy_not_found",
  );

  await assert.rejects(
    () =>
      governance.publishPolicy(ctxViewer, {
        scopeType: "organization",
        scopeId: "org-1",
        version: "v1",
        policy: {
          maxDisclosure: "selective",
          allowedCategories: ["architecture", "financial"],
          prohibitedCategories: [],
          allowedProviders: ["openai", "anthropic"],
          requireHumanApproval: false,
        },
      }),
    AuthorizationError,
  );

  await governance.publishPolicy(ctxAdmin, {
    scopeType: "organization",
    scopeId: "org-1",
    version: "v1",
    policy: {
      maxDisclosure: "selective",
      allowedCategories: ["architecture", "financial", "pii_contact"],
      prohibitedCategories: ["credential_secret"],
      allowedProviders: ["openai", "anthropic"],
      requireHumanApproval: false,
    },
  });

  await governance.publishPolicy(ctxAdmin, {
    scopeType: "project",
    scopeId: "proj-1",
    version: "v2",
    policy: {
      maxDisclosure: "pseudonymized",
      allowedCategories: ["architecture", "financial"],
      prohibitedCategories: ["pii_contact"],
      allowedProviders: ["anthropic", "openai"],
      requireHumanApproval: true,
    },
  });

  const resolved = await governance.resolveEffectiveScopePolicy(ctxAnalyst);
  assert.equal(resolved.effectivePolicy.maxDisclosure, "pseudonymized");
  assert.deepEqual(resolved.effectivePolicy.allowedCategories, ["architecture", "financial"]);
  assert.ok(resolved.effectivePolicy.prohibitedCategories.includes("credential_secret"));
  assert.ok(resolved.effectivePolicy.prohibitedCategories.includes("pii_contact"));
  assert.equal(resolved.effectivePolicy.requireHumanApproval, true);
  assert.equal(resolved.versions.length, 2);
});

test("governance executes auditable asset deletion, key rotation, audit pagination, and metadata export", async () => {
  const { governance, vault, intelligence, ctxAdmin, keyProviderV2 } = buildGovernanceFixture();

  const uploaded = await vault.uploadAsset(ctxAdmin, {
    mediaType: "text/plain",
    classification: "confidential",
    bytes: Buffer.from("Architecture design note with proprietary settlement logic.", "utf8"),
  });
  await vault.scanVersion(ctxAdmin, { assetId: uploaded.asset.id, version: 1 });
  await intelligence.ingestAssetVersion(ctxAdmin, { assetId: uploaded.asset.id, version: 1 });

  const rotated = await governance.rotateProjectAssetKeys(ctxAdmin, keyProviderV2);
  assert.equal(rotated.rotatedAssetCount, 1);
  assert.equal(rotated.rotatedVersionCount, 1);

  const deletionJob = await governance.executeAssetDeletion(ctxAdmin, uploaded.asset.id);
  assert.equal(deletionJob.status, "completed");
  assert.equal(deletionJob.purgedObjectCount, 1);
  assert.ok(deletionJob.purgedKnowledgeUnits >= 1);

  const page1 = await governance.queryAuditEvents(ctxAdmin, { limit: 2 });
  assert.equal(page1.events.length, 2);
  assert.ok(page1.nextCursor);

  const page2 = await governance.queryAuditEvents(ctxAdmin, {
    limit: 2,
    cursor: page1.nextCursor,
  });
  assert.ok(page2.events.length >= 1);

  const exported = await governance.exportProjectMetadata(ctxAdmin);
  assert.equal(exported.organizationId, "org-1");
  assert.equal(exported.projectId, "proj-1");
  assert.equal(exported.assetCount, 1);
  assert.equal(exported.deletionJobs.length, 1);
  assert.equal(JSON.stringify(exported).includes("proprietary settlement logic"), false);
});

test("PostgreSQL governance/API adapters scope queries inside tenant transactions and migration 006 enforces RLS", async () => {
  const executedSql: string[] = [];
  const fakeClient: SqlClient = {
    async query<Row>(sql: string): Promise<SqlQueryResult<Row>> {
      executedSql.push(sql.trim());
      if (sql.includes("FROM audit_events")) {
        return {
          rowCount: 1,
          rows: [
            {
              id: "ae-1",
              request_id: "req-1",
              organization_id: "org-1",
              project_id: "proj-1",
              actor_id: "admin-1",
              action: "governance.policy.publish",
              provider_id: null,
              model_id: null,
              disclosure_level: null,
              policy_decision: "allow",
              duration_ms: null,
              token_usage: null,
              error_category: null,
              occurred_at: "2026-11-25T12:00:00.000Z",
            } as unknown as Row,
          ],
        };
      }
      if (sql.includes("INSERT INTO policies")) {
        return {
          rowCount: 1,
          rows: [
            {
              id: "pol-1",
              organization_id: "org-1",
              project_id: null,
              scope_type: "organization",
              scope_id: "org-1",
              version: "v1",
              policy_json: {
                maxDisclosure: "pseudonymized",
                allowedCategories: ["architecture"],
                prohibitedCategories: ["credential_secret"],
                allowedProviders: ["openai"],
                requireHumanApproval: false,
              },
              created_by: "admin-1",
              created_at: "2026-11-25T12:00:00.000Z",
              updated_at: "2026-11-25T12:00:00.000Z",
            } as unknown as Row,
          ],
        };
      }
      if (sql.includes("INSERT INTO idempotency_records")) {
        return { rowCount: 1, rows: [] };
      }
      return { rowCount: 0, rows: [] };
    },
    release() {},
  };

  const fakePool: SqlPool = {
    async connect() {
      return fakeClient;
    },
  };

  const govPg = new PostgresGovernanceRepository(fakePool);
  const savedPolicy = await govPg.upsertPolicy("admin-1", {
    id: "pol-1",
    organizationId: "org-1",
    scopeType: "organization",
    scopeId: "org-1",
    version: "v1",
    policy: {
      maxDisclosure: "pseudonymized",
      allowedCategories: ["architecture"],
      prohibitedCategories: ["credential_secret"],
      allowedProviders: ["openai"],
      requireHumanApproval: false,
    },
    createdBy: "admin-1",
    createdAt: new Date("2026-11-25T12:00:00.000Z"),
    updatedAt: new Date("2026-11-25T12:00:00.000Z"),
  });
  assert.equal(savedPolicy.version, "v1");

  const auditRes = await govPg.queryAuditEvents("admin-1", "org-1", "proj-1", {
    action: "governance.policy.publish",
    policyDecision: "allow",
  });
  assert.equal(auditRes.events.length, 1);
  assert.equal(auditRes.events[0]?.action, "governance.policy.publish");

  const idempPg = new PostgresIdempotencyStore(fakePool);
  const beginRes = await idempPg.beginRequest({
    organizationId: "org-1",
    actorUserId: "admin-1",
    method: "POST",
    path: "/v1/projects/proj-1/policies",
    idempotencyKey: "idem-pg-001",
    requestHash: "abc123",
    now: new Date("2026-11-25T12:00:00.000Z"),
    ttlMs: 60_000,
  });
  assert.equal(beginRes.kind, "started");

  const webhookPg = new PostgresWebhookRepository(fakePool);
  await webhookPg.listProjectEndpoints("admin-1", "org-1", "proj-1");

  assert.ok(executedSql.some((s) => s === "BEGIN"));
  assert.ok(executedSql.some((s) => s.includes("set_config('glasshouse.organization_id'")));
  assert.ok(executedSql.some((s) => s === "COMMIT"));

  const migrationSql = await readFile(
    new URL("../migrations/006_governance_and_api.sql", import.meta.url),
    "utf8",
  );
  for (const table of [
    "policies",
    "deletion_jobs",
    "idempotency_records",
    "webhook_endpoints",
    "webhook_deliveries",
  ]) {
    assert.match(migrationSql, new RegExp(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY;`, "i"));
    assert.match(migrationSql, new RegExp(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY;`, "i"));
  }
});

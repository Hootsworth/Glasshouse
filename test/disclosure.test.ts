import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { AdaptiveDisclosureEngine } from "../src/disclosure/engine.ts";
import { InMemoryTemporaryMappingRepository, TemporaryMappingVault } from "../src/disclosure/mapping-vault.ts";
import { PostgresTaskRepository, PostgresTemporaryMappingRepository } from "../src/disclosure/postgres.ts";
import { InMemoryTaskRepository } from "../src/disclosure/repository.ts";
import { createDefaultTransformerRegistry, validateOutboundPayload } from "../src/disclosure/transformers.ts";
import { DisclosureError, HEURISTIC_DISCLOSURE_NOTICE } from "../src/disclosure/types.ts";
import { DeterministicClassifier } from "../src/intelligence/classifier.ts";
import { InMemoryKnowledgeRepository } from "../src/intelligence/repository.ts";
import { IntelligenceService } from "../src/intelligence/service.ts";
import { InMemoryAuditSink } from "../src/security/audit.ts";
import { EnvelopeCrypto, LocalAesKeyEncryptionProvider } from "../src/security/envelope-crypto.ts";
import { InMemoryAdminMembershipRepository } from "../src/security/membership-admin.ts";
import { resolvePolicy } from "../src/security/policy.ts";
import type { QueryResult, SqlConnection, SqlPool } from "../src/security/postgres.ts";
import type { DisclosurePolicy } from "../src/security/types.ts";
import { InMemoryObjectStore } from "../src/vault/object-store.ts";
import { InMemoryAssetRepository } from "../src/vault/repository.ts";
import { AssetVaultService } from "../src/vault/service.ts";

function makePolicy(overrides: Partial<DisclosurePolicy> = {}): DisclosurePolicy {
  return {
    maxDisclosure: "original",
    allowedCategories: [
      "public",
      "internal",
      "confidential",
      "restricted",
      "ip_marker",
      "pii_contact",
      "financial",
      "entity",
      "constraint",
      "credential_secret",
      "pii_government_id",
      "untrusted_directive",
    ],
    prohibitedCategories: [],
    allowedProviders: ["openai", "anthropic"],
    requireHumanApproval: false,
    ...overrides,
  };
}

function createDisclosureHarness() {
  let tick = 0;
  const now = () => {
    tick += 1;
    return new Date(Date.UTC(2026, 10, 25, 14, 0, tick));
  };

  const memberships = new InMemoryAdminMembershipRepository();
  memberships.grant("user-dev", "org-1", "project-1", "developer");
  memberships.grant("user-analyst", "org-1", "project-1", "analyst");
  memberships.grant("user-viewer", "org-1", "project-1", "viewer");

  const auditSink = new InMemoryAuditSink();
  const keyProvider = new LocalAesKeyEncryptionProvider(Buffer.alloc(32, 8), "key-v1");
  const crypto = new EnvelopeCrypto(keyProvider);
  const vault = new AssetVaultService({
    memberships,
    repository: new InMemoryAssetRepository(),
    objectStore: new InMemoryObjectStore(),
    crypto,
    auditSink,
    scanner: { async scan() { return { verdict: "clean", engine: "stub-av" }; } },
    now,
  });

  const classifier = new DeterministicClassifier({
    trackedEntities: [{ name: "Acme Pictures", entityType: "organization", sensitivity: "confidential" }],
  });
  const intelligence = new IntelligenceService({
    memberships,
    vault,
    repository: new InMemoryKnowledgeRepository(),
    auditSink,
    classifier,
    now,
  });

  const mappingRepo = new InMemoryTemporaryMappingRepository();
  const mappingVault = new TemporaryMappingVault({ crypto, repository: mappingRepo, now });
  const taskRepository = new InMemoryTaskRepository();
  const engine = new AdaptiveDisclosureEngine({
    memberships,
    intelligence,
    taskRepository,
    mappingVault,
    auditSink,
    now,
  });

  return { memberships, auditSink, crypto, vault, intelligence, mappingVault, taskRepository, engine, now };
}

test("per-operation disclosure produces distinct heuristic representations without policy escalation", async () => {
  const harness = createDisclosureHarness();
  const devCtx = { organizationId: "org-1", projectId: "project-1", actorUserId: "user-dev", requestId: "req-d1" };
  const analystCtx = { organizationId: "org-1", projectId: "project-1", actorUserId: "user-analyst", requestId: "req-d2" };

  const secretKey = "sk-AbCdEfGhIjKlMnOpQrStUvWxYz";
  const ssn = "123-45-6789";
  const uploaded = await harness.vault.uploadAsset(devCtx, {
    mediaType: "text/markdown",
    classification: "internal",
    bytes: Buffer.from(
      `# Budget Memo\n\nAcme Pictures agreed to $5.2 million with alice@acme.example.\n\nMust keep ${secretKey} and SSN ${ssn} private.\n`,
      "utf8",
    ),
  });
  await harness.vault.scanVersion(devCtx, { assetId: uploaded.asset.id, version: 1 });
  await harness.intelligence.ingestAssetVersion(devCtx, { assetId: uploaded.asset.id, version: 1 });

  const structuralPlan = await harness.engine.planDisclosure(analystCtx, {
    operation: "structure_outline",
    instruction: "Outline sections",
    policyVersion: "pol-v1",
    policyLayers: [{ layer: "organization", policy: makePolicy() }],
  });
  assert.equal(structuralPlan.status, "planned");
  assert.equal(structuralPlan.task.disclosureLevel, "structural");
  assert.equal(structuralPlan.transformedPayload?.includes("Acme Pictures"), false);
  assert.equal(structuralPlan.receipt.heuristicNotice, HEURISTIC_DISCLOSURE_NOTICE);

  const abstractedPlan = await harness.engine.planDisclosure(analystCtx, {
    operation: "risk_summary",
    instruction: "Summarize risks",
    policyVersion: "pol-v1",
    policyLayers: [{ layer: "organization", policy: makePolicy() }],
  });
  assert.equal(abstractedPlan.status, "planned");
  assert.equal(abstractedPlan.task.disclosureLevel, "abstracted");
  assert.equal(abstractedPlan.transformedPayload?.includes("Acme Pictures"), false);

  const pseudoPlan = await harness.engine.planDisclosure(analystCtx, {
    operation: "entity_analysis",
    instruction: "Analyze partner obligations",
    policyVersion: "pol-v1",
    policyLayers: [{ layer: "organization", policy: makePolicy() }],
  });
  assert.equal(pseudoPlan.status, "planned");
  assert.equal(pseudoPlan.task.disclosureLevel, "pseudonymized");
  assert.equal(pseudoPlan.hasTemporaryMappings, true);
  assert.equal(pseudoPlan.transformedPayload?.includes("Acme Pictures"), false);
  assert.equal(pseudoPlan.transformedPayload?.includes("alice@acme.example"), false);
  assert.equal(pseudoPlan.transformedPayload?.includes("$5.2 million"), false);
  assert.equal(pseudoPlan.transformedPayload?.includes(secretKey), false);
  assert.equal(pseudoPlan.transformedPayload?.includes(ssn), false);
  assert.equal(pseudoPlan.transformedPayload?.includes("[ENTITY_1]"), true);
  assert.equal(pseudoPlan.transformedPayload?.includes("[REDACTED_SECRET]"), true);
  assert.equal(pseudoPlan.transformedPayload?.includes("[REDACTED_GOV_ID]"), true);

  // Requested selective steps down to pseudonymized when policy caps at pseudonymized (never escalates)
  const steppedDownPlan = await harness.engine.planDisclosure(analystCtx, {
    operation: "entity_analysis",
    requestedDisclosure: "selective",
    instruction: "Analyze entity obligations",
    policyVersion: "pol-v1",
    policyLayers: [
      { layer: "organization", policy: makePolicy({ maxDisclosure: "original" }) },
      { layer: "project", policy: makePolicy({ maxDisclosure: "pseudonymized" }) },
    ],
  });
  assert.equal(steppedDownPlan.status, "planned");
  assert.equal(steppedDownPlan.task.disclosureLevel, "pseudonymized");

  // Fails closed when policy ceiling is below operation minimum
  const ceilingBlocked = await harness.engine.planDisclosure(analystCtx, {
    operation: "entity_analysis",
    instruction: "Analyze entity obligations",
    policyVersion: "pol-v1",
    policyLayers: [{ layer: "organization", policy: makePolicy({ maxDisclosure: "structural" }) }],
  });
  assert.equal(ceilingBlocked.status, "insufficient_information");
  assert.equal(ceilingBlocked.decisionCode, "disclosure_ceiling_exceeded");
});

test("disclosure engine fails closed on prohibited-only context, insufficient context, approval gate, and outbound leaks", async () => {
  const harness = createDisclosureHarness();
  const devCtx = { organizationId: "org-1", projectId: "project-1", actorUserId: "user-dev", requestId: "req-d3" };
  const analystCtx = { organizationId: "org-1", projectId: "project-1", actorUserId: "user-analyst", requestId: "req-d4" };

  // Empty project fails closed with insufficient_authorized_context
  const emptyPlan = await harness.engine.planDisclosure(analystCtx, {
    operation: "risk_summary",
    instruction: "Summarize risks",
    policyVersion: "pol-v1",
    policyLayers: [{ layer: "organization", policy: makePolicy() }],
  });
  assert.equal(emptyPlan.status, "insufficient_information");
  assert.equal(emptyPlan.decisionCode, "insufficient_authorized_context");

  // Ingest restricted financial unit -> withhold via prohibitedCategories
  const uploaded = await harness.vault.uploadAsset(devCtx, {
    mediaType: "text/plain",
    classification: "confidential",
    bytes: Buffer.from("Total deal value is $9.5 million.", "utf8"),
  });
  await harness.vault.scanVersion(devCtx, { assetId: uploaded.asset.id, version: 1 });
  await harness.intelligence.ingestAssetVersion(devCtx, { assetId: uploaded.asset.id, version: 1 });

  const prohibitedPlan = await harness.engine.planDisclosure(analystCtx, {
    operation: "risk_summary",
    instruction: "Summarize risks",
    policyVersion: "pol-v1",
    policyLayers: [{ layer: "organization", policy: makePolicy({ prohibitedCategories: ["financial"] }) }],
  });
  assert.equal(prohibitedPlan.status, "insufficient_information");
  assert.equal(prohibitedPlan.decisionCode, "prohibited_category_only");
  assert.equal(prohibitedPlan.receipt.unitsWithheldCount, 1);

  // Verbatim edit requires explicit human approval
  const needsApproval = await harness.engine.planDisclosure(analystCtx, {
    operation: "verbatim_edit",
    instruction: "Polish wording",
    policyVersion: "pol-v1",
    policyLayers: [{ layer: "organization", policy: makePolicy() }],
  });
  assert.equal(needsApproval.status, "approval_required");
  assert.equal(needsApproval.decisionCode, "approval_required");

  const withApproval = await harness.engine.planDisclosure(analystCtx, {
    operation: "verbatim_edit",
    instruction: "Polish wording",
    policyVersion: "pol-v1",
    policyLayers: [{ layer: "organization", policy: makePolicy() }],
    humanApproval: {
      approvedBy: "owner-1",
      approvedAt: new Date(),
      maxApprovedDisclosure: "original",
      reason: "Reviewed copy edit",
    },
  });
  assert.equal(withApproval.status, "planned");
  assert.equal(withApproval.task.disclosureLevel, "original");

  // Outbound payload validator blocks leaked protected literals and raw credentials
  const effectivePolicy = resolvePolicy([{ layer: "organization", policy: makePolicy() }]);
  const leakedLiteral = validateOutboundPayload({
    payload: "Leaked Acme Pictures name",
    plannedDisclosure: "pseudonymized",
    effectivePolicy,
    protectedLiterals: ["Acme Pictures"],
  });
  assert.equal(leakedLiteral.passed, false);
  assert.equal(leakedLiteral.codes.includes("protected_literal_leak"), true);

  const leakedSecret = validateOutboundPayload({
    payload: "Raw sk-AbCdEfGhIjKlMnOpQrStUvWxYz",
    plannedDisclosure: "selective",
    effectivePolicy,
    protectedLiterals: [],
  });
  assert.equal(leakedSecret.passed, false);
  assert.equal(leakedSecret.codes.includes("raw_sensitive_pattern"), true);
});

test("TemporaryMappingVault enforces context AAD binding and TTL expiration", async () => {
  const harness = createDisclosureHarness();
  const stored = await harness.mappingVault.storeMappings(
    "user-analyst",
    "org-1",
    "project-1",
    "task-1",
    [{ placeholder: "[ENTITY_1]", originalValue: "Acme Pictures", category: "entity" }],
    20_000,
  );
  assert.notEqual(stored.mappingCiphertext.includes("Acme Pictures"), true);

  const loaded = await harness.mappingVault.loadMappings("user-analyst", "org-1", "project-1", "task-1");
  assert.deepEqual(loaded, [{ placeholder: "[ENTITY_1]", originalValue: "Acme Pictures", category: "entity" }]);

  // Cross-project lookup fails closed
  await assert.rejects(
    harness.mappingVault.loadMappings("user-analyst", "org-1", "project-2", "task-1"),
    (err: unknown) => err instanceof DisclosureError && err.code === "mapping_expired",
  );

  // Expiry purge removes expired entries and blocks reads
  assert.equal(await harness.mappingVault.purgeExpired(new Date(stored.expiresAt.getTime() + 1)), 1);
  await assert.rejects(
    harness.mappingVault.loadMappings("user-analyst", "org-1", "project-1", "task-1"),
    (err: unknown) => err instanceof DisclosureError && err.code === "mapping_expired",
  );
});

test("PostgresTaskRepository, PostgresTemporaryMappingRepository, and migration 005 preserve RLS and content-free receipts", async () => {
  const queries: Array<{ sql: string; values?: readonly unknown[] }> = [];
  const now = new Date("2026-11-25T14:00:00.000Z");

  class MockConnection implements SqlConnection {
    async query<Row = Record<string, unknown>>(sql: string, values?: readonly unknown[]): Promise<QueryResult<Row>> {
      queries.push(values === undefined ? { sql } : { sql, values });
      if (sql.startsWith("UPDATE tasks")) return { rows: [], rowCount: 1 };
      return { rows: [], rowCount: 0 };
    }
    release(): void {}
  }

  const pool: SqlPool = { async connect() { return new MockConnection(); } };
  const taskRepo = new PostgresTaskRepository(pool);
  const mappingRepo = new PostgresTemporaryMappingRepository(pool);

  await taskRepo.saveTaskAndReceipt(
    "user-analyst",
    {
      id: "task-1",
      organizationId: "org-1",
      projectId: "project-1",
      requesterId: "user-analyst",
      status: "planned",
      operation: "entity_analysis",
      policyVersion: "v1",
      disclosureLevel: "pseudonymized",
      decisionCode: "allowed",
      createdAt: now,
    },
    {
      id: "rcpt-1",
      taskId: "task-1",
      organizationId: "org-1",
      projectId: "project-1",
      operation: "entity_analysis",
      disclosureLevel: "pseudonymized",
      transformationTypes: ["pseudonymization"],
      categoriesUsed: ["entity"],
      categoriesWithheld: [],
      unitsIncludedCount: 1,
      unitsWithheldCount: 0,
      validationResult: "passed",
      validationCodes: [],
      heuristicNotice: HEURISTIC_DISCLOSURE_NOTICE,
      createdAt: now,
    },
  );
  assert.equal(queries[0]?.sql, "BEGIN");
  assert.deepEqual(queries[1]?.values, ["org-1"]);
  assert.deepEqual(queries[2]?.values, ["user-analyst"]);
  assert.match(queries[3]?.sql ?? "", /^INSERT INTO tasks/);
  assert.match(queries[4]?.sql ?? "", /^INSERT INTO disclosure_receipts/);
  assert.equal(queries[5]?.sql, "COMMIT");

  await mappingRepo.put("user-analyst", {
    taskId: "task-1",
    organizationId: "org-1",
    projectId: "project-1",
    encryptionAlgorithm: "AES-256-GCM",
    encryptionNonce: "nonce",
    encryptionTag: "tag",
    wrappedDataKey: { provider: "local-aes-gcm", keyId: "k1", nonce: "n", ciphertext: "c", tag: "t" },
    mappingCiphertext: "cipher",
    createdAt: now,
    expiresAt: new Date(now.getTime() + 60_000),
  });

  const migration = await readFile(new URL("../migrations/005_disclosure_and_gateway.sql", import.meta.url), "utf8");
  for (const table of ["tasks", "disclosure_receipts", "temporary_mappings", "provider_configs"]) {
    assert.match(migration, new RegExp(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`));
    assert.match(migration, new RegExp(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`));
  }
  assert.match(migration, /REVOKE DELETE, TRUNCATE ON tasks, disclosure_receipts, provider_configs FROM glasshouse_app/);
  assert.doesNotMatch(migration, /CREATE TABLE disclosure_receipts \([\s\S]*?\b(transformed_payload|plaintext|raw_text)\b/i);
  assert.doesNotMatch(migration, /glasshouse_authenticator/);
});

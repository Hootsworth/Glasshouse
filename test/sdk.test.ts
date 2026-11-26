import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { GlasshouseHttpApp } from "../src/api/http.ts";
import { InMemoryIdempotencyStore } from "../src/api/idempotency.ts";
import { InMemoryRateLimiter } from "../src/api/rate-limit.ts";
import {
  InMemoryWebhookRepository,
  verifyWebhookSignature,
  WebhookService,
  type WebhookTransportRequest,
} from "../src/api/webhooks.ts";
import {
  InMemoryTemporaryMappingRepository,
  TemporaryMappingVault,
} from "../src/disclosure/mapping-vault.ts";
import { InMemoryGovernanceRepository } from "../src/governance/repository.ts";
import { GovernanceService } from "../src/governance/service.ts";
import { InMemoryKnowledgeRepository } from "../src/intelligence/repository.ts";
import { IntelligenceService } from "../src/intelligence/service.ts";
import {
  createInProcessTransport,
  GlasshouseApiError,
  GlasshouseClient,
} from "../src/sdk/client.ts";
import {
  ApiTokenService,
  type ApiTokenRecord,
  type ApiTokenRepository,
} from "../src/security/api-tokens.ts";
import { InMemoryAuditSink } from "../src/security/audit.ts";
import { EnvelopeCrypto, LocalAesKeyEncryptionProvider } from "../src/security/envelope-crypto.ts";
import { InMemoryLogSink, OperationalLogger } from "../src/security/logger.ts";
import {
  InMemoryAdminMembershipRepository,
  MembershipAdminService,
} from "../src/security/membership-admin.ts";
import { InMemorySessionRepository, SessionService } from "../src/security/sessions.ts";
import { InMemoryObjectStore } from "../src/vault/object-store.ts";
import { InMemoryAssetRepository } from "../src/vault/repository.ts";
import type { MalwareScanner } from "../src/vault/scanner.ts";
import { AssetVaultService } from "../src/vault/service.ts";

class InMemoryApiTokenRepo implements ApiTokenRepository {
  private readonly records = new Map<string, ApiTokenRecord & { revokedAt?: Date }>();

  async insert(record: ApiTokenRecord): Promise<void> {
    this.records.set(record.id, { ...record });
  }

  async findActiveByHash(hash: Uint8Array, now: Date): Promise<ApiTokenRecord | undefined> {
    const target = Buffer.from(hash);
    for (const record of this.records.values()) {
      if (!record.revokedAt && record.expiresAt > now && Buffer.from(record.tokenHash).equals(target)) {
        return record;
      }
    }
    return undefined;
  }

  async revoke(id: string, organizationId: string, userId: string, now: Date): Promise<boolean> {
    const record = this.records.get(id);
    if (!record || record.revokedAt || record.organizationId !== organizationId || record.userId !== userId) {
      return false;
    }
    record.revokedAt = now;
    return true;
  }
}

async function buildHttpSdkHarness() {
  let tick = 0;
  const now = () => {
    tick += 1;
    return new Date(Date.UTC(2026, 10, 25, 12, 0, tick));
  };

  const memberships = new InMemoryAdminMembershipRepository();
  memberships.grant("user-admin", "org-1", "proj-1", "administrator", now());

  const auditSink = new InMemoryAuditSink();
  const tokenRepo = new InMemoryApiTokenRepo();
  const apiTokens = new ApiTokenService(tokenRepo);
  const sessions = new SessionService(new InMemorySessionRepository());
  const membershipAdmin = new MembershipAdminService(memberships, auditSink);

  const crypto = new EnvelopeCrypto(new LocalAesKeyEncryptionProvider(randomBytes(32), "sdk-k1"));
  const scanner: MalwareScanner = {
    async scan() {
      return { verdict: "clean", engine: "sdk-test-scanner" };
    },
  };
  const vault = new AssetVaultService({
    memberships,
    repository: new InMemoryAssetRepository(),
    objectStore: new InMemoryObjectStore(),
    crypto,
    auditSink,
    scanner,
    now,
  });
  const intelligence = new IntelligenceService({
    memberships,
    vault,
    repository: new InMemoryKnowledgeRepository(),
    auditSink,
    now,
  });
  const mappingVault = new TemporaryMappingVault({
    crypto,
    repository: new InMemoryTemporaryMappingRepository(),
    now,
  });
  const governance = new GovernanceService({
    memberships,
    repository: new InMemoryGovernanceRepository(auditSink),
    vault,
    intelligence,
    mappingVault,
    auditSink,
    now,
  });

  const deliveredRequests: WebhookTransportRequest[] = [];
  const webhooks = new WebhookService({
    memberships,
    repository: new InMemoryWebhookRepository(),
    auditSink,
    transport: async (req) => {
      deliveredRequests.push(req);
      return { statusCode: 202 };
    },
    now,
  });

  const app = new GlasshouseHttpApp({
    apiTokens,
    sessions,
    memberships,
    membershipAdmin,
    vault,
    intelligence,
    governance,
    idempotencyStore: new InMemoryIdempotencyStore(),
    webhooks,
    logger: new OperationalLogger(new InMemoryLogSink()),
    rateLimiter: new InMemoryRateLimiter({ maxRequests: 200, windowMs: 60_000 }),
    now,
  });

  const token = await apiTokens.issue(
    { userId: "user-admin", organizationId: "org-1", projectRoles: {} },
    {
      scopes: [
        "assets:read",
        "assets:write",
        "policies:read",
        "policies:write",
        "audit:read",
        "governance:write",
        "webhooks:read",
        "webhooks:write",
      ],
      expiresAt: new Date(Date.UTC(2026, 10, 26, 12, 0, 0)),
    },
    now(),
  );

  const client = new GlasshouseClient({
    baseUrl: "https://glasshouse.local",
    token,
    transport: createInProcessTransport(app),
  });

  return { client, webhooks, deliveredRequests, now };
}

test("SDK has zero internal domain imports and OpenAPI spec documents governance and webhook routes", async () => {
  const sdkSource = await readFile(new URL("../src/sdk/client.ts", import.meta.url), "utf8");
  assert.doesNotMatch(
    sdkSource,
    /\.\.\/(security|vault|intelligence|disclosure|gateway|firewall|confidential|evaluation|governance)\//,
  );

  const openApiRaw = await readFile(new URL("../docs/openapi.json", import.meta.url), "utf8");
  const spec = JSON.parse(openApiRaw) as {
    openapi: string;
    paths: Record<string, unknown>;
  };
  assert.equal(spec.openapi, "3.1.0");
  assert.ok(spec.paths["/healthz"]);
  assert.ok(spec.paths["/v1/projects/{projectId}/policies"]);
  assert.ok(spec.paths["/v1/projects/{projectId}/audit"]);
  assert.ok(spec.paths["/v1/projects/{projectId}/deletions/{assetId}"]);
  assert.ok(spec.paths["/v1/projects/{projectId}/export"]);
  assert.ok(spec.paths["/v1/projects/{projectId}/webhooks"]);
});

test("SDK exercises cursor pagination, Idempotency-Key replay and conflict, governance HTTP API, and signed webhooks", async () => {
  const { client, webhooks, deliveredRequests, now } = await buildHttpSdkHarness();

  const health = await client.healthz();
  assert.equal(health.status, "ok");

  await client.uploadAsset("proj-1", {
    mediaType: "text/plain",
    classification: "internal",
    bytes: "First document payload",
  });
  const secondUpload = await client.uploadAsset("proj-1", {
    mediaType: "text/plain",
    classification: "confidential",
    bytes: "Second document payload",
  });
  const secondAssetId = (secondUpload.asset as { id: string }).id;

  const page1 = await client.listAssets("proj-1", { limit: 1 });
  assert.equal(page1.assets.length, 1);
  assert.ok(page1.nextCursor);
  const page2 = await client.listAssets("proj-1", { limit: 1, cursor: page1.nextCursor });
  assert.equal(page2.assets.length, 1);
  assert.notEqual((page1.assets[0] as { id: string }).id, (page2.assets[0] as { id: string }).id);

  const idemKey = "idem-policy-create-001";
  const orgPolicyInput = {
    scopeType: "organization" as const,
    scopeId: "org-1",
    version: "v1",
    policy: {
      maxDisclosure: "pseudonymized" as const,
      allowedCategories: ["architecture", "general_ip"],
      prohibitedCategories: ["credential_secret"],
      allowedProviders: ["openai"],
      requireHumanApproval: false,
    },
  };

  const published1 = await client.publishPolicy("proj-1", orgPolicyInput, {
    idempotencyKey: idemKey,
  });
  const published2 = await client.publishPolicy("proj-1", orgPolicyInput, {
    idempotencyKey: idemKey,
  });
  assert.deepEqual(published1.policy, published2.policy);

  await assert.rejects(
    () =>
      client.publishPolicy(
        "proj-1",
        {
          ...orgPolicyInput,
          version: "v2-mutated",
        },
        { idempotencyKey: idemKey },
      ),
    (err: unknown) =>
      err instanceof GlasshouseApiError && err.status === 409 && err.code === "payload_conflict",
  );

  const resolved = await client.resolveEffectivePolicy("proj-1");
  assert.equal(resolved.effectivePolicy.maxDisclosure, "pseudonymized");

  await assert.rejects(
    () =>
      client.registerWebhook("proj-1", {
        url: "http://127.0.0.1:8080/hook",
        events: ["task.completed"],
      }),
    (err: unknown) =>
      err instanceof GlasshouseApiError &&
      err.status === 400 &&
      err.code === "invalid_webhook_url",
  );

  await assert.rejects(
    () =>
      client.registerWebhook("proj-1", {
        url: "https://169.254.169.254/latest/meta-data",
        events: ["task.completed"],
      }),
    (err: unknown) =>
      err instanceof GlasshouseApiError &&
      err.status === 400 &&
      err.code === "invalid_webhook_url",
  );

  const registered = await client.registerWebhook("proj-1", {
    url: "https://hooks.partner.example/glasshouse",
    events: ["deletion.completed"],
  });
  assert.ok(registered.signingSecret.startsWith("whsec_"));

  const endpointsList = await client.listWebhooks("proj-1");
  assert.equal(endpointsList.endpoints.length, 1);
  assert.equal("signingSecret" in (endpointsList.endpoints[0] ?? {}), false);

  const deletion = await client.executeDeletion("proj-1", secondAssetId);
  assert.equal((deletion.job as { status: string }).status, "completed");

  const deliveries = await webhooks.dispatchEvent(
    {
      organizationId: "org-1",
      projectId: "proj-1",
      actorUserId: "user-admin",
      requestId: "req-webhook-dispatch",
    },
    "deletion.completed",
    secondAssetId,
  );
  assert.equal(deliveries.length, 1);
  assert.equal(deliveries[0]?.status, "delivered");
  assert.equal(deliveredRequests.length, 1);

  const sentReq = deliveredRequests[0];
  assert.ok(sentReq);
  const sigHeader = sentReq.headers["x-glasshouse-signature"] ?? "";
  const verifyNowSeconds = Math.floor(now().getTime() / 1000);
  assert.equal(
    verifyWebhookSignature(registered.signingSecret, sigHeader, sentReq.body, 300, verifyNowSeconds),
    true,
  );
  assert.equal(
    verifyWebhookSignature(registered.signingSecret, sigHeader, `${sentReq.body}!`, 300, verifyNowSeconds),
    false,
  );

  const audit = await client.queryAudit("proj-1", { limit: 5 });
  assert.ok(audit.events.length >= 1);

  const exported = await client.exportProjectMetadata("proj-1");
  assert.equal(exported.organizationId, "org-1");
  assert.equal(exported.projectId, "proj-1");
});

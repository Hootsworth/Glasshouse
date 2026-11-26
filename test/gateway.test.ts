import assert from "node:assert/strict";
import { test } from "node:test";
import { GlasshouseHttpApp } from "../src/api/http.ts";
import { InMemoryRateLimiter } from "../src/api/rate-limit.ts";
import { AdaptiveDisclosureEngine } from "../src/disclosure/engine.ts";
import { InMemoryTemporaryMappingRepository, TemporaryMappingVault } from "../src/disclosure/mapping-vault.ts";
import { InMemoryTaskRepository } from "../src/disclosure/repository.ts";
import { AnthropicProviderAdapter } from "../src/gateway/adapters/anthropic.ts";
import { OpenAiProviderAdapter } from "../src/gateway/adapters/openai.ts";
import { PostgresProviderConfigRepository } from "../src/gateway/postgres.ts";
import { InMemoryProviderConfigRepository } from "../src/gateway/repository.ts";
import { ProviderRegistry, selectEligibleCandidates } from "../src/gateway/router.ts";
import { ProviderGatewayService } from "../src/gateway/service.ts";
import {
  InMemorySecretResolver,
  ProviderGatewayError,
  type ProviderConfigRecord,
} from "../src/gateway/types.ts";
import { DeterministicClassifier } from "../src/intelligence/classifier.ts";
import { InMemoryKnowledgeRepository } from "../src/intelligence/repository.ts";
import { IntelligenceService } from "../src/intelligence/service.ts";
import { ApiTokenService, type ApiTokenRecord, type ApiTokenRepository } from "../src/security/api-tokens.ts";
import { InMemoryAuditSink } from "../src/security/audit.ts";
import { EnvelopeCrypto, LocalAesKeyEncryptionProvider } from "../src/security/envelope-crypto.ts";
import { InMemoryLogSink, OperationalLogger } from "../src/security/logger.ts";
import { InMemoryAdminMembershipRepository } from "../src/security/membership-admin.ts";
import type { QueryResult, SqlConnection, SqlPool } from "../src/security/postgres.ts";
import { InMemorySessionRepository, SessionService } from "../src/security/sessions.ts";
import { InMemoryObjectStore } from "../src/vault/object-store.ts";
import { InMemoryAssetRepository } from "../src/vault/repository.ts";
import { AssetVaultService } from "../src/vault/service.ts";

class MemoryApiTokens implements ApiTokenRepository {
  async insert(_record: ApiTokenRecord): Promise<void> {}
  async findActiveByHash(): Promise<ApiTokenRecord | undefined> { return undefined; }
  async revoke(): Promise<boolean> { return false; }
}

function makeProviderConfig(overrides: Partial<ProviderConfigRecord> = {}): ProviderConfigRecord {
  const now = new Date("2026-11-25T00:00:00.000Z");
  return {
    id: "cfg-openai",
    organizationId: "org-1",
    providerId: "openai",
    region: "us",
    enabled: true,
    modelAllowlist: ["gpt-4o-mini"],
    models: [
      {
        modelId: "gpt-4o-mini",
        capabilities: ["text_generation", "structured_json"],
        maxContextTokens: 128_000,
        costPer1kTokensUsd: 0.0002,
        estimatedLatencyMs: 600,
      },
    ],
    secretReference: "sm://org-1/openai-key",
    evidence: {
      contractReference: "msa-2026",
      reviewedAt: "2026-11-20",
      retentionClaim: "zero_data_retention",
      trainingClaim: "no_training",
      zdrVerified: true,
    },
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

test("OpenAiProviderAdapter and AnthropicProviderAdapter handle contract requests, usage, and sanitized failures", async () => {
  const openAiCalls: Array<{ url: string; headers: Record<string, string>; body: Record<string, unknown> }> = [];
  const openAi = new OpenAiProviderAdapter({
    fetcher: async (input, init) => {
      openAiCalls.push({
        url: String(input),
        headers: (init?.headers ?? {}) as Record<string, string>,
        body: JSON.parse(String(init?.body)) as Record<string, unknown>,
      });
      return new Response(
        JSON.stringify({
          id: "chatcmpl-1",
          model: "gpt-4o-mini",
          choices: [{ message: { content: '{"outline":["Act 1"]}' } }],
          usage: { prompt_tokens: 15, completion_tokens: 10, total_tokens: 25 },
        }),
        { status: 200 },
      );
    },
  });

  const openAiRes = await openAi.generate(
    {
      requestId: "req-1",
      modelId: "gpt-4o-mini",
      prompt: "hello",
      systemInstruction: "sys",
      structuredOutput: true,
      timeoutMs: 2000,
    },
    "mock-openai-api-key",
  );
  assert.equal(openAiCalls[0]?.headers.authorization, "Bearer mock-openai-api-key");
  assert.deepEqual(openAiCalls[0]?.body.response_format, { type: "json_object" });
  assert.equal(openAiRes.usage.totalTokens, 25);

  const anthropicCalls: Array<{ url: string; headers: Record<string, string>; body: Record<string, unknown> }> = [];
  const anthropic = new AnthropicProviderAdapter({
    fetcher: async (input, init) => {
      anthropicCalls.push({
        url: String(input),
        headers: (init?.headers ?? {}) as Record<string, string>,
        body: JSON.parse(String(init?.body)) as Record<string, unknown>,
      });
      return new Response(
        JSON.stringify({
          id: "msg-1",
          model: "claude-3-5-haiku",
          content: [{ type: "text", text: "Summary output" }],
          usage: { input_tokens: 12, output_tokens: 8 },
        }),
        { status: 200 },
      );
    },
  });

  const anthRes = await anthropic.generate(
    {
      requestId: "req-2",
      modelId: "claude-3-5-haiku",
      prompt: "hello",
      systemInstruction: "sys",
      structuredOutput: false,
      timeoutMs: 2000,
    },
    "mock-anthropic-api-key",
  );
  assert.equal(anthropicCalls[0]?.headers["x-api-key"], "mock-anthropic-api-key");
  assert.equal(anthropicCalls[0]?.headers["anthropic-version"], "2023-06-01");
  assert.equal(anthRes.usage.totalTokens, 20);

  // Error sanitization & retryability classification
  const failingOpenAi = new OpenAiProviderAdapter({
    fetcher: async () => new Response("SECRET_BACKEND_DUMP", { status: 401 }),
  });
  await assert.rejects(
    failingOpenAi.generate(
      {
        requestId: "req-3",
        modelId: "gpt-4o-mini",
        prompt: "hi",
        systemInstruction: "sys",
        structuredOutput: false,
        timeoutMs: 2000,
      },
      "mock-secret-key",
    ),
    (err: unknown) => {
      assert.ok(err instanceof ProviderGatewayError);
      assert.equal(err.retryable, false);
      assert.equal(err.message.includes("SECRET_BACKEND_DUMP"), false);
      assert.equal(err.message.includes("mock-secret-key"), false);
      return true;
    },
  );
});

test("selectEligibleCandidates filters strictly by policy, ZDR evidence, region, and capability before optimizing", () => {
  const registry = new ProviderRegistry();
  registry.register(new OpenAiProviderAdapter({ fetcher: async () => new Response() }));
  registry.register(new AnthropicProviderAdapter({ fetcher: async () => new Response() }));

  const openAiUnknownZdr = makeProviderConfig({
    providerId: "openai",
    evidence: {
      contractReference: "unknown",
      reviewedAt: "2026-11-20",
      retentionClaim: "unknown",
      trainingClaim: "unknown",
      zdrVerified: false,
    },
  });
  const anthropicVerified = makeProviderConfig({
    id: "cfg-anth",
    providerId: "anthropic",
    region: "eu",
    modelAllowlist: ["claude-3-5-haiku"],
    models: [
      {
        modelId: "claude-3-5-haiku",
        capabilities: ["text_generation", "structured_json"],
        maxContextTokens: 200_000,
        costPer1kTokensUsd: 0.0005,
        estimatedLatencyMs: 300,
      },
    ],
  });

  // Unknown retention fails closed when ZDR or no-training is required
  const zdrOnly = selectEligibleCandidates({
    organizationId: "org-1",
    registry,
    configs: [openAiUnknownZdr, anthropicVerified],
    constraints: {
      allowedProviders: ["openai", "anthropic"],
      requiredCapability: "text_generation",
      requireZeroDataRetention: true,
      requireNoTraining: true,
    },
  });
  assert.equal(zdrOnly.length, 1);
  assert.equal(zdrOnly[0]?.config.providerId, "anthropic");

  // Region filter excludes EU when only US is allowed
  const usOnly = selectEligibleCandidates({
    organizationId: "org-1",
    registry,
    configs: [openAiUnknownZdr, anthropicVerified],
    constraints: {
      allowedProviders: ["openai", "anthropic"],
      requiredCapability: "text_generation",
      allowedRegions: ["us"],
      requireZeroDataRetention: true,
    },
  });
  assert.equal(usOnly.length, 0);
});

test("ProviderGatewayService retries only across policy-eligible candidates with identical payload and executes HTTP routes cleanly", async () => {
  let tick = 0;
  const now = () => {
    tick += 1;
    return new Date(Date.UTC(2026, 10, 25, 16, 0, tick));
  };

  const memberships = new InMemoryAdminMembershipRepository();
  memberships.grant("user-dev", "org-1", "project-1", "developer");
  memberships.grant("user-analyst", "org-1", "project-1", "analyst");
  memberships.grant("user-viewer", "org-1", "project-1", "viewer");

  const auditSink = new InMemoryAuditSink();
  const logSink = new InMemoryLogSink();
  const logger = new OperationalLogger(logSink, now);
  const crypto = new EnvelopeCrypto(new LocalAesKeyEncryptionProvider(Buffer.alloc(32, 9), "key-v1"));

  const vault = new AssetVaultService({
    memberships,
    repository: new InMemoryAssetRepository(),
    objectStore: new InMemoryObjectStore(),
    crypto,
    auditSink,
    scanner: { async scan() { return { verdict: "clean", engine: "stub-av" }; } },
    now,
  });
  const intelligence = new IntelligenceService({
    memberships,
    vault,
    repository: new InMemoryKnowledgeRepository(),
    auditSink,
    classifier: new DeterministicClassifier({
      trackedEntities: [{ name: "Northstar Studio", entityType: "organization", sensitivity: "confidential" }],
    }),
    now,
  });
  const taskRepository = new InMemoryTaskRepository();
  const mappingVault = new TemporaryMappingVault({
    crypto,
    repository: new InMemoryTemporaryMappingRepository(),
    now,
  });
  const disclosureEngine = new AdaptiveDisclosureEngine({
    memberships,
    intelligence,
    taskRepository,
    mappingVault,
    auditSink,
    now,
  });

  const providerConfigRepository = new InMemoryProviderConfigRepository();
  await providerConfigRepository.upsert(
    "user-dev",
    makeProviderConfig({
      id: "cfg-openai",
      providerId: "openai",
      modelAllowlist: ["gpt-4o-mini"],
      models: [
        {
          modelId: "gpt-4o-mini",
          capabilities: ["text_generation", "structured_json"],
          maxContextTokens: 128_000,
          costPer1kTokensUsd: 0.0001, // cheapest -> tried first
          estimatedLatencyMs: 800,
        },
      ],
      secretReference: "sm://org-1/openai",
    }),
  );
  await providerConfigRepository.upsert(
    "user-dev",
    makeProviderConfig({
      id: "cfg-anthropic",
      providerId: "anthropic",
      modelAllowlist: ["claude-3-5-haiku"],
      models: [
        {
          modelId: "claude-3-5-haiku",
          capabilities: ["text_generation", "structured_json"],
          maxContextTokens: 200_000,
          costPer1kTokensUsd: 0.0005, // fallback eligible candidate
          estimatedLatencyMs: 400,
        },
      ],
      secretReference: "sm://org-1/anthropic",
    }),
  );

  const outboundPrompts: Array<{ provider: string; prompt: string }> = [];
  const registry = new ProviderRegistry();
  // First eligible provider returns retryable 503
  registry.register(
    new OpenAiProviderAdapter({
      fetcher: async (_input, init) => {
        const body = JSON.parse(String(init?.body)) as { messages: Array<{ content: string }> };
        outboundPrompts.push({ provider: "openai", prompt: body.messages[1]?.content ?? "" });
        return new Response("upstream busy", { status: 503 });
      },
    }),
  );
  // Second eligible provider succeeds with identical transformed payload
  registry.register(
    new AnthropicProviderAdapter({
      fetcher: async (_input, init) => {
        const body = JSON.parse(String(init?.body)) as { messages: Array<{ content: string }> };
        outboundPrompts.push({ provider: "anthropic", prompt: body.messages[0]?.content ?? "" });
        return new Response(
          JSON.stringify({
            id: "msg-ok",
            model: "claude-3-5-haiku",
            content: [{ type: "text", text: "Partner risk analysis completed." }],
            usage: { input_tokens: 20, output_tokens: 12 },
          }),
          { status: 200 },
        );
      },
    }),
  );

  const secretResolver = new InMemorySecretResolver();
  const openAiKey = "sk-test-openai-super-secret-value";
  const anthropicKey = "sk-ant-test-anthropic-secret-value";
  secretResolver.setSecret("sm://org-1/openai", openAiKey);
  secretResolver.setSecret("sm://org-1/anthropic", anthropicKey);

  const gateway = new ProviderGatewayService({
    memberships,
    disclosureEngine,
    taskRepository,
    providerConfigRepository,
    providerRegistry: registry,
    secretResolver,
    auditSink,
    maxAttempts: 2,
    now,
  });

  const sessions = new SessionService({ repository: new InMemorySessionRepository() });
  const app = new GlasshouseHttpApp({
    apiTokens: new ApiTokenService(new MemoryApiTokens()),
    sessions,
    memberships,
    membershipAdmin: undefined as never,
    vault,
    intelligence,
    gateway,
    logger,
    rateLimiter: new InMemoryRateLimiter({ maxRequests: 100, windowMs: 60_000 }),
    now,
  });

  const devCtx = { organizationId: "org-1", projectId: "project-1", actorUserId: "user-dev", requestId: "req-g1" };
  const secretIpMarker = "CONFIDENTIAL_SCRIPT_SECRET_MARKER";
  const asset = await vault.uploadAsset(devCtx, {
    mediaType: "text/plain",
    classification: "confidential",
    bytes: Buffer.from(`Northstar Studio reviewed ${secretIpMarker} with key sk-AbCdEfGhIjKlMnOpQrStUvWxYz.`, "utf8"),
  });
  await vault.scanVersion(devCtx, { assetId: asset.asset.id, version: 1 });
  await intelligence.ingestAssetVersion(devCtx, { assetId: asset.asset.id, version: 1 });

  const analystSession = await sessions.issueForUser({ organizationId: "org-1", userId: "user-analyst" }, now());
  const viewerSession = await sessions.issueForUser({ organizationId: "org-1", userId: "user-viewer" }, now());

  // GET /v1/providers strips secretReference
  const providersRes = await app.handle({
    method: "GET",
    url: "/v1/providers",
    headers: { authorization: `Bearer ${viewerSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(providersRes.status, 200);
  const providersBody = providersRes.body.toString("utf8");
  assert.equal(providersBody.includes("secretReference"), false);
  assert.equal(providersBody.includes("sm://org-1"), false);

  // POST /v1/projects/project-1/tasks/execute fails over 503 -> Anthropic with identical pseudonymized prompt
  const execRes = await app.handle({
    method: "POST",
    url: "/v1/projects/project-1/tasks/execute",
    headers: { authorization: `Bearer ${analystSession.token}` },
    body: Buffer.from(
      JSON.stringify({
        operation: "entity_analysis",
        instruction: "Analyze entity obligations",
        policyVersion: "pol-v2",
        policyLayers: [
          {
            layer: "organization",
            policy: {
              maxDisclosure: "pseudonymized",
              allowedCategories: ["confidential", "entity", "credential_secret", "ip_marker"],
              prohibitedCategories: [],
              allowedProviders: ["openai", "anthropic"],
              requireHumanApproval: false,
            },
          },
        ],
        routing: { requireZeroDataRetention: true, requireNoTraining: true, optimizeFor: "cost" },
      }),
      "utf8",
    ),
  });
  assert.equal(execRes.status, 200);
  const execJson = JSON.parse(execRes.body.toString("utf8")) as {
    task: { id: string; status: string; providerId: string; modelId: string };
    response: { outputText: string };
  };
  assert.equal(execJson.task.status, "completed");
  assert.equal(execJson.task.providerId, "anthropic");
  assert.equal(execJson.response.outputText, "Partner risk analysis completed.");
  assert.equal(outboundPrompts.length, 2);
  assert.equal(outboundPrompts[0]?.prompt, outboundPrompts[1]?.prompt);
  assert.equal(outboundPrompts[1]?.prompt.includes("Northstar Studio"), false);
  assert.equal(outboundPrompts[1]?.prompt.includes("sk-AbCdEfGhIjKlMnOpQrStUvWxYz"), false);
  assert.equal(outboundPrompts[1]?.prompt.includes("[ENTITY_1]"), true);

  // Disallowed provider never used even when eligible provider fails
  const restrictedExec = await app.handle({
    method: "POST",
    url: "/v1/projects/project-1/tasks/execute",
    headers: { authorization: `Bearer ${analystSession.token}` },
    body: Buffer.from(
      JSON.stringify({
        operation: "risk_summary",
        instruction: "Summarize risks",
        policyVersion: "pol-v2",
        policyLayers: [
          {
            layer: "organization",
            policy: {
              maxDisclosure: "abstracted",
              allowedCategories: ["confidential", "entity", "credential_secret", "ip_marker"],
              prohibitedCategories: [],
              allowedProviders: ["openai"], // only openai allowed, which returns 503
              requireHumanApproval: false,
            },
          },
        ],
      }),
      "utf8",
    ),
  });
  assert.equal(restrictedExec.status, 503);
  const restrictedJson = JSON.parse(restrictedExec.body.toString("utf8")) as {
    task: { status: string; decisionCode: string };
  };
  assert.equal(restrictedJson.task.status, "failed");
  assert.equal(restrictedJson.task.decisionCode, "provider_failed");

  // GET /v1/projects/project-1/tasks/:taskId/receipt returns content-free receipt
  const receiptRes = await app.handle({
    method: "GET",
    url: `/v1/projects/project-1/tasks/${execJson.task.id}/receipt`,
    headers: { authorization: `Bearer ${viewerSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(receiptRes.status, 200);
  const receiptBody = receiptRes.body.toString("utf8");
  assert.equal(receiptBody.includes("Northstar Studio"), false);
  assert.equal(receiptBody.includes(secretIpMarker), false);

  // Operational logs and audits contain zero secrets or asset content
  const logsAndAudits = JSON.stringify({ logs: logSink.entries, audits: auditSink.events });
  for (const forbidden of [openAiKey, anthropicKey, "Northstar Studio", secretIpMarker, "sk-AbCdEfGhIjKlMnOpQrStUvWxYz"]) {
    assert.equal(logsAndAudits.includes(forbidden), false);
  }
});

test("PostgresProviderConfigRepository scopes queries to tenant transactions", async () => {
  const queries: Array<{ sql: string; values?: readonly unknown[] }> = [];
  class MockConnection implements SqlConnection {
    async query<Row = Record<string, unknown>>(sql: string, values?: readonly unknown[]): Promise<QueryResult<Row>> {
      queries.push(values === undefined ? { sql } : { sql, values });
      return { rows: [], rowCount: 0 };
    }
    release(): void {}
  }
  const pool: SqlPool = { async connect() { return new MockConnection(); } };
  const repo = new PostgresProviderConfigRepository(pool);
  await repo.upsert("user-owner", makeProviderConfig());
  assert.equal(queries[0]?.sql, "BEGIN");
  assert.deepEqual(queries[1]?.values, ["org-1"]);
  assert.deepEqual(queries[2]?.values, ["user-owner"]);
  assert.match(queries[3]?.sql ?? "", /^INSERT INTO provider_configs/);
  assert.equal(queries[4]?.sql, "COMMIT");
});

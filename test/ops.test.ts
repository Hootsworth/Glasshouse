import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { InMemorySecretResolver } from "../src/gateway/types.ts";
import { createLocalRuntime } from "../src/ops/bootstrap.ts";
import {
  ConfigValidationError,
  parseRuntimeConfig,
  summarizeRuntimeConfig,
} from "../src/ops/config.ts";
import { planTombstoneReplay, verifyBackupIntegrity } from "../src/ops/lifecycle.ts";
import { MetricsRegistry, ReadinessChecker } from "../src/ops/metrics.ts";

test("runtime config validation fails closed in staging/production and redacts sensitive config values", () => {
  const devCfg = parseRuntimeConfig({ GLASSHOUSE_ENV: "development" });
  assert.equal(devCfg.env, "development");
  assert.equal(devCfg.allowInMemoryAdapters, true);

  assert.throws(
    () =>
      parseRuntimeConfig({
        GLASSHOUSE_ENV: "production",
        GLASSHOUSE_PUBLIC_BASE_URL: "http://api.glasshouse.example",
        GLASSHOUSE_DATABASE_URL: "postgres://user:secret@db.internal:5432/glasshouse",
        GLASSHOUSE_KMS_KEY_NAME: "projects/p/locations/global/keyRings/r/cryptoKeys/k",
        GLASSHOUSE_OBJECT_STORE_BUCKET: "glasshouse-prod-assets",
        GLASSHOUSE_METRICS_TOKEN: "metrics-token-secret",
      }),
    ConfigValidationError,
  );

  assert.throws(
    () =>
      parseRuntimeConfig({
        GLASSHOUSE_ENV: "staging",
        GLASSHOUSE_ALLOW_IN_MEMORY_ADAPTERS: "true",
        GLASSHOUSE_DATABASE_URL: "postgres://user:secret@db.internal:5432/glasshouse",
        GLASSHOUSE_KMS_KEY_NAME: "projects/p/locations/global/keyRings/r/cryptoKeys/k",
        GLASSHOUSE_OBJECT_STORE_BUCKET: "glasshouse-staging-assets",
        GLASSHOUSE_METRICS_TOKEN: "metrics-token-secret",
      }),
    ConfigValidationError,
  );

  assert.throws(
    () =>
      parseRuntimeConfig({
        GLASSHOUSE_ENV: "development",
        GLASSHOUSE_DEPLOYMENT_POSTURE: "local_trusted_process",
        GLASSHOUSE_REQUIRE_ATTESTATION: "true",
      }),
    ConfigValidationError,
  );

  const prodCfg = parseRuntimeConfig({
    GLASSHOUSE_ENV: "production",
    GLASSHOUSE_PUBLIC_BASE_URL: "https://api.glasshouse.example",
    GLASSHOUSE_DEPLOYMENT_POSTURE: "external_api",
    GLASSHOUSE_ALLOW_IN_MEMORY_ADAPTERS: "false",
    GLASSHOUSE_DATABASE_URL: "postgres://user:super-secret@db.internal:5432/glasshouse",
    GLASSHOUSE_KMS_KEY_NAME: "projects/p/locations/global/keyRings/r/cryptoKeys/k",
    GLASSHOUSE_OBJECT_STORE_BUCKET: "glasshouse-prod-assets",
    GLASSHOUSE_METRICS_TOKEN: "metrics-secret-value",
  });
  const redacted = summarizeRuntimeConfig(prodCfg);
  assert.equal(redacted.databaseConfigured, true);
  assert.equal(redacted.metricsBearerTokenConfigured, true);
  assert.equal(JSON.stringify(redacted).includes("super-secret"), false);
  assert.equal(JSON.stringify(redacted).includes("metrics-secret-value"), false);

  assert.throws(() => createLocalRuntime({ config: prodCfg }), ConfigValidationError);
});

test("metrics endpoint requires bearer auth, readiness degrades on failing probes, and budget guard caps usage", async () => {
  let nowMs = Date.UTC(2026, 10, 25, 12, 0, 0);
  const now = () => new Date(nowMs);

  const metrics = new MetricsRegistry();
  assert.throws(() => metrics.incCounter("bad_metric", { user_id: "u1" }), /Disallowed metric label/);

  const runtime = createLocalRuntime({
    metricsBearerToken: "ops-metrics-token-12345",
    scanner: {
      async scan() {
        return { verdict: "clean", engine: "ops-scanner" };
      },
    },
    budgetPolicy: {
      maxTasksPerWindow: 1,
      maxTokensPerWindow: 10_000,
      maxEstimatedCostCentsPerWindow: 500,
      windowMs: 60_000,
    },
    now,
  });

  runtime.memberships.grant("ops-dev", "org-ops", "proj-ops", "developer");
  runtime.providerRegistry.register({
    providerId: "openai",
    async generate(req) {
      return {
        providerId: "openai",
        modelId: req.modelId,
        outputText: "{\"outline\":\"ok\"}",
        usage: { inputTokens: 80, outputTokens: 20, totalTokens: 100 },
      };
    },
  });
  (runtime.secretResolver as InMemorySecretResolver).setSecret("secret://ops/openai", "stub-key");
  await runtime.providerConfigs.upsert("ops-dev", {
    id: "prov-ops-1",
    organizationId: "org-ops",
    providerId: "openai",
    region: "us",
    enabled: true,
    modelAllowlist: ["gpt-4o-mini"],
    models: [
      {
        modelId: "gpt-4o-mini",
        capabilities: ["text_generation", "structured_json"],
        maxContextTokens: 128_000,
        costPer1kTokensUsd: 0.001,
        estimatedLatencyMs: 200,
      },
    ],
    secretReference: "secret://ops/openai",
    evidence: {
      contractReference: "local-dev-msa",
      reviewedAt: "2026-11-25",
      retentionClaim: "zero_data_retention",
      trainingClaim: "no_training",
      zdrVerified: true,
    },
    createdAt: now(),
    updatedAt: now(),
  });

  const readyOk = await runtime.app.handle({
    method: "GET",
    url: "/readyz",
    headers: {},
    body: new Uint8Array(0),
  });
  assert.equal(readyOk.status, 200);

  const degradedChecker = new ReadinessChecker({
    probes: [
      {
        name: "postgres",
        check: async () => {
          throw new Error("postgres://user:leaked-pass@host/db refused");
        },
      },
    ],
    probeTimeoutMs: 50,
    now,
  });
  const degradedReport = await degradedChecker.checkAll();
  assert.equal(degradedReport.status, "degraded");
  assert.equal(degradedReport.checks[0]?.detail, "probe_failed");
  assert.equal(JSON.stringify(degradedReport).includes("leaked-pass"), false);

  const unauthMetrics = await runtime.app.handle({
    method: "GET",
    url: "/metrics",
    headers: {},
    body: new Uint8Array(0),
  });
  assert.equal(unauthMetrics.status, 401);

  const authMetrics = await runtime.app.handle({
    method: "GET",
    url: "/metrics",
    headers: { authorization: "Bearer ops-metrics-token-12345" },
    body: new Uint8Array(0),
  });
  assert.equal(authMetrics.status, 200);
  assert.match(authMetrics.body.toString("utf8"), /glasshouse_http_requests_total/);

  const ctx = {
    organizationId: "org-ops",
    projectId: "proj-ops",
    actorUserId: "ops-dev",
    requestId: "req-ops-ingest",
  };
  const asset = await runtime.vault.uploadAsset(ctx, {
    mediaType: "text/markdown",
    classification: "internal",
    bytes: Buffer.from("# System\nProprietary queue balancer overview.", "utf8"),
  });
  await runtime.vault.scanVersion(ctx, { assetId: asset.asset.id, version: 1 });
  await runtime.intelligence.ingestAssetVersion(ctx, { assetId: asset.asset.id, version: 1 });

  const token = await runtime.apiTokens.issue(
    { userId: "ops-dev", organizationId: "org-ops", projectRoles: {} },
    { scopes: ["tasks:write"], expiresAt: new Date(nowMs + 3_600_000) },
    now(),
  );

  const taskPayload = Buffer.from(
    JSON.stringify({
      operation: "structure_outline",
      instruction: "Summarize outline",
      policyVersion: "v1",
      policyLayers: [
        {
          layer: "organization",
          policy: {
            maxDisclosure: "structural",
            allowedCategories: ["internal", "confidential", "ip_marker", "architecture", "general_ip"],
            prohibitedCategories: ["credential_secret"],
            allowedProviders: ["openai"],
            requireHumanApproval: false,
          },
        },
      ],
      assetIds: [asset.asset.id],
    }),
    "utf8",
  );

  const firstExec = await runtime.app.handle({
    method: "POST",
    url: "/v1/projects/proj-ops/tasks/execute",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
    },
    body: taskPayload,
  });
  assert.equal(firstExec.status, 200);

  const secondExec = await runtime.app.handle({
    method: "POST",
    url: "/v1/projects/proj-ops/tasks/execute",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
    },
    body: taskPayload,
  });
  assert.equal(secondExec.status, 429);
  assert.match(secondExec.body.toString("utf8"), /budget_exceeded/);
});

test("maintenance sweep deletes expired assets and backup/tombstone checks catch tampering and resurrections", async () => {
  let currentMs = Date.UTC(2026, 10, 20, 12, 0, 0);
  const now = () => new Date(currentMs);

  const runtime = createLocalRuntime({
    scanner: {
      async scan() {
        return { verdict: "clean", engine: "maint-scanner" };
      },
    },
    now,
  });
  runtime.memberships.grant("maint-admin", "org-m", "proj-m", "administrator");

  const ctx = {
    organizationId: "org-m",
    projectId: "proj-m",
    actorUserId: "maint-admin",
    requestId: "req-maint-1",
  };

  const expiredUpload = await runtime.vault.uploadAsset(ctx, {
    mediaType: "text/plain",
    classification: "internal",
    bytes: Buffer.from("Short retention document", "utf8"),
    retentionDays: 1,
  });

  // Advance clock by 2 days past retention expiry.
  currentMs += 2 * 86_400_000;
  const sweep = await runtime.maintenanceRunner.runSweep(ctx);
  assert.equal(sweep.retentionEvaluatedAssets, 1);
  assert.deepEqual(sweep.deletedExpiredAssetIds, [expiredUpload.asset.id]);

  const goodDigest = createHash("sha256").update("encrypted-dump").digest("hex");
  const backupOk = verifyBackupIntegrity(
    {
      backupId: "bk-1",
      createdAt: new Date(currentMs - 5 * 60_000).toISOString(),
      rpoTargetMinutes: 15,
      encrypted: true,
      artifacts: [
        {
          artifactName: "pg-base.enc",
          sha256: goodDigest,
          encryptedWithKmsKeyId: "kms-backup-k1",
          sizeBytes: 1024,
        },
      ],
    },
    { "pg-base.enc": goodDigest },
    now(),
  );
  assert.equal(backupOk.verified, true);

  const backupBad = verifyBackupIntegrity(
    {
      backupId: "bk-2",
      createdAt: new Date(currentMs - 60 * 60_000).toISOString(),
      rpoTargetMinutes: 15,
      encrypted: false,
      artifacts: [
        {
          artifactName: "pg-base.enc",
          sha256: goodDigest,
          encryptedWithKmsKeyId: "",
          sizeBytes: 1024,
        },
      ],
    },
    { "pg-base.enc": "0000" },
    now(),
  );
  assert.equal(backupBad.verified, false);
  assert.ok(backupBad.failureReasons.includes("backup_not_encrypted"));
  assert.ok(backupBad.failureReasons.includes("rpo_target_exceeded"));

  const jobs = await runtime.governance.exportProjectMetadata(ctx);
  const replay = planTombstoneReplay(
    [expiredUpload.asset.id, "asset-still-active"],
    jobs.deletionJobs,
  );
  assert.deepEqual(replay.mustReTombstoneAssetIds, [expiredUpload.asset.id]);
});

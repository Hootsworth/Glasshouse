import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { InMemorySecretResolver } from "../src/gateway/types.ts";
import { createLocalRuntime } from "../src/ops/bootstrap.ts";
import {
  ScreenplayAuthorizationError,
  ScreenplayWorkflowClient,
} from "../src/reference-client/screenplay-workflow.ts";
import { createInProcessTransport, GlasshouseClient } from "../src/sdk/client.ts";

test("screenplay reference client uses only the public SDK with zero private module imports", async () => {
  const source = await readFile(
    new URL("../src/reference-client/screenplay-workflow.ts", import.meta.url),
    "utf8",
  );
  assert.doesNotMatch(
    source,
    /\.\.\/(security|vault|intelligence|disclosure|gateway|firewall|confidential|evaluation|governance|ui|ops|api)\//,
  );
});

test("screenplay reference client fails closed without explicit authorization and executes end-to-end via SDK", async () => {
  const now = () => new Date(Date.UTC(2026, 10, 25, 14, 0, 0));
  const runtime = createLocalRuntime({
    scanner: {
      async scan() {
        return { verdict: "clean", engine: "screenplay-scanner" };
      },
    },
    now,
  });

  runtime.memberships.grant("writer-1", "org-sp", "proj-sp", "developer");
  runtime.providerRegistry.register({
    providerId: "openai",
    async generate(req) {
      return {
        providerId: "openai",
        modelId: req.modelId,
        outputText: "Act 1 introduces [ENTITY_1] confronting the coastal archive mystery.",
        usage: { inputTokens: 120, outputTokens: 32, totalTokens: 152 },
      };
    },
  });
  (runtime.secretResolver as InMemorySecretResolver).setSecret("secret://sp/openai", "stub-openai");
  await runtime.providerConfigs.upsert("writer-1", {
    id: "prov-sp-1",
    organizationId: "org-sp",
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
        estimatedLatencyMs: 220,
      },
    ],
    secretReference: "secret://sp/openai",
    evidence: {
      contractReference: "screenplay-stub-msa",
      reviewedAt: "2026-11-25",
      retentionClaim: "zero_data_retention",
      trainingClaim: "no_training",
      zdrVerified: true,
    },
    createdAt: now(),
    updatedAt: now(),
  });

  const token = await runtime.apiTokens.issue(
    { userId: "writer-1", organizationId: "org-sp", projectRoles: {} },
    {
      scopes: [
        "assets:write",
        "assets:read",
        "policies:read",
        "tasks:write",
        "tasks:read",
      ],
      expiresAt: new Date(now().getTime() + 3_600_000),
    },
    now(),
  );

  const sdk = new GlasshouseClient({
    baseUrl: "https://glasshouse.local",
    token,
    transport: createInProcessTransport(runtime.app),
  });
  const screenplayClient = new ScreenplayWorkflowClient(sdk);

  const scriptInput = {
    title: "The Harbor Ledger",
    scriptText: [
      "# Scene 1 - Coastal Archive",
      "Detective Mara Voss inspects harbor manifest M-401 in Seattle.",
      "Archivist Julian Mercer points to the missing shipping seal.",
    ].join("\n"),
    classification: "confidential" as const,
    operation: "entity_analysis" as const,
    instruction: "Analyze character motivations without disclosing unredacted entities.",
    policyVersion: "sp-policy-v1",
    policyLayers: [
      {
        layer: "organization" as const,
        policy: {
          maxDisclosure: "pseudonymized" as const,
          allowedCategories: ["internal", "confidential", "ip_marker", "architecture", "general_ip", "pii_contact"],
          prohibitedCategories: ["credential_secret", "pii_government_id"],
          allowedProviders: ["openai"],
          requireHumanApproval: false,
        },
      },
    ],
  };

  await assert.rejects(
    () =>
      screenplayClient.prepareAndPreview("proj-sp", scriptInput, {
        grantedBy: "writer-1",
        grantedAt: now().toISOString(),
        maxAllowedDisclosure: "pseudonymized",
        approvedOperations: ["entity_analysis"],
        explicitConfirmation: false,
      }),
    ScreenplayAuthorizationError,
  );

  await assert.rejects(
    () =>
      screenplayClient.prepareAndPreview("proj-sp", scriptInput, {
        grantedBy: "writer-1",
        grantedAt: now().toISOString(),
        maxAllowedDisclosure: "structural",
        approvedOperations: ["entity_analysis"],
        explicitConfirmation: true,
      }),
    ScreenplayAuthorizationError,
  );

  const authGrant = {
    grantedBy: "writer-1",
    grantedAt: now().toISOString(),
    maxAllowedDisclosure: "pseudonymized" as const,
    approvedOperations: ["entity_analysis" as const],
    explicitConfirmation: true,
    reason: "Author-approved character relationship pass",
  };

  const preview = await screenplayClient.prepareAndPreview("proj-sp", scriptInput, authGrant);
  assert.ok(preview.assetId.length > 0);
  assert.equal(preview.effectivePolicy.maxDisclosure, "pseudonymized");
  assert.equal(preview.blockedByCeiling, false);

  const result = await screenplayClient.executeAuthorizedAnalysis(
    "proj-sp",
    preview,
    scriptInput,
    authGrant,
  );
  assert.equal(result.assetId, preview.assetId);
  assert.equal((result.task as { status: string }).status, "completed");
  assert.equal(result.authorizationSummary.grantedBy, "writer-1");
  const receipt = result.receipt as { receipt?: { taskId?: string } };
  assert.equal(receipt.receipt?.taskId, (result.task as { id: string }).id);
});

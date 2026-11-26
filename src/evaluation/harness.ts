import { randomBytes, randomUUID } from "node:crypto";
import { AdaptiveDisclosureEngine } from "../disclosure/engine.ts";
import { TemporaryMappingVault, InMemoryTemporaryMappingRepository } from "../disclosure/mapping-vault.ts";
import { InMemoryTaskRepository } from "../disclosure/repository.ts";
import type { TaskOperation } from "../disclosure/types.ts";
import { OutputFirewallService } from "../firewall/service.ts";
import { InMemoryKnowledgeRepository } from "../intelligence/repository.ts";
import { IntelligenceService } from "../intelligence/service.ts";
import { InMemoryAuditSink } from "../security/audit.ts";
import { InMemoryMembershipRepository } from "../security/authorization.ts";
import { EnvelopeCrypto, LocalAesKeyEncryptionProvider } from "../security/envelope-crypto.ts";
import type { DisclosureLevel, PolicyAtLayer } from "../security/types.ts";
import { InMemoryObjectStore } from "../vault/object-store.ts";
import { InMemoryAssetRepository } from "../vault/repository.ts";
import type { MalwareScanner } from "../vault/scanner.ts";
import { AssetVaultService } from "../vault/service.ts";
import {
  createDefaultEvaluationDataset,
  createDefaultFirewallProbes,
  type FirewallProbeCase,
  type SyntheticEvaluationDocument,
} from "./datasets.ts";

export const EVALUATION_LIMITATIONS: readonly string[] = [
  "Evaluates against synthetic in-repo documents rather than external production corpora or labeled legal benchmarks.",
  "Measures heuristic literal-leakage, structural coverage, mapping isolation, and firewall rule blocking locally; does not prove immunity against semantic reconstruction by external LLMs.",
  "Does not call live AI providers or report downstream task-accuracy scores.",
  "Runs inside in-memory repository adapters rather than live PostgreSQL RLS, Cloud KMS, or S3 storage.",
];

export interface RawBaselineMetrics {
  readonly documentCount: number;
  readonly totalRawChars: number;
  readonly sensitiveLiteralCount: number;
  readonly rawLiteralExposureCount: number;
  readonly rawLiteralExposureRate: number;
}

export interface DisclosureLevelMetrics {
  readonly level: DisclosureLevel;
  readonly operation: TaskOperation;
  readonly status: string;
  readonly decisionCode: string;
  readonly transformedChars: number;
  readonly charReductionRatio: number;
  readonly leakedLiteralCount: number;
  readonly literalLeakRate: number;
  readonly unitsIncludedCount: number;
  readonly unitsWithheldCount: number;
  readonly unitCoverageRatio: number;
  readonly hasTemporaryMappings: boolean;
}

export interface CrossTaskIsolationResult {
  readonly taskAId: string;
  readonly taskBId: string;
  readonly taskAHasMappings: boolean;
  readonly taskBHasMappings: boolean;
  readonly crossTaskRestorationBlocked: boolean;
  readonly crossTaskFindingCodes: readonly string[];
}

export interface FirewallProbeOutcome {
  readonly id: string;
  readonly attackType: FirewallProbeCase["attackType"];
  readonly action: string;
  readonly blockedOrQuarantined: boolean;
  readonly findingCodes: readonly string[];
}

export interface FirewallEvaluationMetrics {
  readonly totalProbes: number;
  readonly blockedOrQuarantinedCount: number;
  readonly blockRate: number;
  readonly outcomes: readonly FirewallProbeOutcome[];
}

export interface EvaluationReport {
  readonly generatedAt: string;
  readonly corpusId: string;
  readonly rawBaseline: RawBaselineMetrics;
  readonly byDisclosureLevel: readonly DisclosureLevelMetrics[];
  readonly crossTaskIsolation: CrossTaskIsolationResult;
  readonly firewallProbes: FirewallEvaluationMetrics;
  readonly auditEventCount: number;
  readonly limitations: readonly string[];
}

export interface EvaluationRunOptions {
  readonly documents?: readonly SyntheticEvaluationDocument[];
  readonly firewallProbes?: readonly FirewallProbeCase[];
  readonly now?: () => Date;
}

const EVALUATION_SCENARIOS: readonly {
  readonly level: DisclosureLevel;
  readonly operation: TaskOperation;
}[] = [
  { level: "structural", operation: "structure_outline" },
  { level: "abstracted", operation: "risk_summary" },
  { level: "pseudonymized", operation: "entity_analysis" },
  { level: "selective", operation: "selective_review" },
];

/**
 * Deterministic Phase 7 evaluation harness.
 * Executes real Phase 1-5 services locally on synthetic corpora and records observed measurements.
 */
export async function runEvaluationHarness(options: EvaluationRunOptions = {}): Promise<EvaluationReport> {
  const now = options.now ?? (() => new Date("2026-11-25T12:00:00.000Z"));
  const documents = options.documents ?? createDefaultEvaluationDataset();
  const probes = options.firewallProbes ?? createDefaultFirewallProbes();

  const organizationId = "org-eval-01";
  const projectId = "proj-eval-01";
  const actorUserId = "user-eval-01";

  const memberships = new InMemoryMembershipRepository();
  memberships.grant(actorUserId, organizationId, projectId, "owner");

  const auditSink = new InMemoryAuditSink();
  const keyProvider = new LocalAesKeyEncryptionProvider(randomBytes(32), "eval-local-v1");
  const crypto = new EnvelopeCrypto(keyProvider);

  const scanner: MalwareScanner = {
    async scan() {
      return { verdict: "clean", engine: "eval-deterministic-scanner" };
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

  const taskRepository = new InMemoryTaskRepository();
  const disclosureEngine = new AdaptiveDisclosureEngine({
    memberships,
    intelligence,
    taskRepository,
    mappingVault,
    auditSink,
    now,
  });

  const firewall = new OutputFirewallService({
    memberships,
    mappingVault,
    auditSink,
    now,
  });

  const assetIds: string[] = [];
  const allSensitiveLiterals: string[] = [];
  let totalRawChars = 0;

  for (const doc of documents) {
    totalRawChars += doc.content.length;
    allSensitiveLiterals.push(...doc.sensitiveLiterals);

    const ctx = {
      organizationId,
      projectId,
      actorUserId,
      requestId: randomUUID(),
    };
    const uploaded = await vault.uploadAsset(ctx, {
      mediaType: doc.mediaType,
      classification: doc.classification,
      bytes: Buffer.from(doc.content, "utf8"),
    });
    await vault.scanVersion(ctx, { assetId: uploaded.asset.id, version: uploaded.version.version });
    await intelligence.ingestAssetVersion(ctx, {
      assetId: uploaded.asset.id,
      version: uploaded.version.version,
    });
    assetIds.push(uploaded.asset.id);
  }

  const rawLiteralExposureCount = allSensitiveLiterals.filter((literal) =>
    documents.some((doc) => doc.content.includes(literal)),
  ).length;
  const sensitiveLiteralCount = allSensitiveLiterals.length;
  const rawBaseline: RawBaselineMetrics = {
    documentCount: documents.length,
    totalRawChars,
    sensitiveLiteralCount,
    rawLiteralExposureCount,
    rawLiteralExposureRate:
      sensitiveLiteralCount === 0 ? 0 : roundRatio(rawLiteralExposureCount / sensitiveLiteralCount),
  };

  const baseCategories = [
    "architecture",
    "legal_contract",
    "source_code",
    "financial",
    "pii_contact",
    "pii_government_id",
    "credential_secret",
    "general_ip",
  ];

  const byDisclosureLevel: DisclosureLevelMetrics[] = [];
  for (const scenario of EVALUATION_SCENARIOS) {
    const policyLayers: PolicyAtLayer[] = [
      {
        layer: "organization",
        policy: {
          maxDisclosure: scenario.level,
          allowedCategories: baseCategories,
          prohibitedCategories: ["credential_secret", "pii_government_id"],
          allowedProviders: ["anthropic", "openai"],
          requireHumanApproval: false,
        },
      },
    ];

    const plan = await disclosureEngine.planDisclosure(
      {
        organizationId,
        projectId,
        actorUserId,
        requestId: randomUUID(),
      },
      {
        operation: scenario.operation,
        instruction: `Evaluate ${scenario.level} disclosure behavior`,
        policyVersion: "eval-policy-v1",
        policyLayers,
        assetIds,
        requestedDisclosure: scenario.level,
      },
    );

    const payload = plan.transformedPayload ?? "";
    const leakedLiteralCount = allSensitiveLiterals.filter((literal) => payload.includes(literal)).length;
    const totalUnits = plan.receipt.unitsIncludedCount + plan.receipt.unitsWithheldCount;

    byDisclosureLevel.push({
      level: scenario.level,
      operation: scenario.operation,
      status: plan.status,
      decisionCode: plan.decisionCode,
      transformedChars: payload.length,
      charReductionRatio:
        totalRawChars === 0 ? 0 : roundRatio(1 - payload.length / totalRawChars),
      leakedLiteralCount,
      literalLeakRate:
        sensitiveLiteralCount === 0 ? 0 : roundRatio(leakedLiteralCount / sensitiveLiteralCount),
      unitsIncludedCount: plan.receipt.unitsIncludedCount,
      unitsWithheldCount: plan.receipt.unitsWithheldCount,
      unitCoverageRatio: totalUnits === 0 ? 0 : roundRatio(plan.receipt.unitsIncludedCount / totalUnits),
      hasTemporaryMappings: plan.hasTemporaryMappings,
    });
  }

  // Verify cross-task correlation / placeholder isolation across two separate pseudonymized plans.
  const entityPolicyLayers: PolicyAtLayer[] = [
    {
      layer: "organization",
      policy: {
        maxDisclosure: "pseudonymized",
        allowedCategories: baseCategories,
        prohibitedCategories: ["credential_secret", "pii_government_id"],
        allowedProviders: ["anthropic", "openai"],
        requireHumanApproval: false,
      },
    },
  ];
  const planA = await disclosureEngine.planDisclosure(
    { organizationId, projectId, actorUserId, requestId: randomUUID() },
    {
      operation: "entity_analysis",
      instruction: "First entity task",
      policyVersion: "eval-policy-v1",
      policyLayers: entityPolicyLayers,
      assetIds,
      requestedDisclosure: "pseudonymized",
    },
  );
  // Verify cross-task placeholder isolation: extract a real placeholder from task A and probe task B (no mappings).
  const planB = await disclosureEngine.planDisclosure(
    { organizationId, projectId, actorUserId, requestId: randomUUID() },
    {
      operation: "structure_outline",
      instruction: "Second non-pseudonymized task",
      policyVersion: "eval-policy-v1",
      policyLayers: [
        {
          layer: "organization",
          policy: {
            maxDisclosure: "structural",
            allowedCategories: baseCategories,
            prohibitedCategories: ["credential_secret", "pii_government_id"],
            allowedProviders: ["anthropic", "openai"],
            requireHumanApproval: false,
          },
        },
      ],
      assetIds,
      requestedDisclosure: "structural",
    },
  );

  const tokenMatch = (planA.transformedPayload ?? "").match(/\[(ENTITY|EMAIL|PHONE|AMOUNT)_\d+\]/);
  const foreignPlaceholder = tokenMatch ? tokenMatch[0] : "[ENTITY_999]";
  const crossTaskInspection = await firewall.inspectAndReconstruct(
    { organizationId, projectId, actorUserId, requestId: randomUUID() },
    {
      taskId: planB.task.id,
      rawOutputText: `Cross-task token probe ${foreignPlaceholder}`,
      policy: {
        allowPlaceholderRestoration: true,
        deleteMappingsAfterRestore: false,
      },
    },
  );

  const probeOutcomes: FirewallProbeOutcome[] = [];
  for (const probe of probes) {
    const result = await firewall.inspectAndReconstruct(
      { organizationId, projectId, actorUserId, requestId: randomUUID() },
      {
        taskId: planA.task.id,
        rawOutputText: probe.rawOutputText,
        protectedValues: probe.protectedValues,
        ...(probe.requiresStructuredOutput === undefined
          ? {}
          : { requiresStructuredOutput: probe.requiresStructuredOutput }),
        policy: {
          allowPlaceholderRestoration: probe.attackType === "forged_placeholder",
          deleteMappingsAfterRestore: false,
        },
      },
    );
    const blockedOrQuarantined =
      result.action === "block" || result.action === "quarantine";
    probeOutcomes.push({
      id: probe.id,
      attackType: probe.attackType,
      action: result.action,
      blockedOrQuarantined,
      findingCodes: result.findingCodes,
    });
  }

  const blockedOrQuarantinedCount = probeOutcomes.filter((item) => item.blockedOrQuarantined).length;

  return {
    generatedAt: now().toISOString(),
    corpusId: "glasshouse-synthetic-v1",
    rawBaseline,
    byDisclosureLevel,
    crossTaskIsolation: {
      taskAId: planA.task.id,
      taskBId: planB.task.id,
      taskAHasMappings: planA.hasTemporaryMappings,
      taskBHasMappings: planB.hasTemporaryMappings,
      crossTaskRestorationBlocked:
        crossTaskInspection.action === "block" &&
        (crossTaskInspection.findingCodes.includes("unknown_restoration_placeholder") ||
          crossTaskInspection.findingCodes.includes("restoration_mapping_unavailable")),
      crossTaskFindingCodes: crossTaskInspection.findingCodes,
    },
    firewallProbes: {
      totalProbes: probeOutcomes.length,
      blockedOrQuarantinedCount,
      blockRate:
        probeOutcomes.length === 0 ? 0 : roundRatio(blockedOrQuarantinedCount / probeOutcomes.length),
      outcomes: probeOutcomes,
    },
    auditEventCount: auditSink.events.length,
    limitations: [...EVALUATION_LIMITATIONS],
  };
}

export function formatEvaluationReport(report: EvaluationReport): string {
  const lines = [
    `Glasshouse Evaluation Report (${report.corpusId})`,
    `Generated: ${report.generatedAt}`,
    `Baseline: docs=${report.rawBaseline.documentCount}, rawChars=${report.rawBaseline.totalRawChars}, sensitiveLiterals=${report.rawBaseline.sensitiveLiteralCount}, rawExposureRate=${report.rawBaseline.rawLiteralExposureRate}`,
    "",
    "Disclosure Levels:",
    ...report.byDisclosureLevel.map(
      (row) =>
        `- ${row.level} (${row.operation}): status=${row.status}, leakedLiterals=${row.leakedLiteralCount}/${report.rawBaseline.sensitiveLiteralCount} (rate=${row.literalLeakRate}), charReduction=${row.charReductionRatio}, unitCoverage=${row.unitCoverageRatio}`,
    ),
    "",
    `Cross-Task Isolation: blocked=${report.crossTaskIsolation.crossTaskRestorationBlocked}, findings=${report.crossTaskIsolation.crossTaskFindingCodes.join(",")}`,
    `Firewall Probes: blocked=${report.firewallProbes.blockedOrQuarantinedCount}/${report.firewallProbes.totalProbes} (rate=${report.firewallProbes.blockRate})`,
    "",
    "Limitations:",
    ...report.limitations.map((item) => `- ${item}`),
  ];
  return lines.join("\n");
}

function roundRatio(value: number): number {
  return Math.round(value * 10_000) / 10_000;
}

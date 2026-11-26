import { createAuditEvent, type AuditInput, type AuditSink } from "../security/audit.ts";
import { requireCurrentProjectRole, type MembershipRepository } from "../security/authorization.ts";
import { AuthorizationError, type Role } from "../security/types.ts";
import type { AssetVaultService } from "../vault/service.ts";
import {
  assertSafeIdentifier,
  assertValidVersion,
  AssetNotFoundError,
  AssetStateError,
  AssetValidationError,
  type AssetActorContext,
  type AssetVersionRef,
} from "../vault/types.ts";
import { DeterministicClassifier } from "./classifier.ts";
import { createDefaultParserRegistry, type ParserLimits, type ParserRegistry } from "./parsers.ts";
import type { KnowledgeRepository } from "./repository.ts";
import {
  ClassificationError,
  ParserError,
  SENSITIVITY_RANK,
  type AssetKnowledgeResult,
  type IngestionSummary,
  type KnowledgeQueryFilter,
  type ParsedDocument,
} from "./types.ts";

export interface IntelligenceServiceOptions {
  readonly memberships: MembershipRepository;
  readonly vault: AssetVaultService;
  readonly repository: KnowledgeRepository;
  readonly auditSink: AuditSink;
  readonly parsers?: ParserRegistry;
  readonly classifier?: DeterministicClassifier;
  readonly parserLimits?: Partial<ParserLimits>;
  readonly now?: () => Date;
}

export interface PurgeKnowledgeResult {
  readonly assetId: string;
  readonly purgedUnitCount: number;
  readonly purgedAt: Date;
}

/**
 * Phase 2 IP Intelligence service.
 * Reads only scan-verified assets from the Asset Vault, runs bounded zero-network parsers and
 * deterministic classifiers, zeroes plaintext buffers in `finally`, and persists tenant-scoped knowledge.
 */
export class IntelligenceService {
  private readonly memberships: MembershipRepository;
  private readonly vault: AssetVaultService;
  private readonly repository: KnowledgeRepository;
  private readonly auditSink: AuditSink;
  private readonly parsers: ParserRegistry;
  private readonly classifier: DeterministicClassifier;
  private readonly parserLimits: Partial<ParserLimits> | undefined;
  private readonly now: () => Date;

  constructor(options: IntelligenceServiceOptions) {
    this.memberships = options.memberships;
    this.vault = options.vault;
    this.repository = options.repository;
    this.auditSink = options.auditSink;
    this.parsers = options.parsers ?? createDefaultParserRegistry();
    this.classifier = options.classifier ?? new DeterministicClassifier();
    this.parserLimits = options.parserLimits;
    this.now = options.now ?? (() => new Date());
  }

  async ingestAssetVersion(
    context: AssetActorContext,
    ref: AssetVersionRef,
  ): Promise<IngestionSummary> {
    await this.authorize(context, "developer", "intelligence.ingest");
    await this.validateVersionRefWithAudit(context, "intelligence.ingest", ref);

    const readResult = await this.vault.readAssetVersion(context, ref);
    let parsed: ParsedDocument;
    let graph: Awaited<ReturnType<DeterministicClassifier["buildKnowledgeGraph"]>>;

    try {
      const extractedAt = this.now();
      parsed = this.parsers.parse(
        readResult.bytes,
        {
          assetId: readResult.asset.id,
          version: readResult.version.version,
          mediaType: readResult.version.mediaType,
        },
        this.parserLimits,
      );
      graph = await this.classifier.buildKnowledgeGraph({
        organizationId: context.organizationId,
        projectId: context.projectId,
        assetId: readResult.asset.id,
        version: readResult.version.version,
        sourceClassification: readResult.asset.classification,
        sourceChecksumSha256: readResult.version.checksumSha256,
        parsed,
        extractedAt,
      });
    } catch (error) {
      if (error instanceof ParserError || error instanceof ClassificationError) {
        await this.tryAudit(context, "intelligence.ingest", {
          policyDecision: "deny",
          errorCategory: error.code,
        });
      }
      throw error;
    } finally {
      readResult.bytes.fill(0);
    }

    const ingestedAt = this.now();
    await this.repository.replaceAssetVersionKnowledge(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      readResult.asset.id,
      readResult.version.version,
      graph.units,
      graph.edges,
      ingestedAt,
    );

    await this.emitAudit(context, "intelligence.ingest", { policyDecision: "allow" });
    return {
      assetId: readResult.asset.id,
      version: readResult.version.version,
      parserId: parsed.parserId,
      parserVersion: parsed.parserVersion,
      unitCount: graph.units.length,
      edgeCount: graph.edges.length,
      highestSensitivity: graph.highestSensitivity,
      categories: graph.categories,
      ingestedAt,
    };
  }

  async listAssetKnowledge(
    context: AssetActorContext,
    ref: AssetVersionRef,
  ): Promise<AssetKnowledgeResult> {
    await this.authorize(context, "viewer", "intelligence.knowledge.read");
    await this.validateVersionRefWithAudit(context, "intelligence.knowledge.read", ref);

    const assetInfo = await this.vault.getAsset(context, ref.assetId);
    if (assetInfo.asset.status === "deleted") {
      throw new AssetStateError("asset_deleted", "Asset has been deleted");
    }

    const targetVersion = ref.version ?? assetInfo.asset.currentVersion;
    const versionInfo = assetInfo.versions.find((item) => item.version === targetVersion);
    if (!versionInfo) {
      throw new AssetNotFoundError("Asset version not found");
    }
    if (versionInfo.status === "deleted") {
      throw new AssetStateError("asset_deleted", "Asset version has been deleted");
    }

    const knowledge = await this.repository.listAssetVersionKnowledge(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      assetInfo.asset.id,
      targetVersion,
    );
    await this.emitAudit(context, "intelligence.knowledge.read", { policyDecision: "allow" });
    return knowledge;
  }

  async queryProjectKnowledge(
    context: AssetActorContext,
    filter?: KnowledgeQueryFilter,
  ): Promise<AssetKnowledgeResult> {
    await this.authorize(context, "viewer", "intelligence.knowledge.query");
    await this.validateQueryFilterWithAudit(context, filter);

    if (filter?.assetId !== undefined) {
      const assetInfo = await this.vault.getAsset(context, filter.assetId);
      if (assetInfo.asset.status === "deleted") {
        throw new AssetStateError("asset_deleted", "Asset has been deleted");
      }
      const result = await this.repository.queryProjectKnowledge(
        context.actorUserId,
        context.organizationId,
        context.projectId,
        filter,
      );
      await this.emitAudit(context, "intelligence.knowledge.query", { policyDecision: "allow" });
      return result;
    }

    const projectAssets = await this.vault.listAssets(context);
    const activeAssetIds = new Set(
      projectAssets.filter((asset) => asset.status !== "deleted").map((asset) => asset.id),
    );

    const raw = await this.repository.queryProjectKnowledge(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      filter,
    );
    const units = raw.units.filter((unit) => activeAssetIds.has(unit.assetId));
    const unitIds = new Set(units.map((unit) => unit.id));
    const edges = raw.edges.filter(
      (edge) => unitIds.has(edge.sourceUnitId) && unitIds.has(edge.targetUnitId),
    );

    await this.emitAudit(context, "intelligence.knowledge.query", { policyDecision: "allow" });
    return { units, edges };
  }

  async purgeAssetKnowledge(
    context: AssetActorContext,
    assetId: string,
  ): Promise<PurgeKnowledgeResult> {
    await this.authorize(context, "administrator", "intelligence.knowledge.purge");
    await this.validateAssetIdWithAudit(context, "intelligence.knowledge.purge", assetId);

    const purgedAt = this.now();
    const purgedUnitCount = await this.repository.markAssetDeleted(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      assetId,
      purgedAt,
    );

    await this.emitAudit(context, "intelligence.knowledge.purge", { policyDecision: "allow" });
    return {
      assetId,
      purgedUnitCount,
      purgedAt,
    };
  }

  private async authorize(
    context: AssetActorContext,
    minimumRole: Role,
    action: string,
  ): Promise<void> {
    assertSafeIdentifier(context.organizationId, "organizationId");
    assertSafeIdentifier(context.projectId, "projectId");
    assertSafeIdentifier(context.actorUserId, "actorUserId");
    assertSafeIdentifier(context.requestId, "requestId");

    try {
      await requireCurrentProjectRole(
        this.memberships,
        context.actorUserId,
        context.organizationId,
        context.projectId,
        minimumRole,
      );
    } catch (error) {
      if (error instanceof AuthorizationError) {
        await this.tryAudit(context, action, {
          policyDecision: "deny",
          errorCategory: "authorization_denied",
        });
      }
      throw error;
    }
  }

  private async validateAssetIdWithAudit(
    context: AssetActorContext,
    action: string,
    assetId: string,
  ): Promise<void> {
    try {
      assertSafeIdentifier(assetId, "assetId");
    } catch (error) {
      if (error instanceof AssetValidationError) {
        await this.tryAudit(context, action, {
          policyDecision: "deny",
          errorCategory: error.code,
        });
      }
      throw error;
    }
  }

  private async validateVersionRefWithAudit(
    context: AssetActorContext,
    action: string,
    ref: AssetVersionRef,
  ): Promise<void> {
    try {
      assertSafeIdentifier(ref.assetId, "assetId");
      if (ref.version !== undefined) {
        assertValidVersion(ref.version);
      }
    } catch (error) {
      if (error instanceof AssetValidationError) {
        await this.tryAudit(context, action, {
          policyDecision: "deny",
          errorCategory: error.code,
        });
      }
      throw error;
    }
  }

  private async validateQueryFilterWithAudit(
    context: AssetActorContext,
    filter?: KnowledgeQueryFilter,
  ): Promise<void> {
    if (!filter) return;
    try {
      if (filter.assetId !== undefined) {
        assertSafeIdentifier(filter.assetId, "assetId");
      }
      if (filter.version !== undefined) {
        assertValidVersion(filter.version);
      }
      if (filter.maxSensitivity !== undefined && !(filter.maxSensitivity in SENSITIVITY_RANK)) {
        throw new AssetValidationError("invalid_classification", "Invalid maxSensitivity filter");
      }
    } catch (error) {
      if (error instanceof AssetValidationError) {
        await this.tryAudit(context, "intelligence.knowledge.query", {
          policyDecision: "deny",
          errorCategory: error.code,
        });
      }
      throw error;
    }
  }

  private async emitAudit(
    context: AssetActorContext,
    action: string,
    fields: Pick<AuditInput, "policyDecision" | "errorCategory">,
  ): Promise<void> {
    const event = createAuditEvent(
      {
        requestId: context.requestId,
        organizationId: context.organizationId,
        projectId: context.projectId,
        actorId: context.actorUserId,
        action,
        ...(fields.policyDecision === undefined ? {} : { policyDecision: fields.policyDecision }),
        ...(fields.errorCategory === undefined ? {} : { errorCategory: fields.errorCategory }),
      },
      this.now,
    );
    await this.auditSink.append(event);
  }

  private async tryAudit(
    context: AssetActorContext,
    action: string,
    fields: Pick<AuditInput, "policyDecision" | "errorCategory">,
  ): Promise<void> {
    try {
      await this.emitAudit(context, action, fields);
    } catch {
      // Preserve primary denial or validation/parser error.
    }
  }
}

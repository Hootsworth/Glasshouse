import { randomUUID } from "node:crypto";
import type { TemporaryMappingVault } from "../disclosure/mapping-vault.ts";
import type { IntelligenceService } from "../intelligence/service.ts";
import { createAuditEvent, type AuditInput, type AuditSink } from "../security/audit.ts";
import { requireCurrentProjectRole, type MembershipRepository } from "../security/authorization.ts";
import type { KeyEncryptionProvider } from "../security/envelope-crypto.ts";
import { resolvePolicy } from "../security/policy.ts";
import {
  AuthorizationError,
  DISCLOSURE_RANK,
  type DisclosurePolicy,
  type PolicyAtLayer,
  type Role,
} from "../security/types.ts";
import type { AssetVaultService } from "../vault/service.ts";
import { assertSafeIdentifier, type AssetActorContext } from "../vault/types.ts";
import type { GovernanceRepository } from "./repository.ts";
import {
  GovernanceError,
  type AuditQueryFilter,
  type AuditQueryResult,
  type DeletionJobRecord,
  type EffectivePolicyResolution,
  type ProjectMetadataExport,
  type PublishPolicyInput,
  type RotateProjectKeysResult,
  type ScopeLookupInput,
  type StoredPolicyRecord,
} from "./types.ts";

export interface GovernanceServiceOptions {
  readonly memberships: MembershipRepository;
  readonly repository: GovernanceRepository;
  readonly vault: AssetVaultService;
  readonly intelligence: IntelligenceService;
  readonly mappingVault: TemporaryMappingVault;
  readonly auditSink: AuditSink;
  readonly now?: () => Date;
}

/**
 * Phase 8 Governance service.
 * Manages hierarchical policy publishing/resolution, content-free audit queries,
 * auditable multi-store asset deletion, metadata export, key rotation, and mapping sweeps.
 */
export class GovernanceService {
  private readonly memberships: MembershipRepository;
  private readonly repository: GovernanceRepository;
  private readonly vault: AssetVaultService;
  private readonly intelligence: IntelligenceService;
  private readonly mappingVault: TemporaryMappingVault;
  private readonly auditSink: AuditSink;
  private readonly now: () => Date;

  constructor(options: GovernanceServiceOptions) {
    this.memberships = options.memberships;
    this.repository = options.repository;
    this.vault = options.vault;
    this.intelligence = options.intelligence;
    this.mappingVault = options.mappingVault;
    this.auditSink = options.auditSink;
    this.now = options.now ?? (() => new Date());
  }

  async publishPolicy(
    context: AssetActorContext,
    input: PublishPolicyInput,
  ): Promise<StoredPolicyRecord> {
    await this.authorize(context, "administrator", "governance.policy.publish");
    validatePublishPolicyInput(context, input);

    const timestamp = this.now();
    const record: StoredPolicyRecord = {
      id: randomUUID(),
      organizationId: context.organizationId,
      ...(input.scopeType === "organization" ? {} : { projectId: context.projectId }),
      scopeType: input.scopeType,
      scopeId: input.scopeId,
      version: input.version,
      policy: clonePolicy(input.policy),
      createdBy: context.actorUserId,
      createdAt: timestamp,
      updatedAt: timestamp,
    };

    const saved = await this.repository.upsertPolicy(context.actorUserId, record);
    await this.emitAudit(context, "governance.policy.publish", {
      policyDecision: "allow",
    });
    return saved;
  }

  async listPolicies(context: AssetActorContext): Promise<readonly StoredPolicyRecord[]> {
    await this.authorize(context, "analyst", "governance.policy.list");
    return this.repository.listProjectPolicies(
      context.actorUserId,
      context.organizationId,
      context.projectId,
    );
  }

  async resolveEffectiveScopePolicy(
    context: AssetActorContext,
    scope: ScopeLookupInput = {},
  ): Promise<EffectivePolicyResolution> {
    await this.authorize(context, "analyst", "governance.policy.resolve");
    if (scope.assetId !== undefined) assertSafeIdentifier(scope.assetId, "assetId");
    if (scope.taskId !== undefined) assertSafeIdentifier(scope.taskId, "taskId");

    const orgPolicy = await this.repository.findPolicy(
      context.actorUserId,
      context.organizationId,
      "organization",
      context.organizationId,
    );
    if (!orgPolicy) {
      throw new GovernanceError(
        "policy_not_found",
        "Missing baseline organization policy for tenant",
      );
    }

    const chain: StoredPolicyRecord[] = [orgPolicy];
    const projectPolicy = await this.repository.findPolicy(
      context.actorUserId,
      context.organizationId,
      "project",
      context.projectId,
      context.projectId,
    );
    if (projectPolicy) {
      chain.push(projectPolicy);
    }

    if (scope.assetId) {
      const assetPolicy = await this.repository.findPolicy(
        context.actorUserId,
        context.organizationId,
        "asset",
        scope.assetId,
        context.projectId,
      );
      if (assetPolicy) {
        chain.push(assetPolicy);
      }
    }

    if (scope.taskId) {
      const taskPolicy = await this.repository.findPolicy(
        context.actorUserId,
        context.organizationId,
        "task",
        scope.taskId,
        context.projectId,
      );
      if (taskPolicy) {
        chain.push(taskPolicy);
      }
    }

    const layers: PolicyAtLayer[] = chain.map((item) => ({
      layer: item.scopeType,
      policy: item.policy,
    }));

    return {
      effectivePolicy: resolvePolicy(layers),
      versions: chain.map((item) => ({
        layer: item.scopeType,
        scopeId: item.scopeId,
        version: item.version,
      })),
    };
  }

  async queryAuditEvents(
    context: AssetActorContext,
    filter: AuditQueryFilter = {},
  ): Promise<AuditQueryResult> {
    await this.authorize(context, "administrator", "governance.audit.query");
    if (filter.limit !== undefined && (!Number.isSafeInteger(filter.limit) || filter.limit < 1)) {
      throw new GovernanceError("invalid_input", "Audit query limit must be a positive integer");
    }
    return this.repository.queryAuditEvents(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      filter,
    );
  }

  async executeAssetDeletion(
    context: AssetActorContext,
    assetId: string,
  ): Promise<DeletionJobRecord> {
    await this.authorize(context, "administrator", "governance.asset.delete");
    assertSafeIdentifier(assetId, "assetId");

    const requestedAt = this.now();
    const jobId = randomUUID();
    const initialJob: DeletionJobRecord = {
      id: jobId,
      organizationId: context.organizationId,
      projectId: context.projectId,
      assetId,
      requestedBy: context.actorUserId,
      status: "pending",
      purgedObjectCount: 0,
      pendingPurgeCount: 0,
      purgedKnowledgeUnits: 0,
      requestedAt,
    };
    await this.repository.createDeletionJob(context.actorUserId, initialJob);

    try {
      const vaultResult = await this.vault.deleteAsset(context, assetId);
      const knowledgeResult = await this.intelligence.purgeAssetKnowledge(context, assetId);
      const completedAt = this.now();
      const status = vaultResult.pendingPurgeCount > 0 ? "partial" : "completed";

      await this.repository.updateDeletionJob(
        context.actorUserId,
        context.organizationId,
        context.projectId,
        jobId,
        {
          status,
          purgedObjectCount: vaultResult.purgedObjectCount,
          pendingPurgeCount: vaultResult.pendingPurgeCount,
          purgedKnowledgeUnits: knowledgeResult.purgedUnitCount,
          completedAt,
        },
      );

      await this.emitAudit(context, "governance.asset.delete", {
        policyDecision: "allow",
      });

      return {
        id: jobId,
        organizationId: context.organizationId,
        projectId: context.projectId,
        assetId,
        requestedBy: context.actorUserId,
        status,
        purgedObjectCount: vaultResult.purgedObjectCount,
        pendingPurgeCount: vaultResult.pendingPurgeCount,
        purgedKnowledgeUnits: knowledgeResult.purgedUnitCount,
        requestedAt,
        completedAt,
      };
    } catch (error) {
      const errorCode =
        error && typeof error === "object" && "code" in error && typeof error.code === "string"
          ? error.code
          : "deletion_failed";
      await this.repository.updateDeletionJob(
        context.actorUserId,
        context.organizationId,
        context.projectId,
        jobId,
        {
          status: "failed",
          purgedObjectCount: 0,
          pendingPurgeCount: 0,
          purgedKnowledgeUnits: 0,
          completedAt: this.now(),
          errorCode,
        },
      );
      await this.emitAudit(context, "governance.asset.delete", {
        policyDecision: "deny",
        errorCategory: errorCode,
      });
      throw error;
    }
  }

  async exportProjectMetadata(context: AssetActorContext): Promise<ProjectMetadataExport> {
    await this.authorize(context, "administrator", "governance.project.export");
    const [assets, policies, deletionJobs, audit] = await Promise.all([
      this.vault.listAssets(context),
      this.repository.listProjectPolicies(context.actorUserId, context.organizationId, context.projectId),
      this.repository.listDeletionJobs(context.actorUserId, context.organizationId, context.projectId),
      this.repository.queryAuditEvents(context.actorUserId, context.organizationId, context.projectId, {
        limit: 200,
      }),
    ]);

    await this.emitAudit(context, "governance.project.export", {
      policyDecision: "allow",
    });

    return {
      exportedAt: this.now(),
      organizationId: context.organizationId,
      projectId: context.projectId,
      assetCount: assets.length,
      assets,
      policies,
      deletionJobs,
      auditEvents: audit.events,
    };
  }

  async rotateProjectAssetKeys(
    context: AssetActorContext,
    destinationKeyProvider: KeyEncryptionProvider,
  ): Promise<RotateProjectKeysResult> {
    await this.authorize(context, "administrator", "governance.keys.rotate");
    const assets = await this.vault.listAssets(context);

    let rotatedAssetCount = 0;
    let rotatedVersionCount = 0;
    let skippedCount = 0;

    for (const asset of assets) {
      if (asset.status === "deleted" || asset.status === "rejected") {
        skippedCount += 1;
        continue;
      }

      const detail = await this.vault.getAsset(context, asset.id);
      let assetRotated = false;
      for (const version of detail.versions) {
        if (version.status === "deleted" || version.status === "rejected") {
          skippedCount += 1;
          continue;
        }
        await this.vault.rewrapVersionKey(
          context,
          { assetId: asset.id, version: version.version },
          destinationKeyProvider,
        );
        rotatedVersionCount += 1;
        assetRotated = true;
      }
      if (assetRotated) {
        rotatedAssetCount += 1;
      }
    }

    await this.emitAudit(context, "governance.keys.rotate", {
      policyDecision: "allow",
    });

    return {
      rotatedAssetCount,
      rotatedVersionCount,
      skippedCount,
      completedAt: this.now(),
    };
  }

  async purgeExpiredMappings(context: AssetActorContext): Promise<{ readonly purgedCount: number }> {
    await this.authorize(context, "administrator", "governance.mappings.purge");
    const purgedCount = await this.mappingVault.purgeExpired(this.now());
    await this.emitAudit(context, "governance.mappings.purge", {
      policyDecision: "allow",
    });
    return { purgedCount };
  }

  private async authorize(
    context: AssetActorContext,
    minimumRole: Role,
    eventType: string,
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
        await this.emitAudit(context, eventType, {
          policyDecision: "deny",
          errorCategory: "authorization_denied",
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
    await this.auditSink.append(
      createAuditEvent(
        {
          organizationId: context.organizationId,
          projectId: context.projectId,
          actorId: context.actorUserId,
          requestId: context.requestId,
          action,
          policyDecision: fields.policyDecision,
          ...(fields.errorCategory === undefined ? {} : { errorCategory: fields.errorCategory }),
        },
        this.now,
      ),
    );
  }
}

function validatePublishPolicyInput(context: AssetActorContext, input: PublishPolicyInput): void {
  assertSafeIdentifier(input.scopeId, "scopeId");
  assertSafeIdentifier(input.version, "version");

  if (input.scopeType === "organization" && input.scopeId !== context.organizationId) {
    throw new GovernanceError(
      "invalid_input",
      "Organization-scoped policy must target the caller organizationId",
    );
  }
  if (input.scopeType === "project" && input.scopeId !== context.projectId) {
    throw new GovernanceError(
      "invalid_input",
      "Project-scoped policy must target the caller projectId",
    );
  }
  if (!(input.policy.maxDisclosure in DISCLOSURE_RANK)) {
    throw new GovernanceError("invalid_input", "Policy maxDisclosure is invalid");
  }
  if (
    !Array.isArray(input.policy.allowedCategories) ||
    !Array.isArray(input.policy.prohibitedCategories) ||
    !Array.isArray(input.policy.allowedProviders) ||
    typeof input.policy.requireHumanApproval !== "boolean"
  ) {
    throw new GovernanceError("invalid_input", "Policy structure is incomplete or invalid");
  }
}

function clonePolicy(policy: DisclosurePolicy): DisclosurePolicy {
  return {
    maxDisclosure: policy.maxDisclosure,
    allowedCategories: [...policy.allowedCategories],
    prohibitedCategories: [...policy.prohibitedCategories],
    allowedProviders: [...policy.allowedProviders],
    requireHumanApproval: policy.requireHumanApproval,
  };
}

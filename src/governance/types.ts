import type { AuditEvent } from "../security/audit.ts";
import type { DisclosurePolicy, EffectivePolicy, PolicyLayer } from "../security/types.ts";
import type { AssetSummary } from "../vault/types.ts";

export type PolicyScopeType = PolicyLayer;

export type DeletionJobStatus = "pending" | "completed" | "partial" | "failed";

export interface StoredPolicyRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId?: string;
  readonly scopeType: PolicyScopeType;
  readonly scopeId: string;
  readonly version: string;
  readonly policy: DisclosurePolicy;
  readonly createdBy: string;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface PublishPolicyInput {
  readonly scopeType: PolicyScopeType;
  readonly scopeId: string;
  readonly version: string;
  readonly policy: DisclosurePolicy;
}

export interface ScopeLookupInput {
  readonly assetId?: string;
  readonly taskId?: string;
}

export interface EffectivePolicyResolution {
  readonly effectivePolicy: EffectivePolicy;
  readonly versions: readonly {
    readonly layer: PolicyScopeType;
    readonly scopeId: string;
    readonly version: string;
  }[];
}

export interface DeletionJobRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId: string;
  readonly assetId: string;
  readonly requestedBy: string;
  readonly status: DeletionJobStatus;
  readonly purgedObjectCount: number;
  readonly pendingPurgeCount: number;
  readonly purgedKnowledgeUnits: number;
  readonly requestedAt: Date;
  readonly completedAt?: Date;
  readonly errorCode?: string;
}

export interface AuditQueryFilter {
  readonly action?: string;
  readonly policyDecision?: "allow" | "deny" | "approval_required";
  readonly since?: Date;
  readonly until?: Date;
  readonly limit?: number;
  readonly cursor?: string;
}

export interface AuditQueryResult {
  readonly events: readonly AuditEvent[];
  readonly nextCursor?: string;
}

export interface ProjectMetadataExport {
  readonly exportedAt: Date;
  readonly organizationId: string;
  readonly projectId: string;
  readonly assetCount: number;
  readonly assets: readonly AssetSummary[];
  readonly policies: readonly StoredPolicyRecord[];
  readonly deletionJobs: readonly DeletionJobRecord[];
  readonly auditEvents: readonly AuditEvent[];
}

export interface RotateProjectKeysResult {
  readonly rotatedAssetCount: number;
  readonly rotatedVersionCount: number;
  readonly skippedCount: number;
  readonly completedAt: Date;
}

export type GovernanceErrorCode =
  | "invalid_input"
  | "policy_not_found"
  | "conflict"
  | "deletion_failed";

export class GovernanceError extends Error {
  readonly code: GovernanceErrorCode;

  constructor(code: GovernanceErrorCode, message: string) {
    super(message);
    this.name = "GovernanceError";
    this.code = code;
  }
}

import type { DisclosureLevel, EffectivePolicy, PolicyAtLayer } from "../security/types.ts";
import type { WrappedKey } from "../security/envelope-crypto.ts";
import { assertSafeIdentifier } from "../vault/types.ts";

export const HEURISTIC_DISCLOSURE_NOTICE =
  "Transformations reduce direct exposure heuristically and are not cryptographic privacy guarantees or proof against semantic reconstruction.";

export type TaskOperation =
  | "structure_outline"
  | "risk_summary"
  | "entity_analysis"
  | "selective_review"
  | "verbatim_edit";

export type TransformationType =
  | "structural_skeleton"
  | "abstracted_summary"
  | "pseudonymization"
  | "selective_redaction"
  | "original_passthrough";

export type TaskStatus =
  | "planned"
  | "approval_required"
  | "insufficient_information"
  | "blocked"
  | "completed"
  | "failed";

export type TaskDecisionCode =
  | "allowed"
  | "approval_required"
  | "insufficient_authorized_context"
  | "disclosure_ceiling_exceeded"
  | "prohibited_category_only"
  | "outbound_check_failed"
  | "no_eligible_provider"
  | "provider_failed"
  | "output_firewall_blocked"
  | "output_firewall_quarantined";

export type ProviderCapability = "text_generation" | "structured_json" | "long_context";

export interface OperationSpec {
  readonly operation: TaskOperation;
  readonly minimumDisclosure: DisclosureLevel;
  readonly defaultPreferredDisclosure: DisclosureLevel;
  readonly minimumAuthorizedUnits: number;
  readonly requiresStructuredOutput: boolean;
  readonly requiredCapability: ProviderCapability;
}

export const OPERATION_SPECS: Readonly<Record<TaskOperation, OperationSpec>> = {
  structure_outline: {
    operation: "structure_outline",
    minimumDisclosure: "structural",
    defaultPreferredDisclosure: "structural",
    minimumAuthorizedUnits: 1,
    requiresStructuredOutput: true,
    requiredCapability: "structured_json",
  },
  risk_summary: {
    operation: "risk_summary",
    minimumDisclosure: "abstracted",
    defaultPreferredDisclosure: "abstracted",
    minimumAuthorizedUnits: 1,
    requiresStructuredOutput: false,
    requiredCapability: "text_generation",
  },
  entity_analysis: {
    operation: "entity_analysis",
    minimumDisclosure: "pseudonymized",
    defaultPreferredDisclosure: "pseudonymized",
    minimumAuthorizedUnits: 1,
    requiresStructuredOutput: false,
    requiredCapability: "text_generation",
  },
  selective_review: {
    operation: "selective_review",
    minimumDisclosure: "selective",
    defaultPreferredDisclosure: "selective",
    minimumAuthorizedUnits: 1,
    requiresStructuredOutput: false,
    requiredCapability: "text_generation",
  },
  verbatim_edit: {
    operation: "verbatim_edit",
    minimumDisclosure: "original",
    defaultPreferredDisclosure: "original",
    minimumAuthorizedUnits: 1,
    requiresStructuredOutput: false,
    requiredCapability: "text_generation",
  },
};

export interface HumanApprovalRecord {
  readonly approvedBy: string;
  readonly approvedAt: Date;
  readonly maxApprovedDisclosure: DisclosureLevel;
  readonly reason?: string;
}

export interface PseudonymEntry {
  readonly placeholder: string;
  readonly originalValue: string;
  readonly category: string;
}

export interface TemporaryMappingRecord {
  readonly taskId: string;
  readonly organizationId: string;
  readonly projectId: string;
  readonly encryptionAlgorithm: "AES-256-GCM";
  readonly encryptionNonce: string;
  readonly encryptionTag: string;
  readonly wrappedDataKey: WrappedKey;
  readonly mappingCiphertext: string;
  readonly createdAt: Date;
  readonly expiresAt: Date;
}

/** Content-free disclosure receipt. Never stores raw transformed text or mapping secrets. */
export interface DisclosureReceipt {
  readonly id: string;
  readonly taskId: string;
  readonly organizationId: string;
  readonly projectId: string;
  readonly operation: TaskOperation;
  readonly disclosureLevel: DisclosureLevel;
  readonly transformationTypes: readonly TransformationType[];
  readonly categoriesUsed: readonly string[];
  readonly categoriesWithheld: readonly string[];
  readonly unitsIncludedCount: number;
  readonly unitsWithheldCount: number;
  readonly validationResult: "passed" | "failed" | "skipped";
  readonly validationCodes: readonly string[];
  readonly heuristicNotice: string;
  readonly mappingId?: string;
  readonly createdAt: Date;
}

export interface TaskRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId: string;
  readonly requesterId: string;
  readonly status: TaskStatus;
  readonly operation: TaskOperation;
  readonly policyVersion: string;
  readonly providerId?: string;
  readonly modelId?: string;
  readonly disclosureLevel: DisclosureLevel;
  readonly decisionCode: TaskDecisionCode;
  readonly createdAt: Date;
  readonly completedAt?: Date;
}

export interface PlanDisclosureInput {
  readonly operation: TaskOperation;
  readonly instruction: string;
  readonly policyVersion: string;
  readonly policyLayers: readonly PolicyAtLayer[];
  readonly assetIds?: readonly string[];
  readonly requestedDisclosure?: DisclosureLevel;
  readonly minimumUnits?: number;
  readonly humanApproval?: HumanApprovalRecord;
  readonly mappingTtlMs?: number;
}

export interface DisclosurePlan {
  readonly task: TaskRecord;
  readonly receipt: DisclosureReceipt;
  readonly status: "planned" | "approval_required" | "insufficient_information" | "blocked";
  readonly decisionCode: TaskDecisionCode;
  readonly effectivePolicy: EffectivePolicy;
  readonly operationSpec: OperationSpec;
  readonly transformedPayload?: string;
  readonly hasTemporaryMappings: boolean;
}

export type DisclosureErrorCode = "invalid_input" | "mapping_expired" | "mapping_integrity_failed";

export class DisclosureError extends Error {
  readonly code: DisclosureErrorCode;

  constructor(code: DisclosureErrorCode, message: string) {
    super(message);
    this.name = "DisclosureError";
    this.code = code;
  }
}

/** Build the canonical authenticated encryption context bound to a task's temporary mapping vault. */
export function buildMappingEncryptionContext(
  organizationId: string,
  projectId: string,
  taskId: string,
): string {
  assertSafeIdentifier(organizationId, "organizationId");
  assertSafeIdentifier(projectId, "projectId");
  assertSafeIdentifier(taskId, "taskId");
  return `glasshouse:mapping:v1:${organizationId}/${projectId}/${taskId}`;
}

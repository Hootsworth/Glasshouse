import { randomUUID } from "node:crypto";
import {
  GlasshouseApiError,
  type GlasshouseClient,
  type SdkDisclosureLevel,
  type SdkPolicyLayer,
} from "../sdk/client.ts";

const DISCLOSURE_ORDER: Readonly<Record<SdkDisclosureLevel, number>> = {
  structural: 0,
  abstracted: 1,
  pseudonymized: 2,
  selective: 3,
  original: 4,
};

export type ScreenplayOperation =
  | "structure_outline"
  | "risk_summary"
  | "entity_analysis"
  | "selective_review"
  | "verbatim_edit";

export interface UserAuthorizationGrant {
  readonly grantedBy: string;
  readonly grantedAt: string;
  readonly maxAllowedDisclosure: SdkDisclosureLevel;
  readonly approvedOperations: readonly ScreenplayOperation[];
  readonly explicitConfirmation: boolean;
  readonly reason?: string;
}

export interface ScreenplayInput {
  readonly title: string;
  readonly scriptText: string;
  readonly classification: "public" | "internal" | "confidential" | "restricted";
  readonly operation: ScreenplayOperation;
  readonly instruction: string;
  readonly policyVersion: string;
  readonly policyLayers: readonly SdkPolicyLayer[];
  readonly requestedDisclosure?: SdkDisclosureLevel;
}

export interface ScreenplayDisclosurePreview {
  readonly assetId: string;
  readonly assetVersion: number;
  readonly title: string;
  readonly operation: ScreenplayOperation;
  readonly requestedDisclosure: SdkDisclosureLevel;
  readonly effectivePolicy: {
    readonly maxDisclosure: SdkDisclosureLevel;
    readonly allowedCategories: readonly string[];
    readonly prohibitedCategories: readonly string[];
    readonly allowedProviders: readonly string[];
    readonly requireHumanApproval: boolean;
    readonly evaluatedLayers: readonly string[];
  };
  readonly blockedByCeiling: boolean;
  readonly requiresHumanApproval: boolean;
  readonly heuristicNotice: string;
}

export interface ScreenplayAnalysisResult {
  readonly assetId: string;
  readonly preview: ScreenplayDisclosurePreview;
  readonly task: Record<string, unknown>;
  readonly receipt: Record<string, unknown>;
  readonly authorizationSummary: {
    readonly grantedBy: string;
    readonly grantedAt: string;
    readonly maxAllowedDisclosure: SdkDisclosureLevel;
    readonly executedOperation: ScreenplayOperation;
  };
}

export class ScreenplayAuthorizationError extends Error {
  readonly code = "explicit_authorization_required";

  constructor(message: string) {
    super(message);
    this.name = "ScreenplayAuthorizationError";
  }
}

const DEFAULT_OP_DISCLOSURE: Readonly<Record<ScreenplayOperation, SdkDisclosureLevel>> = {
  structure_outline: "structural",
  risk_summary: "abstracted",
  entity_analysis: "pseudonymized",
  selective_review: "selective",
  verbatim_edit: "original",
};

/**
 * Phase 12 Introspective Reference Client.
 * Interacts exclusively via the public GlasshouseClient SDK with zero private module imports,
 * enforcing explicit user confirmation and disclosure previews before AI task execution.
 */
export class ScreenplayWorkflowClient {
  private readonly sdk: GlasshouseClient;

  constructor(sdk: GlasshouseClient) {
    this.sdk = sdk;
  }

  async prepareAndPreview(
    projectId: string,
    input: ScreenplayInput,
    auth: UserAuthorizationGrant,
  ): Promise<ScreenplayDisclosurePreview> {
    const requestedDisclosure = input.requestedDisclosure ?? DEFAULT_OP_DISCLOSURE[input.operation];
    assertExplicitUserAuthorization(auth, input.operation, requestedDisclosure);

    const uploadPayload = `${input.title}\n\n${input.scriptText}`;
    const uploaded = await this.sdk.uploadAsset(
      projectId,
      {
        mediaType: "text/markdown",
        classification: input.classification,
        bytes: uploadPayload,
      },
      { idempotencyKey: `sp-upload-${randomUUID()}` },
    );

    const assetRecord = uploaded.asset as { readonly id: string; readonly currentVersion?: number };
    const assetId = assetRecord.id;
    const assetVersion = assetRecord.currentVersion ?? 1;

    await this.sdk.scanAssetVersion(projectId, assetId, assetVersion, {
      idempotencyKey: `sp-scan-${randomUUID()}`,
    });
    await this.sdk.ingestAssetVersion(projectId, assetId, assetVersion, {
      idempotencyKey: `sp-ingest-${randomUUID()}`,
    });

    const evaluated = await this.evaluateEffectivePolicy(projectId, assetId, input.policyLayers);
    const effectiveMaxRank = DISCLOSURE_ORDER[evaluated.maxDisclosure];
    const requestedRank = DISCLOSURE_ORDER[requestedDisclosure];

    return {
      assetId,
      assetVersion,
      title: input.title,
      operation: input.operation,
      requestedDisclosure,
      effectivePolicy: evaluated,
      blockedByCeiling: requestedRank > effectiveMaxRank,
      requiresHumanApproval: evaluated.requireHumanApproval,
      heuristicNotice:
        "Preview reflects configured disclosure policy layers; external providers can inspect transformed prompts they receive.",
    };
  }

  async executeAuthorizedAnalysis(
    projectId: string,
    preview: ScreenplayDisclosurePreview,
    input: ScreenplayInput,
    auth: UserAuthorizationGrant,
  ): Promise<ScreenplayAnalysisResult> {
    assertExplicitUserAuthorization(auth, preview.operation, preview.requestedDisclosure);

    if (preview.blockedByCeiling) {
      throw new ScreenplayAuthorizationError(
        `Requested disclosure '${preview.requestedDisclosure}' exceeds effective policy ceiling '${preview.effectivePolicy.maxDisclosure}'`,
      );
    }

    const execution = await this.sdk.executeTask(
      projectId,
      {
        operation: preview.operation,
        instruction: input.instruction,
        policyVersion: input.policyVersion,
        policyLayers: input.policyLayers,
        assetIds: [preview.assetId],
        requestedDisclosure: preview.requestedDisclosure,
      },
      { idempotencyKey: `sp-task-${randomUUID()}` },
    );

    const task = execution.task as { readonly id: string };
    const receiptResponse = await this.sdk.getTaskReceipt(projectId, task.id);

    return {
      assetId: preview.assetId,
      preview,
      task,
      receipt: receiptResponse,
      authorizationSummary: {
        grantedBy: auth.grantedBy,
        grantedAt: auth.grantedAt,
        maxAllowedDisclosure: auth.maxAllowedDisclosure,
        executedOperation: preview.operation,
      },
    };
  }

  private async evaluateEffectivePolicy(
    projectId: string,
    assetId: string,
    policyLayers: readonly SdkPolicyLayer[],
  ): Promise<ScreenplayDisclosurePreview["effectivePolicy"]> {
    try {
      const resolved = await this.sdk.resolveEffectivePolicy(projectId, { assetId });
      return resolved.effectivePolicy;
    } catch (error) {
      if (!(error instanceof GlasshouseApiError && error.code === "policy_not_found")) {
        throw error;
      }
      const fallback = await this.sdk.evaluatePolicyLayers(projectId, policyLayers);
      return fallback.effectivePolicy;
    }
  }
}

function assertExplicitUserAuthorization(
  auth: UserAuthorizationGrant,
  operation: ScreenplayOperation,
  requestedDisclosure: SdkDisclosureLevel,
): void {
  if (!auth.explicitConfirmation) {
    throw new ScreenplayAuthorizationError(
      "Explicit user confirmation is required before uploading or analyzing screenplay IP",
    );
  }
  if (!auth.grantedBy || auth.grantedBy.trim().length === 0) {
    throw new ScreenplayAuthorizationError("Authorization grant must identify grantedBy actor");
  }
  if (!auth.approvedOperations.includes(operation)) {
    throw new ScreenplayAuthorizationError(
      `Operation '${operation}' is not included in explicit user grant`,
    );
  }
  if (DISCLOSURE_ORDER[requestedDisclosure] > DISCLOSURE_ORDER[auth.maxAllowedDisclosure]) {
    throw new ScreenplayAuthorizationError(
      `Requested disclosure '${requestedDisclosure}' exceeds user grant '${auth.maxAllowedDisclosure}'`,
    );
  }
}

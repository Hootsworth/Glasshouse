import { randomUUID } from "node:crypto";
import type { IntelligenceService } from "../intelligence/service.ts";
import type { KnowledgeUnitRecord } from "../intelligence/types.ts";
import { createAuditEvent, type AuditInput, type AuditSink } from "../security/audit.ts";
import { requireCurrentProjectRole, type MembershipRepository } from "../security/authorization.ts";
import { resolvePolicy } from "../security/policy.ts";
import {
  AuthorizationError,
  DISCLOSURE_RANK,
  type DisclosureLevel,
  type EffectivePolicy,
  type Role,
} from "../security/types.ts";
import {
  assertSafeIdentifier,
  AssetNotFoundError,
  type AssetActorContext,
} from "../vault/types.ts";
import type { TemporaryMappingVault } from "./mapping-vault.ts";
import type { TaskRepository } from "./repository.ts";
import {
  createDefaultTransformerRegistry,
  validateOutboundPayload,
  type TransformerRegistry,
} from "./transformers.ts";
import {
  DisclosureError,
  HEURISTIC_DISCLOSURE_NOTICE,
  OPERATION_SPECS,
  type DisclosurePlan,
  type DisclosureReceipt,
  type PlanDisclosureInput,
  type TaskDecisionCode,
  type TaskRecord,
} from "./types.ts";

export interface AdaptiveDisclosureEngineOptions {
  readonly memberships: MembershipRepository;
  readonly intelligence: IntelligenceService;
  readonly taskRepository: TaskRepository;
  readonly mappingVault: TemporaryMappingVault;
  readonly auditSink: AuditSink;
  readonly transformers?: TransformerRegistry;
  readonly now?: () => Date;
}

/**
 * Phase 3 Adaptive Disclosure Engine.
 * Evaluates conservative inherited policy, filters authorized knowledge, applies heuristic
 * transformations, runs deterministic outbound checks, and fails closed on insufficient context or approval.
 */
export class AdaptiveDisclosureEngine {
  private readonly memberships: MembershipRepository;
  private readonly intelligence: IntelligenceService;
  private readonly taskRepository: TaskRepository;
  private readonly mappingVault: TemporaryMappingVault;
  private readonly auditSink: AuditSink;
  private readonly transformers: TransformerRegistry;
  private readonly now: () => Date;

  constructor(options: AdaptiveDisclosureEngineOptions) {
    this.memberships = options.memberships;
    this.intelligence = options.intelligence;
    this.taskRepository = options.taskRepository;
    this.mappingVault = options.mappingVault;
    this.auditSink = options.auditSink;
    this.transformers = options.transformers ?? createDefaultTransformerRegistry();
    this.now = options.now ?? (() => new Date());
  }

  async planDisclosure(
    context: AssetActorContext,
    input: PlanDisclosureInput,
  ): Promise<DisclosurePlan> {
    await this.authorize(context, "analyst", "disclosure.plan");
    validatePlanInput(input);

    const spec = OPERATION_SPECS[input.operation];
    let effectivePolicy: EffectivePolicy;
    try {
      effectivePolicy = resolvePolicy(input.policyLayers);
    } catch {
      throw new DisclosureError("invalid_input", "Policy layers are invalid or misordered");
    }

    const taskId = randomUUID();
    const createdAt = this.now();
    const requestedDisclosure = input.requestedDisclosure ?? spec.defaultPreferredDisclosure;

    // Determine disclosure ceiling without ever escalating above effectivePolicy or requestedDisclosure.
    let plannedDisclosure: DisclosureLevel;
    if (DISCLOSURE_RANK[requestedDisclosure] < DISCLOSURE_RANK[spec.minimumDisclosure]) {
      return this.finalizeDeniedPlan(context, {
        taskId,
        input,
        spec,
        effectivePolicy,
        plannedDisclosure: requestedDisclosure,
        status: "insufficient_information",
        decisionCode: "disclosure_ceiling_exceeded",
        unitsWithheldCount: 0,
        categoriesWithheld: [],
        validationCodes: ["requested_below_operation_minimum"],
        createdAt,
      });
    }

    if (DISCLOSURE_RANK[requestedDisclosure] <= DISCLOSURE_RANK[effectivePolicy.maxDisclosure]) {
      plannedDisclosure = requestedDisclosure;
    } else if (
      DISCLOSURE_RANK[effectivePolicy.maxDisclosure] >= DISCLOSURE_RANK[spec.minimumDisclosure]
    ) {
      plannedDisclosure = effectivePolicy.maxDisclosure;
    } else {
      return this.finalizeDeniedPlan(context, {
        taskId,
        input,
        spec,
        effectivePolicy,
        plannedDisclosure: effectivePolicy.maxDisclosure,
        status: "insufficient_information",
        decisionCode: "disclosure_ceiling_exceeded",
        unitsWithheldCount: 0,
        categoriesWithheld: [],
        validationCodes: ["policy_ceiling_below_operation_minimum"],
        createdAt,
      });
    }

    // Retrieve authorized knowledge units scoped to the project and optional assetIds.
    const rawKnowledge = await this.intelligence.queryProjectKnowledge(context);
    const assetFilter = input.assetIds ? new Set(input.assetIds) : undefined;
    const candidateUnits = assetFilter
      ? rawKnowledge.units.filter((unit) => assetFilter.has(unit.assetId))
      : rawKnowledge.units;

    const allowedCategories = new Set(effectivePolicy.allowedCategories);
    const prohibitedCategories = new Set(effectivePolicy.prohibitedCategories);
    const permittedUnits: KnowledgeUnitRecord[] = [];
    const categoriesUsed = new Set<string>();
    const categoriesWithheld = new Set<string>();
    let unitsWithheldCount = 0;

    for (const unit of candidateUnits) {
      const effectiveCats = unit.categories.length > 0 ? unit.categories : [unit.sensitivity];
      const blockedByProhibition = effectiveCats.some((cat) => prohibitedCategories.has(cat));
      const blockedByAllowlist = !effectiveCats.every((cat) => allowedCategories.has(cat));

      if (blockedByProhibition || blockedByAllowlist) {
        unitsWithheldCount += 1;
        for (const cat of effectiveCats) categoriesWithheld.add(cat);
      } else {
        permittedUnits.push(unit);
        for (const cat of effectiveCats) categoriesUsed.add(cat);
      }
    }

    const minUnits = input.minimumUnits ?? spec.minimumAuthorizedUnits;
    if (permittedUnits.length < minUnits) {
      const decisionCode: TaskDecisionCode =
        candidateUnits.length > 0 ? "prohibited_category_only" : "insufficient_authorized_context";
      return this.finalizeDeniedPlan(context, {
        taskId,
        input,
        spec,
        effectivePolicy,
        plannedDisclosure,
        status: "insufficient_information",
        decisionCode,
        unitsWithheldCount,
        categoriesWithheld: [...categoriesWithheld].sort(),
        validationCodes: [decisionCode],
        createdAt,
      });
    }

    // Enforce human approval requirement for original disclosure or explicit policy gates.
    const requiresApproval =
      effectivePolicy.requireHumanApproval || plannedDisclosure === "original";
    if (requiresApproval) {
      const approval = input.humanApproval;
      const approvalSufficient =
        approval !== undefined &&
        approval.approvedBy.trim().length > 0 &&
        DISCLOSURE_RANK[approval.maxApprovedDisclosure] >= DISCLOSURE_RANK[plannedDisclosure];
      if (!approvalSufficient) {
        return this.finalizeApprovalRequiredPlan(context, {
          taskId,
          input,
          spec,
          effectivePolicy,
          plannedDisclosure,
          categoriesUsed: [...categoriesUsed].sort(),
          categoriesWithheld: [...categoriesWithheld].sort(),
          unitsIncludedCount: permittedUnits.length,
          unitsWithheldCount,
          createdAt,
        });
      }
    }

    const permittedUnitIds = new Set(permittedUnits.map((unit) => unit.id));
    const permittedEdges = rawKnowledge.edges.filter(
      (edge) => permittedUnitIds.has(edge.sourceUnitId) && permittedUnitIds.has(edge.targetUnitId),
    );

    const transformed = this.transformers.transform(plannedDisclosure, {
      operation: input.operation,
      instruction: input.instruction,
      units: permittedUnits,
      edges: permittedEdges,
    });

    const outboundValidation = validateOutboundPayload({
      payload: transformed.payload,
      plannedDisclosure,
      effectivePolicy,
      protectedLiterals: transformed.protectedLiterals,
    });

    if (!outboundValidation.passed) {
      const task: TaskRecord = {
        id: taskId,
        organizationId: context.organizationId,
        projectId: context.projectId,
        requesterId: context.actorUserId,
        status: "blocked",
        operation: input.operation,
        policyVersion: input.policyVersion.trim(),
        disclosureLevel: plannedDisclosure,
        decisionCode: "outbound_check_failed",
        createdAt,
      };
      const receipt: DisclosureReceipt = {
        id: randomUUID(),
        taskId,
        organizationId: context.organizationId,
        projectId: context.projectId,
        operation: input.operation,
        disclosureLevel: plannedDisclosure,
        transformationTypes: transformed.transformationTypes,
        categoriesUsed: [...categoriesUsed].sort(),
        categoriesWithheld: [...categoriesWithheld].sort(),
        unitsIncludedCount: permittedUnits.length,
        unitsWithheldCount,
        validationResult: "failed",
        validationCodes: outboundValidation.codes,
        heuristicNotice: HEURISTIC_DISCLOSURE_NOTICE,
        createdAt,
      };
      await this.taskRepository.saveTaskAndReceipt(context.actorUserId, task, receipt);
      await this.emitAudit(context, "disclosure.plan", {
        disclosureLevel: plannedDisclosure,
        policyDecision: "deny",
        errorCategory: "outbound_check_failed",
      });
      return {
        task,
        receipt,
        status: "blocked",
        decisionCode: "outbound_check_failed",
        effectivePolicy,
        operationSpec: spec,
        hasTemporaryMappings: false,
      };
    }

    let mappingId: string | undefined;
    if (transformed.mappings.length > 0) {
      await this.mappingVault.storeMappings(
        context.actorUserId,
        context.organizationId,
        context.projectId,
        taskId,
        transformed.mappings,
        input.mappingTtlMs,
      );
      mappingId = taskId;
    }

    const task: TaskRecord = {
      id: taskId,
      organizationId: context.organizationId,
      projectId: context.projectId,
      requesterId: context.actorUserId,
      status: "planned",
      operation: input.operation,
      policyVersion: input.policyVersion.trim(),
      disclosureLevel: plannedDisclosure,
      decisionCode: "allowed",
      createdAt,
    };

    const receipt: DisclosureReceipt = {
      id: randomUUID(),
      taskId,
      organizationId: context.organizationId,
      projectId: context.projectId,
      operation: input.operation,
      disclosureLevel: plannedDisclosure,
      transformationTypes: transformed.transformationTypes,
      categoriesUsed: [...categoriesUsed].sort(),
      categoriesWithheld: [...categoriesWithheld].sort(),
      unitsIncludedCount: permittedUnits.length,
      unitsWithheldCount,
      validationResult: "passed",
      validationCodes: [],
      heuristicNotice: HEURISTIC_DISCLOSURE_NOTICE,
      ...(mappingId === undefined ? {} : { mappingId }),
      createdAt,
    };

    await this.taskRepository.saveTaskAndReceipt(context.actorUserId, task, receipt);
    await this.emitAudit(context, "disclosure.plan", {
      disclosureLevel: plannedDisclosure,
      policyDecision: "allow",
    });

    return {
      task,
      receipt,
      status: "planned",
      decisionCode: "allowed",
      effectivePolicy,
      operationSpec: spec,
      transformedPayload: transformed.payload,
      hasTemporaryMappings: mappingId !== undefined,
    };
  }

  async getTaskReceipt(
    context: AssetActorContext,
    taskId: string,
  ): Promise<{ readonly task: TaskRecord; readonly receipt: DisclosureReceipt }> {
    await this.authorize(context, "viewer", "disclosure.receipt.read");
    assertSafeIdentifier(taskId, "taskId");

    const task = await this.taskRepository.findTask(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      taskId,
    );
    const receipt = await this.taskRepository.findReceiptByTask(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      taskId,
    );
    if (!task || !receipt) {
      throw new AssetNotFoundError("Task receipt not found");
    }

    await this.emitAudit(context, "disclosure.receipt.read", {
      disclosureLevel: task.disclosureLevel,
      policyDecision: "allow",
    });
    return { task, receipt };
  }

  private async finalizeDeniedPlan(
    context: AssetActorContext,
    params: {
      readonly taskId: string;
      readonly input: PlanDisclosureInput;
      readonly spec: (typeof OPERATION_SPECS)[PlanDisclosureInput["operation"]];
      readonly effectivePolicy: EffectivePolicy;
      readonly plannedDisclosure: DisclosureLevel;
      readonly status: "insufficient_information";
      readonly decisionCode: TaskDecisionCode;
      readonly unitsWithheldCount: number;
      readonly categoriesWithheld: readonly string[];
      readonly validationCodes: readonly string[];
      readonly createdAt: Date;
    },
  ): Promise<DisclosurePlan> {
    const task: TaskRecord = {
      id: params.taskId,
      organizationId: context.organizationId,
      projectId: context.projectId,
      requesterId: context.actorUserId,
      status: params.status,
      operation: params.input.operation,
      policyVersion: params.input.policyVersion.trim(),
      disclosureLevel: params.plannedDisclosure,
      decisionCode: params.decisionCode,
      createdAt: params.createdAt,
    };

    const receipt: DisclosureReceipt = {
      id: randomUUID(),
      taskId: params.taskId,
      organizationId: context.organizationId,
      projectId: context.projectId,
      operation: params.input.operation,
      disclosureLevel: params.plannedDisclosure,
      transformationTypes: [],
      categoriesUsed: [],
      categoriesWithheld: params.categoriesWithheld,
      unitsIncludedCount: 0,
      unitsWithheldCount: params.unitsWithheldCount,
      validationResult: "skipped",
      validationCodes: params.validationCodes,
      heuristicNotice: HEURISTIC_DISCLOSURE_NOTICE,
      createdAt: params.createdAt,
    };

    await this.taskRepository.saveTaskAndReceipt(context.actorUserId, task, receipt);
    await this.emitAudit(context, "disclosure.plan", {
      disclosureLevel: params.plannedDisclosure,
      policyDecision: "deny",
      errorCategory: params.decisionCode,
    });

    return {
      task,
      receipt,
      status: params.status,
      decisionCode: params.decisionCode,
      effectivePolicy: params.effectivePolicy,
      operationSpec: params.spec,
      hasTemporaryMappings: false,
    };
  }

  private async finalizeApprovalRequiredPlan(
    context: AssetActorContext,
    params: {
      readonly taskId: string;
      readonly input: PlanDisclosureInput;
      readonly spec: (typeof OPERATION_SPECS)[PlanDisclosureInput["operation"]];
      readonly effectivePolicy: EffectivePolicy;
      readonly plannedDisclosure: DisclosureLevel;
      readonly categoriesUsed: readonly string[];
      readonly categoriesWithheld: readonly string[];
      readonly unitsIncludedCount: number;
      readonly unitsWithheldCount: number;
      readonly createdAt: Date;
    },
  ): Promise<DisclosurePlan> {
    const task: TaskRecord = {
      id: params.taskId,
      organizationId: context.organizationId,
      projectId: context.projectId,
      requesterId: context.actorUserId,
      status: "approval_required",
      operation: params.input.operation,
      policyVersion: params.input.policyVersion.trim(),
      disclosureLevel: params.plannedDisclosure,
      decisionCode: "approval_required",
      createdAt: params.createdAt,
    };

    const receipt: DisclosureReceipt = {
      id: randomUUID(),
      taskId: params.taskId,
      organizationId: context.organizationId,
      projectId: context.projectId,
      operation: params.input.operation,
      disclosureLevel: params.plannedDisclosure,
      transformationTypes: [],
      categoriesUsed: params.categoriesUsed,
      categoriesWithheld: params.categoriesWithheld,
      unitsIncludedCount: params.unitsIncludedCount,
      unitsWithheldCount: params.unitsWithheldCount,
      validationResult: "skipped",
      validationCodes: ["approval_required"],
      heuristicNotice: HEURISTIC_DISCLOSURE_NOTICE,
      createdAt: params.createdAt,
    };

    await this.taskRepository.saveTaskAndReceipt(context.actorUserId, task, receipt);
    await this.emitAudit(context, "disclosure.plan", {
      disclosureLevel: params.plannedDisclosure,
      policyDecision: "approval_required",
    });

    return {
      task,
      receipt,
      status: "approval_required",
      decisionCode: "approval_required",
      effectivePolicy: params.effectivePolicy,
      operationSpec: params.spec,
      hasTemporaryMappings: false,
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

  private async emitAudit(
    context: AssetActorContext,
    action: string,
    fields: Pick<AuditInput, "disclosureLevel" | "policyDecision" | "errorCategory">,
  ): Promise<void> {
    const event = createAuditEvent(
      {
        requestId: context.requestId,
        organizationId: context.organizationId,
        projectId: context.projectId,
        actorId: context.actorUserId,
        action,
        ...(fields.disclosureLevel === undefined
          ? {}
          : { disclosureLevel: fields.disclosureLevel }),
        ...(fields.policyDecision === undefined
          ? {}
          : { policyDecision: fields.policyDecision }),
        ...(fields.errorCategory === undefined ? {} : { errorCategory: fields.errorCategory }),
      },
      this.now,
    );
    await this.auditSink.append(event);
  }

  private async tryAudit(
    context: AssetActorContext,
    action: string,
    fields: Pick<AuditInput, "disclosureLevel" | "policyDecision" | "errorCategory">,
  ): Promise<void> {
    try {
      await this.emitAudit(context, action, fields);
    } catch {
      // Preserve primary denial.
    }
  }
}

function validatePlanInput(input: PlanDisclosureInput): void {
  if (!(input.operation in OPERATION_SPECS)) {
    throw new DisclosureError("invalid_input", "Unsupported task operation");
  }
  if (typeof input.instruction !== "string" || input.instruction.trim().length === 0) {
    throw new DisclosureError("invalid_input", "Task instruction is required");
  }
  if (typeof input.policyVersion !== "string" || input.policyVersion.trim().length === 0) {
    throw new DisclosureError("invalid_input", "Policy version is required");
  }
  if (input.assetIds !== undefined) {
    for (const assetId of input.assetIds) {
      assertSafeIdentifier(assetId, "assetId");
    }
  }
  if (
    input.minimumUnits !== undefined &&
    (!Number.isSafeInteger(input.minimumUnits) || input.minimumUnits < 1)
  ) {
    throw new DisclosureError("invalid_input", "minimumUnits must be a positive integer");
  }
}

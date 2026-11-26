import type { AdaptiveDisclosureEngine } from "../disclosure/engine.ts";
import type { TaskRepository } from "../disclosure/repository.ts";
import type { DisclosureReceipt, PlanDisclosureInput, TaskRecord } from "../disclosure/types.ts";
import type { OutputFirewallService } from "../firewall/service.ts";
import type {
  OutputFirewallPolicy,
  OutputFirewallResult,
  ResponseSchemaSpec,
} from "../firewall/types.ts";
import { createAuditEvent, type AuditInput, type AuditSink } from "../security/audit.ts";
import type { MembershipRepository } from "../security/authorization.ts";
import type { AssetActorContext } from "../vault/types.ts";
import type { ProviderConfigRepository } from "./repository.ts";
import { ProviderRegistry, selectEligibleCandidates } from "./router.ts";
import {
  ProviderGatewayError,
  toPublicProviderConfig,
  UnconfiguredSecretResolver,
  type ProviderGenerateResponse,
  type ProviderRoutingConstraints,
  type PublicProviderConfigSummary,
  type SecretResolver,
} from "./types.ts";

export interface ProviderRoutingOverrides {
  readonly preferredModelId?: string;
  readonly allowedRegions?: readonly string[];
  readonly requireZeroDataRetention?: boolean;
  readonly requireNoTraining?: boolean;
  readonly optimizeFor?: "cost" | "latency";
  readonly maxOutputTokens?: number;
  readonly timeoutMs?: number;
}

export interface GatewayFirewallOptions {
  readonly policy?: Partial<OutputFirewallPolicy>;
  readonly protectedValues?: readonly string[];
  readonly finalProtectedValues?: readonly string[];
  readonly responseSchema?: ResponseSchemaSpec;
}

export interface ExecuteTaskInput extends PlanDisclosureInput {
  readonly routing?: ProviderRoutingOverrides;
  readonly firewall?: GatewayFirewallOptions;
  readonly signal?: AbortSignal;
}

export interface ExecuteTaskResult {
  readonly task: TaskRecord;
  readonly receipt: DisclosureReceipt;
  readonly response?: ProviderGenerateResponse;
  readonly firewall?: OutputFirewallResult;
}

export interface ProviderGatewayServiceOptions {
  readonly memberships: MembershipRepository;
  readonly disclosureEngine: AdaptiveDisclosureEngine;
  readonly taskRepository: TaskRepository;
  readonly providerConfigRepository: ProviderConfigRepository;
  readonly providerRegistry: ProviderRegistry;
  readonly secretResolver?: SecretResolver;
  readonly outputFirewall?: OutputFirewallService;
  readonly auditSink: AuditSink;
  readonly maxAttempts?: number;
  readonly defaultTimeoutMs?: number;
  readonly now?: () => Date;
}

/**
 * Phase 4 Provider Gateway.
 * Combines AdaptiveDisclosureEngine with policy-first routing, external secret resolution,
 * immutable-payload retries across eligible candidates, and content-free audit logging.
 */
export class ProviderGatewayService {
  private readonly memberships: MembershipRepository;
  private readonly disclosureEngine: AdaptiveDisclosureEngine;
  private readonly taskRepository: TaskRepository;
  private readonly providerConfigRepository: ProviderConfigRepository;
  private readonly providerRegistry: ProviderRegistry;
  private readonly secretResolver: SecretResolver;
  private readonly outputFirewall: OutputFirewallService | undefined;
  private readonly auditSink: AuditSink;
  private readonly maxAttempts: number;
  private readonly defaultTimeoutMs: number;
  private readonly now: () => Date;

  constructor(options: ProviderGatewayServiceOptions) {
    const maxAttempts = options.maxAttempts ?? 2;
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 5) {
      throw new ProviderGatewayError("invalid_configuration", "maxAttempts must be between 1 and 5");
    }
    const defaultTimeoutMs = options.defaultTimeoutMs ?? 15_000;
    if (!Number.isInteger(defaultTimeoutMs) || defaultTimeoutMs < 100 || defaultTimeoutMs > 60_000) {
      throw new ProviderGatewayError(
        "invalid_configuration",
        "defaultTimeoutMs must be between 100 and 60000",
      );
    }

    this.memberships = options.memberships;
    this.disclosureEngine = options.disclosureEngine;
    this.taskRepository = options.taskRepository;
    this.providerConfigRepository = options.providerConfigRepository;
    this.providerRegistry = options.providerRegistry;
    this.secretResolver = options.secretResolver ?? new UnconfiguredSecretResolver();
    this.outputFirewall = options.outputFirewall;
    this.auditSink = options.auditSink;
    this.maxAttempts = maxAttempts;
    this.defaultTimeoutMs = defaultTimeoutMs;
    this.now = options.now ?? (() => new Date());
  }

  async executeTask(
    context: AssetActorContext,
    input: ExecuteTaskInput,
  ): Promise<ExecuteTaskResult> {
    const plan = await this.disclosureEngine.planDisclosure(context, input);
    if (plan.status !== "planned" || plan.transformedPayload === undefined) {
      return { task: plan.task, receipt: plan.receipt };
    }

    const configs = await this.providerConfigRepository.listByOrganization(
      context.actorUserId,
      context.organizationId,
    );

    const constraints: ProviderRoutingConstraints = {
      allowedProviders: plan.effectivePolicy.allowedProviders,
      requiredCapability: plan.operationSpec.requiredCapability,
      ...(input.routing?.preferredModelId === undefined
        ? {}
        : { preferredModelId: input.routing.preferredModelId }),
      ...(input.routing?.allowedRegions === undefined
        ? {}
        : { allowedRegions: input.routing.allowedRegions }),
      ...(input.routing?.requireZeroDataRetention === undefined
        ? {}
        : { requireZeroDataRetention: input.routing.requireZeroDataRetention }),
      ...(input.routing?.requireNoTraining === undefined
        ? {}
        : { requireNoTraining: input.routing.requireNoTraining }),
      ...(input.routing?.optimizeFor === undefined
        ? {}
        : { optimizeFor: input.routing.optimizeFor }),
    };

    const candidates = selectEligibleCandidates({
      organizationId: context.organizationId,
      registry: this.providerRegistry,
      configs,
      constraints,
    });

    if (candidates.length === 0) {
      const failedAt = this.now();
      await this.taskRepository.updateTaskStatus(
        context.actorUserId,
        context.organizationId,
        context.projectId,
        plan.task.id,
        {
          status: "failed",
          decisionCode: "no_eligible_provider",
          completedAt: failedAt,
        },
      );
      await this.emitAudit(context, "task.execute", {
        disclosureLevel: plan.task.disclosureLevel,
        policyDecision: "deny",
        errorCategory: "no_eligible_provider",
      });
      return {
        task: {
          ...plan.task,
          status: "failed",
          decisionCode: "no_eligible_provider",
          completedAt: failedAt,
        },
        receipt: plan.receipt,
      };
    }

    const attemptLimit = Math.min(this.maxAttempts, candidates.length);
    const timeoutMs = input.routing?.timeoutMs ?? this.defaultTimeoutMs;
    const startMs = this.now().getTime();
    let lastErrorCategory = "provider_unavailable";

    for (let attempt = 0; attempt < attemptLimit; attempt += 1) {
      const candidate = candidates[attempt];
      if (!candidate) break;

      let apiKey: string | undefined;
      try {
        apiKey = await this.secretResolver.resolveSecret(candidate.config.secretReference, {
          organizationId: context.organizationId,
          providerId: candidate.config.providerId,
        });
      } catch {
        apiKey = undefined;
      }

      if (!apiKey || apiKey.trim().length === 0) {
        lastErrorCategory = "credential_unavailable";
        continue;
      }

      try {
        const response = await candidate.adapter.generate(
          {
            requestId: context.requestId,
            modelId: candidate.model.modelId,
            prompt: plan.transformedPayload,
            systemInstruction:
              "Operate strictly on the provided Glasshouse transformed context. Do not infer or request withheld source material.",
            structuredOutput: plan.operationSpec.requiresStructuredOutput,
            ...(input.routing?.maxOutputTokens === undefined
              ? {}
              : { maxOutputTokens: input.routing.maxOutputTokens }),
            timeoutMs,
            ...(input.signal === undefined ? {} : { signal: input.signal }),
          },
          apiKey,
        );

        const completedAt = this.now();
        const durationMs = Math.max(0, completedAt.getTime() - startMs);

        let finalResponse = response;
        let firewallResult: OutputFirewallResult | undefined;

        if (this.outputFirewall) {
          firewallResult = await this.outputFirewall.inspectAndReconstruct(context, {
            taskId: plan.task.id,
            rawOutputText: response.outputText,
            requiresStructuredOutput: plan.operationSpec.requiresStructuredOutput,
            ...(input.firewall?.responseSchema === undefined
              ? {}
              : { responseSchema: input.firewall.responseSchema }),
            ...(input.firewall?.protectedValues === undefined
              ? {}
              : { protectedValues: input.firewall.protectedValues }),
            ...(input.firewall?.finalProtectedValues === undefined
              ? {}
              : { finalProtectedValues: input.firewall.finalProtectedValues }),
            ...(input.firewall?.policy === undefined ? {} : { policy: input.firewall.policy }),
            ...(input.humanApproval === undefined ? {} : { humanApproval: input.humanApproval }),
          });

          if (firewallResult.action === "block" || firewallResult.action === "quarantine") {
            const decisionCode =
              firewallResult.action === "quarantine"
                ? "output_firewall_quarantined"
                : "output_firewall_blocked";
            await this.taskRepository.updateTaskStatus(
              context.actorUserId,
              context.organizationId,
              context.projectId,
              plan.task.id,
              {
                status: "blocked",
                decisionCode,
                providerId: candidate.config.providerId,
                modelId: candidate.model.modelId,
                completedAt,
              },
            );
            await this.emitAudit(context, "task.execute", {
              providerId: candidate.config.providerId,
              modelId: candidate.model.modelId,
              disclosureLevel: plan.task.disclosureLevel,
              policyDecision: "deny",
              durationMs,
              tokenUsage: response.usage.totalTokens,
              errorCategory: decisionCode,
            });
            return {
              task: {
                ...plan.task,
                status: "blocked",
                decisionCode,
                providerId: candidate.config.providerId,
                modelId: candidate.model.modelId,
                completedAt,
              },
              receipt: plan.receipt,
              firewall: firewallResult,
            };
          }

          if (firewallResult.action === "approval_required") {
            await this.taskRepository.updateTaskStatus(
              context.actorUserId,
              context.organizationId,
              context.projectId,
              plan.task.id,
              {
                status: "approval_required",
                decisionCode: "approval_required",
                providerId: candidate.config.providerId,
                modelId: candidate.model.modelId,
              },
            );
            await this.emitAudit(context, "task.execute", {
              providerId: candidate.config.providerId,
              modelId: candidate.model.modelId,
              disclosureLevel: plan.task.disclosureLevel,
              policyDecision: "approval_required",
              durationMs,
              tokenUsage: response.usage.totalTokens,
            });
            return {
              task: {
                ...plan.task,
                status: "approval_required",
                decisionCode: "approval_required",
                providerId: candidate.config.providerId,
                modelId: candidate.model.modelId,
              },
              receipt: plan.receipt,
              firewall: firewallResult,
            };
          }

          finalResponse = {
            ...response,
            outputText: firewallResult.safeOutputText ?? "",
          };
        }

        await this.taskRepository.updateTaskStatus(
          context.actorUserId,
          context.organizationId,
          context.projectId,
          plan.task.id,
          {
            status: "completed",
            decisionCode: "allowed",
            providerId: candidate.config.providerId,
            modelId: candidate.model.modelId,
            completedAt,
          },
        );
        await this.emitAudit(context, "task.execute", {
          providerId: candidate.config.providerId,
          modelId: candidate.model.modelId,
          disclosureLevel: plan.task.disclosureLevel,
          policyDecision: "allow",
          durationMs,
          tokenUsage: response.usage.totalTokens,
        });

        return {
          task: {
            ...plan.task,
            status: "completed",
            decisionCode: "allowed",
            providerId: candidate.config.providerId,
            modelId: candidate.model.modelId,
            completedAt,
          },
          receipt: plan.receipt,
          response: finalResponse,
          ...(firewallResult === undefined ? {} : { firewall: firewallResult }),
        };
      } catch (error) {
        if (error instanceof ProviderGatewayError) {
          lastErrorCategory = error.code;
          if (!error.retryable) break;
          continue;
        }
        lastErrorCategory = "provider_unavailable";
        break;
      }
    }

    const failedAt = this.now();
    await this.taskRepository.updateTaskStatus(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      plan.task.id,
      {
        status: "failed",
        decisionCode: "provider_failed",
        completedAt: failedAt,
      },
    );
    await this.emitAudit(context, "task.execute", {
      disclosureLevel: plan.task.disclosureLevel,
      policyDecision: "deny",
      errorCategory: lastErrorCategory,
    });
    return {
      task: {
        ...plan.task,
        status: "failed",
        decisionCode: "provider_failed",
        completedAt: failedAt,
      },
      receipt: plan.receipt,
    };
  }

  getTaskReceipt(
    context: AssetActorContext,
    taskId: string,
  ): Promise<{ readonly task: TaskRecord; readonly receipt: DisclosureReceipt }> {
    return this.disclosureEngine.getTaskReceipt(context, taskId);
  }

  async listPublicProviderConfigs(context: {
    readonly organizationId: string;
    readonly actorUserId: string;
    readonly requestId: string;
  }): Promise<readonly PublicProviderConfigSummary[]> {
    const configs = await this.providerConfigRepository.listByOrganization(
      context.actorUserId,
      context.organizationId,
    );
    await this.auditSink.append(
      createAuditEvent(
        {
          requestId: context.requestId,
          organizationId: context.organizationId,
          actorId: context.actorUserId,
          action: "provider.config.list",
          policyDecision: "allow",
        },
        this.now,
      ),
    );
    return configs.map(toPublicProviderConfig);
  }

  private async emitAudit(
    context: AssetActorContext,
    action: string,
    fields: Pick<
      AuditInput,
      | "providerId"
      | "modelId"
      | "disclosureLevel"
      | "policyDecision"
      | "durationMs"
      | "tokenUsage"
      | "errorCategory"
    >,
  ): Promise<void> {
    const event = createAuditEvent(
      {
        requestId: context.requestId,
        organizationId: context.organizationId,
        projectId: context.projectId,
        actorId: context.actorUserId,
        action,
        ...(fields.providerId === undefined ? {} : { providerId: fields.providerId }),
        ...(fields.modelId === undefined ? {} : { modelId: fields.modelId }),
        ...(fields.disclosureLevel === undefined
          ? {}
          : { disclosureLevel: fields.disclosureLevel }),
        ...(fields.policyDecision === undefined
          ? {}
          : { policyDecision: fields.policyDecision }),
        ...(fields.durationMs === undefined ? {} : { durationMs: fields.durationMs }),
        ...(fields.tokenUsage === undefined ? {} : { tokenUsage: fields.tokenUsage }),
        ...(fields.errorCategory === undefined ? {} : { errorCategory: fields.errorCategory }),
      },
      this.now,
    );
    await this.auditSink.append(event);
  }
}

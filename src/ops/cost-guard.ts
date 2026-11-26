export interface TenantBudgetPolicy {
  readonly maxTasksPerWindow: number;
  readonly maxTokensPerWindow: number;
  readonly maxEstimatedCostCentsPerWindow: number;
  readonly windowMs: number;
}

export interface BudgetDecision {
  readonly allowed: boolean;
  readonly reasonCode?:
    | "task_quota_exceeded"
    | "token_quota_exceeded"
    | "cost_quota_exceeded";
  readonly remainingTasks: number;
  readonly remainingTokens: number;
  readonly remainingCostCents: number;
  readonly resetAtMs: number;
}

interface UsageWindow {
  tasks: number;
  tokens: number;
  costCents: number;
  resetAtMs: number;
}

/**
 * Per-(organization, project) task, token, and estimated spend quota guard.
 * Fails closed when an invocation would push usage above configured window ceilings.
 */
export class TenantBudgetGuard {
  private readonly defaultPolicy: TenantBudgetPolicy;
  private readonly overrides = new Map<string, TenantBudgetPolicy>();
  private readonly windows = new Map<string, UsageWindow>();

  constructor(defaultPolicy: TenantBudgetPolicy) {
    validatePolicy(defaultPolicy);
    this.defaultPolicy = { ...defaultPolicy };
  }

  setProjectPolicy(
    organizationId: string,
    projectId: string,
    policy: TenantBudgetPolicy,
  ): void {
    validatePolicy(policy);
    this.overrides.set(scopeKey(organizationId, projectId), { ...policy });
  }

  checkAndReserve(
    organizationId: string,
    projectId: string,
    estimatedTokens: number,
    estimatedCostCents: number,
    nowMs = Date.now(),
  ): BudgetDecision {
    const key = scopeKey(organizationId, projectId);
    const policy = this.overrides.get(key) ?? this.defaultPolicy;

    let window = this.windows.get(key);
    if (!window || nowMs >= window.resetAtMs) {
      window = {
        tasks: 0,
        tokens: 0,
        costCents: 0,
        resetAtMs: nowMs + policy.windowMs,
      };
      this.windows.set(key, window);
    }

    const safeTokens = Math.max(0, Math.ceil(estimatedTokens));
    const safeCost = Math.max(0, Math.ceil(estimatedCostCents));

    if (window.tasks + 1 > policy.maxTasksPerWindow) {
      return {
        allowed: false,
        reasonCode: "task_quota_exceeded",
        remainingTasks: Math.max(0, policy.maxTasksPerWindow - window.tasks),
        remainingTokens: Math.max(0, policy.maxTokensPerWindow - window.tokens),
        remainingCostCents: Math.max(0, policy.maxEstimatedCostCentsPerWindow - window.costCents),
        resetAtMs: window.resetAtMs,
      };
    }
    if (window.tokens + safeTokens > policy.maxTokensPerWindow) {
      return {
        allowed: false,
        reasonCode: "token_quota_exceeded",
        remainingTasks: Math.max(0, policy.maxTasksPerWindow - window.tasks),
        remainingTokens: Math.max(0, policy.maxTokensPerWindow - window.tokens),
        remainingCostCents: Math.max(0, policy.maxEstimatedCostCentsPerWindow - window.costCents),
        resetAtMs: window.resetAtMs,
      };
    }
    if (window.costCents + safeCost > policy.maxEstimatedCostCentsPerWindow) {
      return {
        allowed: false,
        reasonCode: "cost_quota_exceeded",
        remainingTasks: Math.max(0, policy.maxTasksPerWindow - window.tasks),
        remainingTokens: Math.max(0, policy.maxTokensPerWindow - window.tokens),
        remainingCostCents: Math.max(0, policy.maxEstimatedCostCentsPerWindow - window.costCents),
        resetAtMs: window.resetAtMs,
      };
    }

    window.tasks += 1;
    window.tokens += safeTokens;
    window.costCents += safeCost;

    return {
      allowed: true,
      remainingTasks: Math.max(0, policy.maxTasksPerWindow - window.tasks),
      remainingTokens: Math.max(0, policy.maxTokensPerWindow - window.tokens),
      remainingCostCents: Math.max(0, policy.maxEstimatedCostCentsPerWindow - window.costCents),
      resetAtMs: window.resetAtMs,
    };
  }
}

function validatePolicy(policy: TenantBudgetPolicy): void {
  if (
    !Number.isSafeInteger(policy.maxTasksPerWindow) ||
    policy.maxTasksPerWindow < 1 ||
    !Number.isSafeInteger(policy.maxTokensPerWindow) ||
    policy.maxTokensPerWindow < 1 ||
    !Number.isSafeInteger(policy.maxEstimatedCostCentsPerWindow) ||
    policy.maxEstimatedCostCentsPerWindow < 0 ||
    !Number.isSafeInteger(policy.windowMs) ||
    policy.windowMs < 1000
  ) {
    throw new Error("TenantBudgetPolicy limits must be valid positive integers");
  }
}

function scopeKey(organizationId: string, projectId: string): string {
  return JSON.stringify([organizationId, projectId]);
}

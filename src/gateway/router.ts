import type {
  AiProviderAdapter,
  ProviderConfigRecord,
  ProviderModelMetadata,
  ProviderRoutingConstraints,
} from "./types.ts";

export interface EligibleProviderCandidate {
  readonly adapter: AiProviderAdapter;
  readonly config: ProviderConfigRecord;
  readonly model: ProviderModelMetadata;
}

/** Registry of independent provider adapters. */
export class ProviderRegistry {
  private readonly adapters = new Map<string, AiProviderAdapter>();

  register(adapter: AiProviderAdapter): void {
    this.adapters.set(adapter.providerId, adapter);
  }

  get(providerId: string): AiProviderAdapter | undefined {
    return this.adapters.get(providerId);
  }
}

/**
 * Policy-first provider router: filters strictly by tenant policy, allowlists, region, capability,
 * and dated retention/training evidence BEFORE optimizing remaining eligible candidates.
 * Unknown retention or unverified ZDR is treated as NOT zero-data-retention (fail closed).
 */
export function selectEligibleCandidates(input: {
  readonly organizationId: string;
  readonly registry: ProviderRegistry;
  readonly configs: readonly ProviderConfigRecord[];
  readonly constraints: ProviderRoutingConstraints;
}): readonly EligibleProviderCandidate[] {
  const allowedProviders = new Set(input.constraints.allowedProviders);
  const allowedRegions = input.constraints.allowedRegions
    ? new Set(input.constraints.allowedRegions)
    : undefined;
  const candidates: EligibleProviderCandidate[] = [];

  for (const config of input.configs) {
    if (!config.enabled) continue;
    if (config.organizationId !== input.organizationId) continue;
    if (!allowedProviders.has(config.providerId)) continue;

    const adapter = input.registry.get(config.providerId);
    if (!adapter) continue;

    if (!hasValidEvidenceDate(config.evidence.reviewedAt)) continue;
    if (allowedRegions && !allowedRegions.has(config.region)) continue;

    if (
      input.constraints.requireZeroDataRetention === true &&
      (config.evidence.retentionClaim !== "zero_data_retention" || !config.evidence.zdrVerified)
    ) {
      continue;
    }

    if (
      input.constraints.requireNoTraining === true &&
      config.evidence.trainingClaim !== "no_training"
    ) {
      continue;
    }

    const modelAllowlist = new Set(config.modelAllowlist);
    for (const model of config.models) {
      if (!modelAllowlist.has(model.modelId)) continue;
      if (
        input.constraints.preferredModelId !== undefined &&
        model.modelId !== input.constraints.preferredModelId
      ) {
        continue;
      }
      if (!model.capabilities.includes(input.constraints.requiredCapability)) continue;
      candidates.push({ adapter, config, model });
    }
  }

  const optimizeFor = input.constraints.optimizeFor ?? "cost";
  candidates.sort((left, right) => {
    const primary =
      optimizeFor === "latency"
        ? left.model.estimatedLatencyMs - right.model.estimatedLatencyMs
        : left.model.costPer1kTokensUsd - right.model.costPer1kTokensUsd;
    if (primary !== 0) return primary;
    return (
      left.config.providerId.localeCompare(right.config.providerId) ||
      left.model.modelId.localeCompare(right.model.modelId)
    );
  });

  return candidates;
}

function hasValidEvidenceDate(reviewedAt: string): boolean {
  if (reviewedAt.trim().length === 0) return false;
  return !Number.isNaN(Date.parse(reviewedAt));
}

import type { ProviderCapability } from "../disclosure/types.ts";

export type RetentionClaim =
  | "zero_data_retention"
  | "ephemeral_abuse_window"
  | "retained_by_default"
  | "unknown";

export type TrainingClaim = "no_training" | "opt_out_training" | "may_train" | "unknown";

export interface ProviderEvidenceRecord {
  readonly contractReference: string;
  readonly reviewedAt: string;
  readonly retentionClaim: RetentionClaim;
  readonly trainingClaim: TrainingClaim;
  readonly zdrVerified: boolean;
}

export interface ProviderModelMetadata {
  readonly modelId: string;
  readonly capabilities: readonly ProviderCapability[];
  readonly maxContextTokens: number;
  readonly costPer1kTokensUsd: number;
  readonly estimatedLatencyMs: number;
}

export interface ProviderConfigRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly providerId: string;
  readonly region: string;
  readonly enabled: boolean;
  readonly modelAllowlist: readonly string[];
  readonly models: readonly ProviderModelMetadata[];
  readonly secretReference: string;
  readonly evidence: ProviderEvidenceRecord;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

/** Caller-safe projection omitting secretReference. */
export interface PublicProviderConfigSummary {
  readonly id: string;
  readonly organizationId: string;
  readonly providerId: string;
  readonly region: string;
  readonly enabled: boolean;
  readonly modelAllowlist: readonly string[];
  readonly models: readonly ProviderModelMetadata[];
  readonly evidence: ProviderEvidenceRecord;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface ProviderRoutingConstraints {
  readonly allowedProviders: readonly string[];
  readonly requiredCapability: ProviderCapability;
  readonly preferredModelId?: string;
  readonly allowedRegions?: readonly string[];
  readonly requireZeroDataRetention?: boolean;
  readonly requireNoTraining?: boolean;
  readonly optimizeFor?: "cost" | "latency";
}

export interface ProviderGenerateRequest {
  readonly requestId: string;
  readonly modelId: string;
  readonly prompt: string;
  readonly systemInstruction: string;
  readonly structuredOutput: boolean;
  readonly maxOutputTokens?: number;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
}

export interface ProviderUsageMetadata {
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly totalTokens: number;
}

export interface ProviderGenerateResponse {
  readonly providerId: string;
  readonly modelId: string;
  readonly outputText: string;
  readonly usage: ProviderUsageMetadata;
  readonly providerRequestId?: string;
}

export interface AiProviderAdapter {
  readonly providerId: string;
  generate(
    request: ProviderGenerateRequest,
    apiKey: string,
  ): Promise<ProviderGenerateResponse>;
}

export interface SecretResolver {
  resolveSecret(
    secretReference: string,
    context: { readonly organizationId: string; readonly providerId: string },
  ): Promise<string | undefined>;
}

export type ProviderGatewayErrorCode =
  | "invalid_configuration"
  | "credential_unavailable"
  | "provider_rejected"
  | "provider_timeout"
  | "provider_unavailable"
  | "invalid_provider_response";

export class ProviderGatewayError extends Error {
  readonly code: ProviderGatewayErrorCode;
  readonly retryable: boolean;

  constructor(code: ProviderGatewayErrorCode, message: string, retryable = false) {
    super(message);
    this.name = "ProviderGatewayError";
    this.code = code;
    this.retryable = retryable;
  }
}

/** Fail-closed default secret resolver until a server-side secret manager is wired. */
export class UnconfiguredSecretResolver implements SecretResolver {
  async resolveSecret(): Promise<string | undefined> {
    return undefined;
  }
}

/** Test/local in-memory secret resolver keyed by external secretReference. */
export class InMemorySecretResolver implements SecretResolver {
  private readonly secrets = new Map<string, string>();

  setSecret(secretReference: string, secretValue: string): void {
    this.secrets.set(secretReference, secretValue);
  }

  async resolveSecret(secretReference: string): Promise<string | undefined> {
    return this.secrets.get(secretReference);
  }
}

export function toPublicProviderConfig(config: ProviderConfigRecord): PublicProviderConfigSummary {
  return {
    id: config.id,
    organizationId: config.organizationId,
    providerId: config.providerId,
    region: config.region,
    enabled: config.enabled,
    modelAllowlist: [...config.modelAllowlist],
    models: config.models.map((model) => ({
      ...model,
      capabilities: [...model.capabilities],
    })),
    evidence: { ...config.evidence },
    createdAt: new Date(config.createdAt.getTime()),
    updatedAt: new Date(config.updatedAt.getTime()),
  };
}

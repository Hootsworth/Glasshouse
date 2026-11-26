import { randomBytes } from "node:crypto";
import { GlasshouseHttpApp } from "../api/http.ts";
import { InMemoryIdempotencyStore } from "../api/idempotency.ts";
import { InMemoryRateLimiter } from "../api/rate-limit.ts";
import {
  InMemoryWebhookRepository,
  WebhookService,
  type WebhookTransport,
} from "../api/webhooks.ts";
import { AdaptiveDisclosureEngine } from "../disclosure/engine.ts";
import {
  InMemoryTemporaryMappingRepository,
  TemporaryMappingVault,
} from "../disclosure/mapping-vault.ts";
import { InMemoryTaskRepository } from "../disclosure/repository.ts";
import { OutputFirewallService } from "../firewall/service.ts";
import { InMemoryProviderConfigRepository } from "../gateway/repository.ts";
import { ProviderRegistry } from "../gateway/router.ts";
import { ProviderGatewayService } from "../gateway/service.ts";
import { InMemorySecretResolver, type SecretResolver } from "../gateway/types.ts";
import { InMemoryGovernanceRepository } from "../governance/repository.ts";
import { GovernanceService } from "../governance/service.ts";
import { InMemoryKnowledgeRepository } from "../intelligence/repository.ts";
import { IntelligenceService } from "../intelligence/service.ts";
import {
  ApiTokenService,
  type ApiTokenRecord,
  type ApiTokenRepository,
} from "../security/api-tokens.ts";
import { InMemoryAuditSink } from "../security/audit.ts";
import { EnvelopeCrypto, LocalAesKeyEncryptionProvider } from "../security/envelope-crypto.ts";
import { InMemoryLogSink, OperationalLogger } from "../security/logger.ts";
import {
  InMemoryAdminMembershipRepository,
  MembershipAdminService,
} from "../security/membership-admin.ts";
import { InMemorySessionRepository, SessionService } from "../security/sessions.ts";
import { InMemoryObjectStore } from "../vault/object-store.ts";
import { InMemoryAssetRepository } from "../vault/repository.ts";
import { UnconfiguredMalwareScanner, type MalwareScanner } from "../vault/scanner.ts";
import { AssetVaultService } from "../vault/service.ts";
import { ConfigValidationError, parseRuntimeConfig, type RuntimeConfig } from "./config.ts";
import { TenantBudgetGuard, type TenantBudgetPolicy } from "./cost-guard.ts";
import { MaintenanceRunner } from "./lifecycle.ts";
import { MetricsRegistry, ReadinessChecker } from "./metrics.ts";

class InMemoryApiTokenRepository implements ApiTokenRepository {
  private readonly records = new Map<string, ApiTokenRecord & { revokedAt?: Date }>();

  async insert(record: ApiTokenRecord): Promise<void> {
    this.records.set(record.id, { ...record });
  }

  async findActiveByHash(hash: Uint8Array, now: Date): Promise<ApiTokenRecord | undefined> {
    const target = Buffer.from(hash);
    for (const record of this.records.values()) {
      if (!record.revokedAt && record.expiresAt > now && Buffer.from(record.tokenHash).equals(target)) {
        return record;
      }
    }
    return undefined;
  }

  async revoke(id: string, organizationId: string, userId: string, now: Date): Promise<boolean> {
    const record = this.records.get(id);
    if (!record || record.revokedAt || record.organizationId !== organizationId || record.userId !== userId) {
      return false;
    }
    record.revokedAt = now;
    return true;
  }
}

export interface LocalRuntimeOptions {
  readonly config?: RuntimeConfig;
  readonly masterKey?: Uint8Array;
  readonly scanner?: MalwareScanner;
  readonly secretResolver?: SecretResolver;
  readonly providerRegistry?: ProviderRegistry;
  readonly webhookTransport?: WebhookTransport;
  readonly metricsBearerToken?: string;
  readonly budgetPolicy?: TenantBudgetPolicy;
  readonly now?: () => Date;
}

export interface LocalRuntimeContainer {
  readonly config: RuntimeConfig;
  readonly memberships: InMemoryAdminMembershipRepository;
  readonly apiTokens: ApiTokenService;
  readonly sessions: SessionService;
  readonly membershipAdmin: MembershipAdminService;
  readonly auditSink: InMemoryAuditSink;
  readonly logSink: InMemoryLogSink;
  readonly objectStore: InMemoryObjectStore;
  readonly vault: AssetVaultService;
  readonly intelligence: IntelligenceService;
  readonly mappingVault: TemporaryMappingVault;
  readonly disclosureEngine: AdaptiveDisclosureEngine;
  readonly outputFirewall: OutputFirewallService;
  readonly providerConfigs: InMemoryProviderConfigRepository;
  readonly providerRegistry: ProviderRegistry;
  readonly secretResolver: SecretResolver;
  readonly gateway: ProviderGatewayService;
  readonly governance: GovernanceService;
  readonly webhooks: WebhookService;
  readonly metrics: MetricsRegistry;
  readonly readinessChecker: ReadinessChecker;
  readonly budgetGuard: TenantBudgetGuard;
  readonly maintenanceRunner: MaintenanceRunner;
  readonly app: GlasshouseHttpApp;
}

/**
 * Local development composition root wiring Phases 1-11 into a single runnable GlasshouseHttpApp.
 * Fails closed if invoked for staging or production without persistent adapters.
 */
export function createLocalRuntime(options: LocalRuntimeOptions = {}): LocalRuntimeContainer {
  const config =
    options.config ??
    parseRuntimeConfig({
      GLASSHOUSE_ENV: "development",
      GLASSHOUSE_DEPLOYMENT_POSTURE: "local_trusted_process",
      GLASSHOUSE_ALLOW_IN_MEMORY_ADAPTERS: "true",
    });

  if (config.env !== "development" || !config.allowInMemoryAdapters) {
    throw new ConfigValidationError(
      "createLocalRuntime is restricted to development with allowInMemoryAdapters=true",
    );
  }

  const now = options.now ?? (() => new Date());
  const memberships = new InMemoryAdminMembershipRepository();
  const auditSink = new InMemoryAuditSink();
  const logSink = new InMemoryLogSink();
  const logger = new OperationalLogger(logSink, now);
  const apiTokens = new ApiTokenService(new InMemoryApiTokenRepository());
  const sessions = new SessionService(new InMemorySessionRepository());
  const membershipAdmin = new MembershipAdminService(memberships, auditSink, now);

  const keyProvider = new LocalAesKeyEncryptionProvider(
    options.masterKey ?? randomBytes(32),
    "local-dev-kek-v1",
  );
  const crypto = new EnvelopeCrypto(keyProvider);
  const objectStore = new InMemoryObjectStore();
  const vault = new AssetVaultService({
    memberships,
    repository: new InMemoryAssetRepository(),
    objectStore,
    crypto,
    auditSink,
    scanner: options.scanner ?? new UnconfiguredMalwareScanner(),
    now,
  });

  const intelligence = new IntelligenceService({
    memberships,
    vault,
    repository: new InMemoryKnowledgeRepository(),
    auditSink,
    now,
  });

  const mappingVault = new TemporaryMappingVault({
    crypto,
    repository: new InMemoryTemporaryMappingRepository(),
    now,
  });

  const taskRepository = new InMemoryTaskRepository();
  const disclosureEngine = new AdaptiveDisclosureEngine({
    memberships,
    intelligence,
    taskRepository,
    mappingVault,
    auditSink,
    now,
  });

  const outputFirewall = new OutputFirewallService({
    memberships,
    mappingVault,
    auditSink,
    now,
  });

  const providerConfigs = new InMemoryProviderConfigRepository();
  const providerRegistry = options.providerRegistry ?? new ProviderRegistry();
  const secretResolver = options.secretResolver ?? new InMemorySecretResolver();
  const gateway = new ProviderGatewayService({
    memberships,
    disclosureEngine,
    taskRepository,
    providerConfigRepository: providerConfigs,
    providerRegistry,
    secretResolver,
    outputFirewall,
    auditSink,
    now,
  });

  const governance = new GovernanceService({
    memberships,
    repository: new InMemoryGovernanceRepository(auditSink),
    vault,
    intelligence,
    mappingVault,
    auditSink,
    now,
  });

  const webhooks = new WebhookService({
    memberships,
    repository: new InMemoryWebhookRepository(),
    auditSink,
    ...(options.webhookTransport === undefined ? {} : { transport: options.webhookTransport }),
    now,
  });

  const metrics = new MetricsRegistry();
  const readinessChecker = new ReadinessChecker({
    probes: [
      {
        name: "runtime",
        check: async () => ({ ok: true, detail: config.env }),
      },
      {
        name: "vault_object_store",
        check: async () => {
          await objectStore.has("orgs/probe/projects/probe/assets/probe/v1.enc");
          return { ok: true, detail: "in_memory_reachable" };
        },
      },
      {
        name: "key_provider",
        check: async () => {
          await crypto.encrypt(Buffer.from("probe", "utf8"), "probe:readiness:v1");
          return { ok: true, detail: "envelope_crypto_ready" };
        },
      },
    ],
    now,
  });

  const budgetGuard = new TenantBudgetGuard(
    options.budgetPolicy ?? {
      maxTasksPerWindow: 100,
      maxTokensPerWindow: 500_000,
      maxEstimatedCostCentsPerWindow: 5000,
      windowMs: 60_000,
    },
  );

  const maintenanceRunner = new MaintenanceRunner({
    vault,
    governance,
    now,
  });

  const app = new GlasshouseHttpApp({
    apiTokens,
    sessions,
    memberships,
    membershipAdmin,
    vault,
    intelligence,
    gateway,
    governance,
    idempotencyStore: new InMemoryIdempotencyStore(),
    webhooks,
    readinessChecker,
    metrics,
    ...(options.metricsBearerToken === undefined
      ? {}
      : { metricsBearerToken: options.metricsBearerToken }),
    budgetGuard,
    uiConfig: {
      enabled: config.uiEnabled,
      deploymentPosture: config.deploymentPosture,
      version: "1.0.0-local",
    },
    logger,
    rateLimiter: new InMemoryRateLimiter({
      maxRequests: config.rateLimitMaxRequests,
      windowMs: config.rateLimitWindowMs,
    }),
    maxBodyBytes: config.maxUploadBytes,
    now,
  });

  return {
    config,
    memberships,
    apiTokens,
    sessions,
    membershipAdmin,
    auditSink,
    logSink,
    objectStore,
    vault,
    intelligence,
    mappingVault,
    disclosureEngine,
    outputFirewall,
    providerConfigs,
    providerRegistry,
    secretResolver,
    gateway,
    governance,
    webhooks,
    metrics,
    readinessChecker,
    budgetGuard,
    maintenanceRunner,
    app,
  };
}

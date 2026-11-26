import type { WebhookEndpointRecord } from "../api/webhooks.ts";
import { HEURISTIC_DISCLOSURE_NOTICE } from "../disclosure/types.ts";
import type { ProviderGatewayService } from "../gateway/service.ts";
import type { PublicProviderConfigSummary } from "../gateway/types.ts";
import { GovernanceError, type EffectivePolicyResolution } from "../governance/types.ts";
import type { GovernanceService } from "../governance/service.ts";
import type { WebhookService } from "../api/webhooks.ts";
import type { MembershipRepository } from "../security/authorization.ts";
import { AuthorizationError, type Role } from "../security/types.ts";
import type { AssetVaultService } from "../vault/service.ts";
import type { AssetActorContext, AssetSummary } from "../vault/types.ts";

export interface UiCapabilities {
  readonly canUploadAssets: boolean;
  readonly canScanAssets: boolean;
  readonly canDeleteAssets: boolean;
  readonly canManagePolicies: boolean;
  readonly canExecuteTasks: boolean;
  readonly canReadAudit: boolean;
  readonly canManageWebhooks: boolean;
}

export interface UiAssetCounts {
  readonly total: number;
  readonly quarantined: number;
  readonly available: number;
  readonly rejected: number;
  readonly deleted: number;
}

export interface UiWebhookSummary {
  readonly id: string;
  readonly url: string;
  readonly events: readonly string[];
  readonly signingSecretPreview: string;
  readonly active: boolean;
  readonly createdAt: string;
}

export interface UiStateSnapshot {
  readonly generatedAt: string;
  readonly organizationId: string;
  readonly projectId: string;
  readonly actorRole: Role;
  readonly capabilities: UiCapabilities;
  readonly deploymentPosture: string;
  readonly heuristicDisclosureNotice: string;
  readonly assetCounts: UiAssetCounts;
  readonly assets: readonly AssetSummary[];
  readonly effectivePolicy?: EffectivePolicyResolution;
  readonly storedPolicyCount: number;
  readonly providers: readonly PublicProviderConfigSummary[];
  readonly webhooks: readonly UiWebhookSummary[];
  readonly recentAuditCount: number;
}

const ROLE_ORDER: Readonly<Record<Role, number>> = {
  owner: 4,
  administrator: 3,
  developer: 2,
  analyst: 1,
  viewer: 0,
};

export function deriveUiCapabilities(role: Role): UiCapabilities {
  const rank = ROLE_ORDER[role];
  return {
    canUploadAssets: rank >= ROLE_ORDER.developer,
    canScanAssets: rank >= ROLE_ORDER.developer,
    canDeleteAssets: rank >= ROLE_ORDER.administrator,
    canManagePolicies: rank >= ROLE_ORDER.administrator,
    canExecuteTasks: rank >= ROLE_ORDER.analyst,
    canReadAudit: rank >= ROLE_ORDER.administrator,
    canManageWebhooks: rank >= ROLE_ORDER.administrator,
  };
}

export interface BuildProjectUiStateOptions {
  readonly memberships: MembershipRepository;
  readonly vault: AssetVaultService;
  readonly governance?: GovernanceService;
  readonly gateway?: ProviderGatewayService;
  readonly webhooks?: WebhookService;
  readonly deploymentPosture: string;
  readonly now?: () => Date;
}

/**
 * Assemble a server-authoritative, content-free UI state snapshot for one tenant project.
 * Never returns raw asset payloads, wrapped keys, provider secrets, or webhook signing secrets.
 */
export async function buildProjectUiState(
  context: AssetActorContext,
  options: BuildProjectUiStateOptions,
): Promise<UiStateSnapshot> {
  const actorRole = await options.memberships.findProjectRole(
    context.actorUserId,
    context.organizationId,
    context.projectId,
  );
  if (!actorRole) {
    throw new AuthorizationError();
  }

  const capabilities = deriveUiCapabilities(actorRole);
  const now = options.now ?? (() => new Date());
  const assets = await options.vault.listAssets(context);

  const assetCounts: UiAssetCounts = {
    total: assets.length,
    quarantined: assets.filter((a) => a.status === "quarantined").length,
    available: assets.filter((a) => a.status === "available").length,
    rejected: assets.filter((a) => a.status === "rejected").length,
    deleted: assets.filter((a) => a.status === "deleted").length,
  };

  let effectivePolicy: EffectivePolicyResolution | undefined;
  let storedPolicyCount = 0;
  let recentAuditCount = 0;

  if (options.governance) {
    if (ROLE_ORDER[actorRole] >= ROLE_ORDER.analyst) {
      const policies = await options.governance.listPolicies(context);
      storedPolicyCount = policies.length;
      try {
        effectivePolicy = await options.governance.resolveEffectiveScopePolicy(context);
      } catch (error) {
        if (!(error instanceof GovernanceError && error.code === "policy_not_found")) {
          throw error;
        }
      }
    }
    if (capabilities.canReadAudit) {
      const auditPage = await options.governance.queryAuditEvents(context, { limit: 25 });
      recentAuditCount = auditPage.events.length;
    }
  }

  const providers = options.gateway
    ? await options.gateway.listPublicProviderConfigs({
        organizationId: context.organizationId,
        actorUserId: context.actorUserId,
        requestId: context.requestId,
      })
    : [];

  let webhookRecords: readonly WebhookEndpointRecord[] = [];
  if (options.webhooks && ROLE_ORDER[actorRole] >= ROLE_ORDER.analyst) {
    webhookRecords = await options.webhooks.listEndpoints(context);
  }

  const webhooks: UiWebhookSummary[] = webhookRecords.map((item) => ({
    id: item.id,
    url: item.url,
    events: [...item.events],
    signingSecretPreview: item.signingSecretPreview,
    active: item.active,
    createdAt: item.createdAt.toISOString(),
  }));

  return {
    generatedAt: now().toISOString(),
    organizationId: context.organizationId,
    projectId: context.projectId,
    actorRole,
    capabilities,
    deploymentPosture: options.deploymentPosture,
    heuristicDisclosureNotice: HEURISTIC_DISCLOSURE_NOTICE,
    assetCounts,
    assets,
    ...(effectivePolicy === undefined ? {} : { effectivePolicy }),
    storedPolicyCount,
    providers,
    webhooks,
    recentAuditCount,
  };
}

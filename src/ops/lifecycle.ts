import type { GovernanceService } from "../governance/service.ts";
import type { DeletionJobRecord } from "../governance/types.ts";
import type { AssetVaultService } from "../vault/service.ts";
import type { AssetActorContext } from "../vault/types.ts";

export interface MaintenanceSweepReport {
  readonly sweptAt: string;
  readonly organizationId: string;
  readonly projectId: string;
  readonly purgedExpiredMappingCount: number;
  readonly retentionEvaluatedAssets: number;
  readonly deletedExpiredAssetIds: readonly string[];
  readonly failedDeletionAssetIds: readonly string[];
}

export interface BackupArtifactEntry {
  readonly artifactName: string;
  readonly sha256: string;
  readonly encryptedWithKmsKeyId: string;
  readonly sizeBytes: number;
}

export interface BackupManifest {
  readonly backupId: string;
  readonly createdAt: string;
  readonly rpoTargetMinutes: number;
  readonly encrypted: boolean;
  readonly artifacts: readonly BackupArtifactEntry[];
}

export interface BackupVerificationResult {
  readonly verified: boolean;
  readonly failureReasons: readonly string[];
  readonly ageMinutes: number;
}

export interface TombstoneReplayPlan {
  readonly totalRestoredAssetCount: number;
  readonly mustReTombstoneAssetIds: readonly string[];
}

/**
 * Runs background lifecycle maintenance: expired mapping purges and retention-expired asset deletions.
 */
export class MaintenanceRunner {
  private readonly vault: AssetVaultService;
  private readonly governance: GovernanceService;
  private readonly now: () => Date;

  constructor(options: {
    readonly vault: AssetVaultService;
    readonly governance: GovernanceService;
    readonly now?: () => Date;
  }) {
    this.vault = options.vault;
    this.governance = options.governance;
    this.now = options.now ?? (() => new Date());
  }

  async runSweep(context: AssetActorContext): Promise<MaintenanceSweepReport> {
    const timestamp = this.now();
    const mappingRes = await this.governance.purgeExpiredMappings(context);
    const assets = await this.vault.listAssets(context);

    let retentionEvaluatedAssets = 0;
    const deletedExpiredAssetIds: string[] = [];
    const failedDeletionAssetIds: string[] = [];

    for (const asset of assets) {
      if (asset.status === "deleted" || asset.retentionDays === undefined) {
        continue;
      }
      retentionEvaluatedAssets += 1;
      const expiresAtMs = asset.createdAt.getTime() + asset.retentionDays * 86_400_000;
      if (expiresAtMs <= timestamp.getTime()) {
        try {
          await this.governance.executeAssetDeletion(context, asset.id);
          deletedExpiredAssetIds.push(asset.id);
        } catch {
          failedDeletionAssetIds.push(asset.id);
        }
      }
    }

    return {
      sweptAt: timestamp.toISOString(),
      organizationId: context.organizationId,
      projectId: context.projectId,
      purgedExpiredMappingCount: mappingRes.purgedCount,
      retentionEvaluatedAssets,
      deletedExpiredAssetIds,
      failedDeletionAssetIds,
    };
  }
}

export function verifyBackupIntegrity(
  manifest: BackupManifest,
  observedChecksums: Readonly<Record<string, string>>,
  now: Date,
): BackupVerificationResult {
  const reasons: string[] = [];
  if (!manifest.encrypted) {
    reasons.push("backup_not_encrypted");
  }
  if (manifest.artifacts.length === 0) {
    reasons.push("backup_manifest_empty");
  }

  const createdMs = Date.parse(manifest.createdAt);
  const ageMinutes = Number.isNaN(createdMs)
    ? Number.POSITIVE_INFINITY
    : Math.max(0, (now.getTime() - createdMs) / 60_000);
  if (!Number.isFinite(ageMinutes) || ageMinutes > manifest.rpoTargetMinutes) {
    reasons.push("rpo_target_exceeded");
  }

  for (const artifact of manifest.artifacts) {
    if (!artifact.encryptedWithKmsKeyId.trim()) {
      reasons.push(`missing_kms_key:${artifact.artifactName}`);
    }
    const observed = observedChecksums[artifact.artifactName];
    if (!observed || observed.toLowerCase() !== artifact.sha256.toLowerCase()) {
      reasons.push(`checksum_mismatch:${artifact.artifactName}`);
    }
  }

  return {
    verified: reasons.length === 0,
    failureReasons: reasons,
    ageMinutes: Number.isFinite(ageMinutes) ? Math.round(ageMinutes * 100) / 100 : -1,
  };
}

/**
 * Prevents "resurrection" of deleted assets when restoring from an older immutable snapshot
 * by computing the subset of restored asset IDs that have completed deletion jobs after backup creation.
 */
export function planTombstoneReplay(
  restoredAssetIds: readonly string[],
  completedDeletionJobs: readonly DeletionJobRecord[],
): TombstoneReplayPlan {
  const deletedSet = new Set(
    completedDeletionJobs
      .filter((job) => job.status === "completed" || job.status === "partial")
      .map((job) => job.assetId),
  );
  const mustReTombstoneAssetIds = restoredAssetIds.filter((id) => deletedSet.has(id));
  return {
    totalRestoredAssetCount: restoredAssetIds.length,
    mustReTombstoneAssetIds,
  };
}

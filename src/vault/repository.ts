import type { WrappedKey } from "../security/envelope-crypto.ts";
import type {
  AssetRecord,
  AssetStatus,
  AssetVersionRecord,
  MalwareScanVerdict,
} from "./types.ts";

export interface RecordScanOutcomeInput {
  readonly organizationId: string;
  readonly projectId: string;
  readonly assetId: string;
  readonly version: number;
  readonly nextVersionStatus: "quarantined" | "available" | "rejected";
  readonly scanEngine: string;
  readonly scanVerdict: MalwareScanVerdict;
  readonly scannedAt: Date;
}

export interface AssetRepository {
  createAsset(actorUserId: string, asset: AssetRecord, version: AssetVersionRecord): Promise<void>;
  addVersion(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    expectedCurrentVersion: number,
    version: AssetVersionRecord,
    updatedAt: Date,
  ): Promise<boolean>;
  findAsset(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
  ): Promise<AssetRecord | undefined>;
  listAssets(
    actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly AssetRecord[]>;
  findVersion(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    version: number,
  ): Promise<AssetVersionRecord | undefined>;
  listVersions(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
  ): Promise<readonly AssetVersionRecord[]>;
  recordScanOutcome(actorUserId: string, input: RecordScanOutcomeInput): Promise<boolean>;
  updateWrappedKey(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    version: number,
    wrappedDataKey: WrappedKey,
    keyVersion: string,
    updatedAt: Date,
  ): Promise<boolean>;
  markDeleted(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    deletedAt: Date,
  ): Promise<boolean>;
}

/** Test/local in-memory asset metadata repository; production must use PostgresAssetRepository. */
export class InMemoryAssetRepository implements AssetRepository {
  private readonly assets = new Map<string, AssetRecord>();
  private readonly versions = new Map<string, AssetVersionRecord>();

  async createAsset(_actorUserId: string, asset: AssetRecord, version: AssetVersionRecord): Promise<void> {
    const aKey = assetKey(asset.organizationId, asset.projectId, asset.id);
    const vKey = versionKey(version.organizationId, version.projectId, version.assetId, version.version);
    if (this.assets.has(aKey) || this.versions.has(vKey)) {
      throw new Error("Asset or version already exists");
    }
    this.assets.set(aKey, cloneAsset(asset));
    this.versions.set(vKey, cloneVersion(version));
  }

  async addVersion(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    expectedCurrentVersion: number,
    version: AssetVersionRecord,
    updatedAt: Date,
  ): Promise<boolean> {
    const aKey = assetKey(organizationId, projectId, assetId);
    const existing = this.assets.get(aKey);
    if (!existing || existing.status === "deleted" || existing.currentVersion !== expectedCurrentVersion) {
      return false;
    }

    const vKey = versionKey(organizationId, projectId, assetId, version.version);
    if (this.versions.has(vKey)) {
      return false;
    }

    const nextAssetStatus: AssetStatus = existing.status === "available" ? "available" : "quarantined";
    this.assets.set(
      aKey,
      cloneAsset({
        ...existing,
        status: nextAssetStatus,
        currentVersion: version.version,
        updatedAt,
      }),
    );
    this.versions.set(vKey, cloneVersion(version));
    return true;
  }

  async findAsset(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
  ): Promise<AssetRecord | undefined> {
    const record = this.assets.get(assetKey(organizationId, projectId, assetId));
    return record ? cloneAsset(record) : undefined;
  }

  async listAssets(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly AssetRecord[]> {
    const matching: AssetRecord[] = [];
    for (const record of this.assets.values()) {
      if (record.organizationId === organizationId && record.projectId === projectId) {
        matching.push(cloneAsset(record));
      }
    }
    matching.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime() || a.id.localeCompare(b.id));
    return matching;
  }

  async findVersion(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    version: number,
  ): Promise<AssetVersionRecord | undefined> {
    const record = this.versions.get(versionKey(organizationId, projectId, assetId, version));
    return record ? cloneVersion(record) : undefined;
  }

  async listVersions(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
  ): Promise<readonly AssetVersionRecord[]> {
    const matching: AssetVersionRecord[] = [];
    for (const record of this.versions.values()) {
      if (
        record.organizationId === organizationId &&
        record.projectId === projectId &&
        record.assetId === assetId
      ) {
        matching.push(cloneVersion(record));
      }
    }
    matching.sort((a, b) => a.version - b.version);
    return matching;
  }

  async recordScanOutcome(_actorUserId: string, input: RecordScanOutcomeInput): Promise<boolean> {
    const aKey = assetKey(input.organizationId, input.projectId, input.assetId);
    const asset = this.assets.get(aKey);
    if (!asset || asset.status === "deleted") {
      return false;
    }

    const vKey = versionKey(input.organizationId, input.projectId, input.assetId, input.version);
    const version = this.versions.get(vKey);
    if (!version || version.status !== "quarantined") {
      return false;
    }

    const updatedVersion = cloneVersion({
      ...version,
      status: input.nextVersionStatus,
      scanEngine: input.scanEngine,
      scanVerdict: input.scanVerdict,
      scannedAt: input.scannedAt,
    });
    this.versions.set(vKey, updatedVersion);

    let hasAvailableVersion = input.nextVersionStatus === "available";
    if (!hasAvailableVersion) {
      for (const candidate of this.versions.values()) {
        if (
          candidate.organizationId === input.organizationId &&
          candidate.projectId === input.projectId &&
          candidate.assetId === input.assetId &&
          candidate.status === "available"
        ) {
          hasAvailableVersion = true;
          break;
        }
      }
    }

    const nextAssetStatus: AssetStatus = hasAvailableVersion
      ? "available"
      : input.nextVersionStatus === "rejected"
        ? "rejected"
        : "quarantined";

    this.assets.set(
      aKey,
      cloneAsset({
        ...asset,
        status: nextAssetStatus,
        updatedAt: input.scannedAt,
      }),
    );
    return true;
  }

  async updateWrappedKey(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    version: number,
    wrappedDataKey: WrappedKey,
    keyVersion: string,
    updatedAt: Date,
  ): Promise<boolean> {
    const aKey = assetKey(organizationId, projectId, assetId);
    const asset = this.assets.get(aKey);
    if (!asset || asset.status === "deleted") {
      return false;
    }

    const vKey = versionKey(organizationId, projectId, assetId, version);
    const existingVersion = this.versions.get(vKey);
    if (
      !existingVersion ||
      (existingVersion.status !== "quarantined" && existingVersion.status !== "available")
    ) {
      return false;
    }

    this.versions.set(
      vKey,
      cloneVersion({
        ...existingVersion,
        wrappedDataKey: cloneWrappedKey(wrappedDataKey),
        keyVersion,
      }),
    );
    this.assets.set(
      aKey,
      cloneAsset({
        ...asset,
        updatedAt,
      }),
    );
    return true;
  }

  async markDeleted(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    deletedAt: Date,
  ): Promise<boolean> {
    const aKey = assetKey(organizationId, projectId, assetId);
    const asset = this.assets.get(aKey);
    if (!asset || asset.status === "deleted") {
      return false;
    }

    this.assets.set(
      aKey,
      cloneAsset({
        ...asset,
        status: "deleted",
        updatedAt: deletedAt,
        deletedAt,
      }),
    );

    for (const [vKey, version] of this.versions.entries()) {
      if (
        version.organizationId === organizationId &&
        version.projectId === projectId &&
        version.assetId === assetId &&
        version.status !== "deleted"
      ) {
        this.versions.set(
          vKey,
          cloneVersion({
            ...version,
            status: "deleted",
            deletedAt,
          }),
        );
      }
    }
    return true;
  }
}

function assetKey(organizationId: string, projectId: string, assetId: string): string {
  return JSON.stringify([organizationId, projectId, assetId]);
}

function versionKey(organizationId: string, projectId: string, assetId: string, version: number): string {
  return JSON.stringify([organizationId, projectId, assetId, version]);
}

function cloneWrappedKey(wrapped: WrappedKey): WrappedKey {
  if (wrapped.provider === "local-aes-gcm") {
    return {
      provider: "local-aes-gcm",
      keyId: wrapped.keyId,
      nonce: wrapped.nonce,
      ciphertext: wrapped.ciphertext,
      tag: wrapped.tag,
    };
  }
  return {
    provider: "gcp-cloud-kms",
    keyId: wrapped.keyId,
    ciphertext: wrapped.ciphertext,
  };
}

function cloneAsset(record: AssetRecord): AssetRecord {
  return {
    id: record.id,
    organizationId: record.organizationId,
    projectId: record.projectId,
    ownerId: record.ownerId,
    mediaType: record.mediaType,
    classification: record.classification,
    status: record.status,
    currentVersion: record.currentVersion,
    ...(record.retentionDays === undefined ? {} : { retentionDays: record.retentionDays }),
    createdAt: new Date(record.createdAt.getTime()),
    updatedAt: new Date(record.updatedAt.getTime()),
    ...(record.deletedAt === undefined ? {} : { deletedAt: new Date(record.deletedAt.getTime()) }),
  };
}

function cloneVersion(record: AssetVersionRecord): AssetVersionRecord {
  return {
    organizationId: record.organizationId,
    projectId: record.projectId,
    assetId: record.assetId,
    version: record.version,
    mediaType: record.mediaType,
    sizeBytes: record.sizeBytes,
    checksumSha256: record.checksumSha256,
    status: record.status,
    objectKey: record.objectKey,
    encryptionAlgorithm: record.encryptionAlgorithm,
    encryptionNonce: record.encryptionNonce,
    encryptionTag: record.encryptionTag,
    wrappedDataKey: cloneWrappedKey(record.wrappedDataKey),
    keyVersion: record.keyVersion,
    ...(record.scanEngine === undefined ? {} : { scanEngine: record.scanEngine }),
    ...(record.scanVerdict === undefined ? {} : { scanVerdict: record.scanVerdict }),
    ...(record.scannedAt === undefined ? {} : { scannedAt: new Date(record.scannedAt.getTime()) }),
    createdBy: record.createdBy,
    createdAt: new Date(record.createdAt.getTime()),
    ...(record.deletedAt === undefined ? {} : { deletedAt: new Date(record.deletedAt.getTime()) }),
  };
}

import type { WrappedKey } from "../security/envelope-crypto.ts";
import { withTenantTransaction, type SqlPool } from "../security/postgres.ts";
import type { AssetRepository, RecordScanOutcomeInput } from "./repository.ts";
import {
  AssetIntegrityError,
  type AssetClassification,
  type AssetRecord,
  type AssetStatus,
  type AssetVersionRecord,
  type AssetVersionStatus,
  type MalwareScanVerdict,
  type SupportedMediaType,
} from "./types.ts";

interface AssetRow {
  readonly id: string;
  readonly organization_id: string;
  readonly project_id: string;
  readonly owner_id: string;
  readonly media_type: SupportedMediaType;
  readonly classification: AssetClassification;
  readonly status: AssetStatus;
  readonly current_version: number;
  readonly retention_days: number | null;
  readonly created_at: Date | string;
  readonly updated_at: Date | string;
  readonly deleted_at: Date | string | null;
}

interface AssetVersionRow {
  readonly organization_id: string;
  readonly project_id: string;
  readonly asset_id: string;
  readonly version: number;
  readonly media_type: SupportedMediaType;
  readonly size_bytes: number;
  readonly checksum_sha256: string;
  readonly status: AssetVersionStatus;
  readonly object_key: string;
  readonly encryption_algorithm: "AES-256-GCM";
  readonly encryption_nonce: string;
  readonly encryption_tag: string;
  readonly wrapped_data_key: unknown;
  readonly key_version: string;
  readonly scan_engine: string | null;
  readonly scan_verdict: MalwareScanVerdict | null;
  readonly scanned_at: Date | string | null;
  readonly created_by: string;
  readonly created_at: Date | string;
  readonly deleted_at: Date | string | null;
}

/** PostgreSQL asset metadata repository bound to transaction-local tenant RLS context. */
export class PostgresAssetRepository implements AssetRepository {
  private readonly pool: SqlPool;

  constructor(pool: SqlPool) {
    this.pool = pool;
  }

  async createAsset(actorUserId: string, asset: AssetRecord, version: AssetVersionRecord): Promise<void> {
    await withTenantTransaction(this.pool, asset.organizationId, actorUserId, async (connection) => {
      await connection.query(
        `INSERT INTO assets
          (id, organization_id, project_id, owner_id, media_type, classification, status,
           current_version, retention_days, created_at, updated_at, deleted_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
        [
          asset.id,
          asset.organizationId,
          asset.projectId,
          asset.ownerId,
          asset.mediaType,
          asset.classification,
          asset.status,
          asset.currentVersion,
          asset.retentionDays ?? null,
          asset.createdAt,
          asset.updatedAt,
          asset.deletedAt ?? null,
        ],
      );

      await connection.query(
        `INSERT INTO asset_versions
          (organization_id, project_id, asset_id, version, media_type, size_bytes, checksum_sha256,
           status, object_key, encryption_algorithm, encryption_nonce, encryption_tag,
           wrapped_data_key, key_version, scan_engine, scan_verdict, scanned_at,
           created_by, created_at, deleted_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14,$15,$16,$17,$18,$19,$20)`,
        [
          version.organizationId,
          version.projectId,
          version.assetId,
          version.version,
          version.mediaType,
          version.sizeBytes,
          version.checksumSha256,
          version.status,
          version.objectKey,
          version.encryptionAlgorithm,
          version.encryptionNonce,
          version.encryptionTag,
          JSON.stringify(version.wrappedDataKey),
          version.keyVersion,
          version.scanEngine ?? null,
          version.scanVerdict ?? null,
          version.scannedAt ?? null,
          version.createdBy,
          version.createdAt,
          version.deletedAt ?? null,
        ],
      );
    });
  }

  async addVersion(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    expectedCurrentVersion: number,
    version: AssetVersionRecord,
    updatedAt: Date,
  ): Promise<boolean> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const updated = await connection.query(
        `UPDATE assets
         SET current_version = $1,
             status = CASE WHEN status = 'available' THEN 'available' ELSE 'quarantined' END,
             updated_at = $2
         WHERE organization_id = $3
           AND project_id = $4
           AND id = $5
           AND current_version = $6
           AND status <> 'deleted'`,
        [version.version, updatedAt, organizationId, projectId, assetId, expectedCurrentVersion],
      );
      if (updated.rowCount !== 1) return false;

      await connection.query(
        `INSERT INTO asset_versions
          (organization_id, project_id, asset_id, version, media_type, size_bytes, checksum_sha256,
           status, object_key, encryption_algorithm, encryption_nonce, encryption_tag,
           wrapped_data_key, key_version, scan_engine, scan_verdict, scanned_at,
           created_by, created_at, deleted_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14,$15,$16,$17,$18,$19,$20)`,
        [
          version.organizationId,
          version.projectId,
          version.assetId,
          version.version,
          version.mediaType,
          version.sizeBytes,
          version.checksumSha256,
          version.status,
          version.objectKey,
          version.encryptionAlgorithm,
          version.encryptionNonce,
          version.encryptionTag,
          JSON.stringify(version.wrappedDataKey),
          version.keyVersion,
          version.scanEngine ?? null,
          version.scanVerdict ?? null,
          version.scannedAt ?? null,
          version.createdBy,
          version.createdAt,
          version.deletedAt ?? null,
        ],
      );
      return true;
    });
  }

  async findAsset(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
  ): Promise<AssetRecord | undefined> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const result = await connection.query<AssetRow>(
        `SELECT id, organization_id, project_id, owner_id, media_type, classification,
                status, current_version, retention_days, created_at, updated_at, deleted_at
         FROM assets
         WHERE organization_id = $1 AND project_id = $2 AND id = $3`,
        [organizationId, projectId, assetId],
      );
      const row = result.rows[0];
      return row ? mapAssetRow(row) : undefined;
    });
  }

  async listAssets(
    actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly AssetRecord[]> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const result = await connection.query<AssetRow>(
        `SELECT id, organization_id, project_id, owner_id, media_type, classification,
                status, current_version, retention_days, created_at, updated_at, deleted_at
         FROM assets
         WHERE organization_id = $1 AND project_id = $2
         ORDER BY created_at ASC, id ASC`,
        [organizationId, projectId],
      );
      return result.rows.map(mapAssetRow);
    });
  }

  async findVersion(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    version: number,
  ): Promise<AssetVersionRecord | undefined> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const result = await connection.query<AssetVersionRow>(
        `SELECT organization_id, project_id, asset_id, version, media_type, size_bytes, checksum_sha256,
                status, object_key, encryption_algorithm, encryption_nonce, encryption_tag,
                wrapped_data_key, key_version, scan_engine, scan_verdict, scanned_at,
                created_by, created_at, deleted_at
         FROM asset_versions
         WHERE organization_id = $1 AND project_id = $2 AND asset_id = $3 AND version = $4`,
        [organizationId, projectId, assetId, version],
      );
      const row = result.rows[0];
      return row ? mapAssetVersionRow(row) : undefined;
    });
  }

  async listVersions(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
  ): Promise<readonly AssetVersionRecord[]> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const result = await connection.query<AssetVersionRow>(
        `SELECT organization_id, project_id, asset_id, version, media_type, size_bytes, checksum_sha256,
                status, object_key, encryption_algorithm, encryption_nonce, encryption_tag,
                wrapped_data_key, key_version, scan_engine, scan_verdict, scanned_at,
                created_by, created_at, deleted_at
         FROM asset_versions
         WHERE organization_id = $1 AND project_id = $2 AND asset_id = $3
         ORDER BY version ASC`,
        [organizationId, projectId, assetId],
      );
      return result.rows.map(mapAssetVersionRow);
    });
  }

  async recordScanOutcome(actorUserId: string, input: RecordScanOutcomeInput): Promise<boolean> {
    return withTenantTransaction(this.pool, input.organizationId, actorUserId, async (connection) => {
      const versionResult = await connection.query(
        `UPDATE asset_versions
         SET status = $1,
             scan_engine = $2,
             scan_verdict = $3,
             scanned_at = $4
         WHERE organization_id = $5
           AND project_id = $6
           AND asset_id = $7
           AND version = $8
           AND status = 'quarantined'
           AND EXISTS (
             SELECT 1 FROM assets a
             WHERE a.organization_id = asset_versions.organization_id
               AND a.project_id = asset_versions.project_id
               AND a.id = asset_versions.asset_id
               AND a.status <> 'deleted'
           )`,
        [
          input.nextVersionStatus,
          input.scanEngine,
          input.scanVerdict,
          input.scannedAt,
          input.organizationId,
          input.projectId,
          input.assetId,
          input.version,
        ],
      );
      if (versionResult.rowCount !== 1) return false;

      await connection.query(
        `UPDATE assets
         SET status = CASE
               WHEN $1 = 'available' OR EXISTS (
                 SELECT 1 FROM asset_versions v
                 WHERE v.organization_id = assets.organization_id
                   AND v.project_id = assets.project_id
                   AND v.asset_id = assets.id
                   AND v.status = 'available'
               ) THEN 'available'
               WHEN $1 = 'rejected' THEN 'rejected'
               ELSE 'quarantined'
             END,
             updated_at = $2
         WHERE organization_id = $3
           AND project_id = $4
           AND id = $5
           AND status <> 'deleted'`,
        [
          input.nextVersionStatus,
          input.scannedAt,
          input.organizationId,
          input.projectId,
          input.assetId,
        ],
      );
      return true;
    });
  }

  async updateWrappedKey(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    version: number,
    wrappedDataKey: WrappedKey,
    keyVersion: string,
    updatedAt: Date,
  ): Promise<boolean> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const versionResult = await connection.query(
        `UPDATE asset_versions
         SET wrapped_data_key = $1::jsonb,
             key_version = $2
         WHERE organization_id = $3
           AND project_id = $4
           AND asset_id = $5
           AND version = $6
           AND status IN ('quarantined', 'available')
           AND EXISTS (
             SELECT 1 FROM assets a
             WHERE a.organization_id = asset_versions.organization_id
               AND a.project_id = asset_versions.project_id
               AND a.id = asset_versions.asset_id
               AND a.status <> 'deleted'
           )`,
        [
          JSON.stringify(wrappedDataKey),
          keyVersion,
          organizationId,
          projectId,
          assetId,
          version,
        ],
      );
      if (versionResult.rowCount !== 1) return false;

      await connection.query(
        `UPDATE assets
         SET updated_at = $1
         WHERE organization_id = $2 AND project_id = $3 AND id = $4 AND status <> 'deleted'`,
        [updatedAt, organizationId, projectId, assetId],
      );
      return true;
    });
  }

  async markDeleted(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    deletedAt: Date,
  ): Promise<boolean> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const assetResult = await connection.query(
        `UPDATE assets
         SET status = 'deleted',
             updated_at = $1,
             deleted_at = $1
         WHERE organization_id = $2
           AND project_id = $3
           AND id = $4
           AND status <> 'deleted'`,
        [deletedAt, organizationId, projectId, assetId],
      );
      if (assetResult.rowCount !== 1) return false;

      await connection.query(
        `UPDATE asset_versions
         SET status = 'deleted',
             deleted_at = $1
         WHERE organization_id = $2
           AND project_id = $3
           AND asset_id = $4
           AND status <> 'deleted'`,
        [deletedAt, organizationId, projectId, assetId],
      );
      return true;
    });
  }
}

function mapAssetRow(row: AssetRow): AssetRecord {
  const deletedAt = row.deleted_at === null ? undefined : toDate(row.deleted_at);
  return {
    id: row.id,
    organizationId: row.organization_id,
    projectId: row.project_id,
    ownerId: row.owner_id,
    mediaType: row.media_type,
    classification: row.classification,
    status: row.status,
    currentVersion: row.current_version,
    ...(row.retention_days === null ? {} : { retentionDays: row.retention_days }),
    createdAt: toDate(row.created_at),
    updatedAt: toDate(row.updated_at),
    ...(deletedAt === undefined ? {} : { deletedAt }),
  };
}

function mapAssetVersionRow(row: AssetVersionRow): AssetVersionRecord {
  const scannedAt = row.scanned_at === null ? undefined : toDate(row.scanned_at);
  const deletedAt = row.deleted_at === null ? undefined : toDate(row.deleted_at);
  return {
    organizationId: row.organization_id,
    projectId: row.project_id,
    assetId: row.asset_id,
    version: row.version,
    mediaType: row.media_type,
    sizeBytes: row.size_bytes,
    checksumSha256: row.checksum_sha256,
    status: row.status,
    objectKey: row.object_key,
    encryptionAlgorithm: row.encryption_algorithm,
    encryptionNonce: row.encryption_nonce,
    encryptionTag: row.encryption_tag,
    wrappedDataKey: parseWrappedKey(row.wrapped_data_key),
    keyVersion: row.key_version,
    ...(row.scan_engine === null ? {} : { scanEngine: row.scan_engine }),
    ...(row.scan_verdict === null ? {} : { scanVerdict: row.scan_verdict }),
    ...(scannedAt === undefined ? {} : { scannedAt }),
    createdBy: row.created_by,
    createdAt: toDate(row.created_at),
    ...(deletedAt === undefined ? {} : { deletedAt }),
  };
}

function toDate(value: Date | string): Date {
  return value instanceof Date ? new Date(value.getTime()) : new Date(value);
}

/** Validate persisted wrapped-key JSON before passing it to any KEK provider. */
export function parseWrappedKey(raw: unknown): WrappedKey {
  let candidate: unknown = raw;
  if (typeof raw === "string") {
    try {
      candidate = JSON.parse(raw) as unknown;
    } catch {
      throw new AssetIntegrityError("Invalid wrapped data key metadata");
    }
  }
  if (typeof candidate !== "object" || candidate === null) {
    throw new AssetIntegrityError("Invalid wrapped data key metadata");
  }

  const record = candidate as Record<string, unknown>;
  if (record.provider === "local-aes-gcm") {
    if (
      isNonEmptyString(record.keyId) &&
      isNonEmptyString(record.nonce) &&
      isNonEmptyString(record.ciphertext) &&
      isNonEmptyString(record.tag)
    ) {
      return {
        provider: "local-aes-gcm",
        keyId: record.keyId,
        nonce: record.nonce,
        ciphertext: record.ciphertext,
        tag: record.tag,
      };
    }
    throw new AssetIntegrityError("Invalid local wrapped data key metadata");
  }

  if (record.provider === "gcp-cloud-kms") {
    if (isNonEmptyString(record.keyId) && isNonEmptyString(record.ciphertext)) {
      return {
        provider: "gcp-cloud-kms",
        keyId: record.keyId,
        ciphertext: record.ciphertext,
      };
    }
    throw new AssetIntegrityError("Invalid Cloud KMS wrapped data key metadata");
  }

  throw new AssetIntegrityError("Unsupported wrapped data key provider");
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

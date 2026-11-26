import type { WrappedKey } from "../security/envelope-crypto.ts";

export type AssetClassification = "public" | "internal" | "confidential" | "restricted";

export type SupportedMediaType =
  | "text/plain"
  | "text/markdown"
  | "text/csv"
  | "application/json"
  | "application/pdf";

export type AssetStatus = "quarantined" | "available" | "rejected" | "deleted";

export type AssetVersionStatus = "quarantined" | "available" | "rejected" | "deleted";

export type MalwareScanVerdict = "clean" | "infected" | "error";

export type AssetValidationErrorCode =
  | "invalid_identifier"
  | "invalid_classification"
  | "invalid_retention"
  | "unsupported_media_type"
  | "empty_upload"
  | "upload_too_large"
  | "disallowed_executable_content"
  | "invalid_content_format"
  | "invalid_version";

export type AssetStateErrorCode =
  | "asset_deleted"
  | "version_not_quarantined"
  | "version_not_available"
  | "version_not_rewrappable"
  | "media_type_mismatch";

export interface AssetActorContext {
  readonly organizationId: string;
  readonly projectId: string;
  readonly actorUserId: string;
  readonly requestId: string;
}

export interface AssetRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId: string;
  readonly ownerId: string;
  readonly mediaType: SupportedMediaType;
  readonly classification: AssetClassification;
  readonly status: AssetStatus;
  readonly currentVersion: number;
  readonly retentionDays?: number;
  readonly createdAt: Date;
  readonly updatedAt: Date;
  readonly deletedAt?: Date;
}

export interface AssetVersionRecord {
  readonly organizationId: string;
  readonly projectId: string;
  readonly assetId: string;
  readonly version: number;
  readonly mediaType: SupportedMediaType;
  readonly sizeBytes: number;
  readonly checksumSha256: string;
  readonly status: AssetVersionStatus;
  readonly objectKey: string;
  readonly encryptionAlgorithm: "AES-256-GCM";
  readonly encryptionNonce: string;
  readonly encryptionTag: string;
  readonly wrappedDataKey: WrappedKey;
  readonly keyVersion: string;
  readonly scanEngine?: string;
  readonly scanVerdict?: MalwareScanVerdict;
  readonly scannedAt?: Date;
  readonly createdBy: string;
  readonly createdAt: Date;
  readonly deletedAt?: Date;
}

export interface AssetSummary {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId: string;
  readonly ownerId: string;
  readonly mediaType: SupportedMediaType;
  readonly classification: AssetClassification;
  readonly status: AssetStatus;
  readonly currentVersion: number;
  readonly retentionDays?: number;
  readonly createdAt: Date;
  readonly updatedAt: Date;
  readonly deletedAt?: Date;
}

export interface AssetVersionSummary {
  readonly assetId: string;
  readonly version: number;
  readonly mediaType: SupportedMediaType;
  readonly sizeBytes: number;
  readonly checksumSha256: string;
  readonly status: AssetVersionStatus;
  readonly keyVersion: string;
  readonly scanEngine?: string;
  readonly scanVerdict?: MalwareScanVerdict;
  readonly scannedAt?: Date;
  readonly createdBy: string;
  readonly createdAt: Date;
  readonly deletedAt?: Date;
}

export interface UploadAssetInput {
  readonly mediaType: string;
  readonly classification: string;
  readonly bytes: Uint8Array;
  readonly retentionDays?: number;
}

export interface UploadVersionInput {
  readonly assetId: string;
  readonly mediaType: string;
  readonly bytes: Uint8Array;
}

export interface UploadAssetResult {
  readonly asset: AssetSummary;
  readonly version: AssetVersionSummary;
}

export interface AssetVersionRef {
  readonly assetId: string;
  readonly version?: number;
}

export interface ScanVersionOutcome {
  readonly assetId: string;
  readonly version: number;
  readonly status: "available" | "rejected";
  readonly verdict: "clean" | "infected";
  readonly engine: string;
  readonly scannedAt: Date;
  readonly objectPurged?: boolean;
}

export interface ReadAssetResult {
  readonly asset: AssetSummary;
  readonly version: AssetVersionSummary;
  readonly bytes: Buffer;
}

export interface DeleteAssetResult {
  readonly assetId: string;
  readonly deletedAt: Date;
  readonly purgedObjectCount: number;
  readonly pendingPurgeCount: number;
  readonly alreadyDeleted: boolean;
}

export interface GetAssetResult {
  readonly asset: AssetSummary;
  readonly versions: readonly AssetVersionSummary[];
}

export class AssetValidationError extends Error {
  readonly code: AssetValidationErrorCode;

  constructor(code: AssetValidationErrorCode, message: string) {
    super(message);
    this.name = "AssetValidationError";
    this.code = code;
  }
}

export class AssetNotFoundError extends Error {
  constructor(message = "Asset not found") {
    super(message);
    this.name = "AssetNotFoundError";
  }
}

export class AssetStateError extends Error {
  readonly code: AssetStateErrorCode;

  constructor(code: AssetStateErrorCode, message: string) {
    super(message);
    this.name = "AssetStateError";
    this.code = code;
  }
}

export class AssetIntegrityError extends Error {
  constructor(message = "Asset integrity verification failed") {
    super(message);
    this.name = "AssetIntegrityError";
  }
}

export class MalwareScanError extends Error {
  constructor(message = "Malware scan failed; asset remains quarantined") {
    super(message);
    this.name = "MalwareScanError";
  }
}

export class ObjectStoreError extends Error {
  constructor(message = "Encrypted object store operation failed") {
    super(message);
    this.name = "ObjectStoreError";
  }
}

export const SAFE_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

export const OBJECT_KEY_PATTERN =
  /^orgs\/[A-Za-z0-9_-]{1,128}\/projects\/[A-Za-z0-9_-]{1,128}\/assets\/[A-Za-z0-9_-]{1,128}\/v[1-9]\d{0,9}\.enc$/;

const MAX_ASSET_VERSION = 9_999_999_999;

/** Validate an identifier used in tenant paths, object keys, or audit references. */
export function assertSafeIdentifier(value: string, fieldName: string): void {
  if (typeof value !== "string" || !SAFE_ID_PATTERN.test(value)) {
    throw new AssetValidationError("invalid_identifier", `Invalid ${fieldName} identifier`);
  }
}

/** Validate a positive integer asset version within object-key bounds. */
export function assertValidVersion(version: number): void {
  if (!Number.isSafeInteger(version) || version < 1 || version > MAX_ASSET_VERSION) {
    throw new AssetValidationError("invalid_version", "Asset version must be a positive integer");
  }
}

/** Build the canonical authenticated encryption context bound to an asset version. */
export function buildAssetEncryptionContext(
  organizationId: string,
  projectId: string,
  assetId: string,
  version: number,
): string {
  assertSafeIdentifier(organizationId, "organizationId");
  assertSafeIdentifier(projectId, "projectId");
  assertSafeIdentifier(assetId, "assetId");
  assertValidVersion(version);
  return `glasshouse:asset:v1:${organizationId}/${projectId}/${assetId}/${version}`;
}

/** Build the canonical tenant-scoped object storage key for an encrypted asset version. */
export function buildAssetObjectKey(
  organizationId: string,
  projectId: string,
  assetId: string,
  version: number,
): string {
  assertSafeIdentifier(organizationId, "organizationId");
  assertSafeIdentifier(projectId, "projectId");
  assertSafeIdentifier(assetId, "assetId");
  assertValidVersion(version);
  return `orgs/${organizationId}/projects/${projectId}/assets/${assetId}/v${version}.enc`;
}

/** Fail closed if an object key does not match the canonical vault path grammar. */
export function assertValidAssetObjectKey(objectKey: string): void {
  if (typeof objectKey !== "string" || !OBJECT_KEY_PATTERN.test(objectKey)) {
    throw new ObjectStoreError("Invalid asset object key");
  }
}

/** Project internal AssetRecord into a caller-safe summary. */
export function toAssetSummary(record: AssetRecord): AssetSummary {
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
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
    ...(record.deletedAt === undefined ? {} : { deletedAt: record.deletedAt }),
  };
}

/** Project internal AssetVersionRecord into a caller-safe summary without storage or key metadata. */
export function toAssetVersionSummary(record: AssetVersionRecord): AssetVersionSummary {
  return {
    assetId: record.assetId,
    version: record.version,
    mediaType: record.mediaType,
    sizeBytes: record.sizeBytes,
    checksumSha256: record.checksumSha256,
    status: record.status,
    keyVersion: record.keyVersion,
    ...(record.scanEngine === undefined ? {} : { scanEngine: record.scanEngine }),
    ...(record.scanVerdict === undefined ? {} : { scanVerdict: record.scanVerdict }),
    ...(record.scannedAt === undefined ? {} : { scannedAt: record.scannedAt }),
    createdBy: record.createdBy,
    createdAt: record.createdAt,
    ...(record.deletedAt === undefined ? {} : { deletedAt: record.deletedAt }),
  };
}

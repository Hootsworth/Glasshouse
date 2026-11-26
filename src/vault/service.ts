import { createHash, randomUUID } from "node:crypto";
import { createAuditEvent, type AuditInput, type AuditSink } from "../security/audit.ts";
import { requireCurrentProjectRole, type MembershipRepository } from "../security/authorization.ts";
import type { EnvelopeCrypto, KeyEncryptionProvider } from "../security/envelope-crypto.ts";
import { AuthorizationError, type Role } from "../security/types.ts";
import type { ObjectStore } from "./object-store.ts";
import type { AssetRepository } from "./repository.ts";
import { UnconfiguredMalwareScanner, type MalwareScanner, type MalwareScanResult } from "./scanner.ts";
import {
  assertSafeIdentifier,
  assertValidVersion,
  AssetIntegrityError,
  AssetNotFoundError,
  AssetStateError,
  AssetValidationError,
  buildAssetEncryptionContext,
  buildAssetObjectKey,
  MalwareScanError,
  toAssetSummary,
  toAssetVersionSummary,
  type AssetActorContext,
  type AssetRecord,
  type AssetSummary,
  type AssetVersionRecord,
  type AssetVersionRef,
  type AssetVersionSummary,
  type DeleteAssetResult,
  type GetAssetResult,
  type ReadAssetResult,
  type ScanVersionOutcome,
  type UploadAssetInput,
  type UploadAssetResult,
  type UploadVersionInput,
} from "./types.ts";
import { validateUpload, type UploadValidationConfig, type ValidatedUpload } from "./validation.ts";

export interface AssetVaultOptions {
  readonly memberships: MembershipRepository;
  readonly repository: AssetRepository;
  readonly objectStore: ObjectStore;
  readonly crypto: EnvelopeCrypto;
  readonly auditSink: AuditSink;
  readonly scanner?: MalwareScanner;
  readonly validation?: UploadValidationConfig;
  readonly now?: () => Date;
}

/**
 * Private Asset Vault application service.
 * Enforces live project membership, upload validation, quarantine-by-default malware scanning,
 * per-version AES-256-GCM envelope encryption, key rewrap, deletion, and content-free audit emission.
 */
export class AssetVaultService {
  private readonly memberships: MembershipRepository;
  private readonly repository: AssetRepository;
  private readonly objectStore: ObjectStore;
  private readonly crypto: EnvelopeCrypto;
  private readonly auditSink: AuditSink;
  private readonly scanner: MalwareScanner;
  private readonly validation: UploadValidationConfig | undefined;
  private readonly now: () => Date;

  constructor(options: AssetVaultOptions) {
    this.memberships = options.memberships;
    this.repository = options.repository;
    this.objectStore = options.objectStore;
    this.crypto = options.crypto;
    this.auditSink = options.auditSink;
    this.scanner = options.scanner ?? new UnconfiguredMalwareScanner();
    this.validation = options.validation;
    this.now = options.now ?? (() => new Date());
  }

  async uploadAsset(context: AssetActorContext, input: UploadAssetInput): Promise<UploadAssetResult> {
    await this.authorize(context, "developer", "asset.upload");
    const validated = await this.validateUploadWithAudit(context, "asset.upload", input);

    const assetId = randomUUID();
    const versionNumber = 1;
    const timestamp = this.now();
    const objectKey = buildAssetObjectKey(context.organizationId, context.projectId, assetId, versionNumber);
    const aadContext = buildAssetEncryptionContext(context.organizationId, context.projectId, assetId, versionNumber);

    const encrypted = await this.crypto.encrypt(input.bytes, aadContext);
    await this.objectStore.put(objectKey, Buffer.from(encrypted.ciphertext, "base64url"));

    const assetRecord: AssetRecord = {
      id: assetId,
      organizationId: context.organizationId,
      projectId: context.projectId,
      ownerId: context.actorUserId,
      mediaType: validated.mediaType,
      classification: validated.classification,
      status: "quarantined",
      currentVersion: versionNumber,
      ...(input.retentionDays === undefined ? {} : { retentionDays: input.retentionDays }),
      createdAt: timestamp,
      updatedAt: timestamp,
    };

    const versionRecord: AssetVersionRecord = {
      organizationId: context.organizationId,
      projectId: context.projectId,
      assetId,
      version: versionNumber,
      mediaType: validated.mediaType,
      sizeBytes: validated.byteLength,
      checksumSha256: validated.checksumSha256,
      status: "quarantined",
      objectKey,
      encryptionAlgorithm: encrypted.algorithm,
      encryptionNonce: encrypted.nonce,
      encryptionTag: encrypted.tag,
      wrappedDataKey: encrypted.wrappedDataKey,
      keyVersion: encrypted.wrappedDataKey.keyId,
      createdBy: context.actorUserId,
      createdAt: timestamp,
    };

    try {
      await this.repository.createAsset(context.actorUserId, assetRecord, versionRecord);
    } catch (error) {
      await this.objectStore.delete(objectKey).catch(() => undefined);
      throw error;
    }

    await this.emitAudit(context, "asset.upload", { policyDecision: "allow" });
    return {
      asset: toAssetSummary(assetRecord),
      version: toAssetVersionSummary(versionRecord),
    };
  }

  async uploadVersion(context: AssetActorContext, input: UploadVersionInput): Promise<UploadAssetResult> {
    await this.authorize(context, "developer", "asset.version.upload");
    await this.validateAssetIdWithAudit(context, "asset.version.upload", input.assetId);

    const asset = await this.repository.findAsset(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      input.assetId,
    );
    if (!asset) {
      throw new AssetNotFoundError();
    }
    if (asset.status === "deleted") {
      throw new AssetStateError("asset_deleted", "Cannot upload a version to a deleted asset");
    }

    const validated = await this.validateUploadWithAudit(context, "asset.version.upload", {
      mediaType: input.mediaType,
      classification: asset.classification,
      bytes: input.bytes,
    });

    if (validated.mediaType !== asset.mediaType) {
      throw new AssetStateError("media_type_mismatch", "Asset version media type must match the asset media type");
    }

    const nextVersion = asset.currentVersion + 1;
    assertValidVersion(nextVersion);

    const timestamp = this.now();
    const objectKey = buildAssetObjectKey(context.organizationId, context.projectId, asset.id, nextVersion);
    const aadContext = buildAssetEncryptionContext(context.organizationId, context.projectId, asset.id, nextVersion);

    const encrypted = await this.crypto.encrypt(input.bytes, aadContext);
    await this.objectStore.put(objectKey, Buffer.from(encrypted.ciphertext, "base64url"));

    const versionRecord: AssetVersionRecord = {
      organizationId: context.organizationId,
      projectId: context.projectId,
      assetId: asset.id,
      version: nextVersion,
      mediaType: validated.mediaType,
      sizeBytes: validated.byteLength,
      checksumSha256: validated.checksumSha256,
      status: "quarantined",
      objectKey,
      encryptionAlgorithm: encrypted.algorithm,
      encryptionNonce: encrypted.nonce,
      encryptionTag: encrypted.tag,
      wrappedDataKey: encrypted.wrappedDataKey,
      keyVersion: encrypted.wrappedDataKey.keyId,
      createdBy: context.actorUserId,
      createdAt: timestamp,
    };

    let added: boolean;
    try {
      added = await this.repository.addVersion(
        context.actorUserId,
        context.organizationId,
        context.projectId,
        asset.id,
        asset.currentVersion,
        versionRecord,
        timestamp,
      );
    } catch (error) {
      await this.objectStore.delete(objectKey).catch(() => undefined);
      throw error;
    }

    if (!added) {
      await this.objectStore.delete(objectKey).catch(() => undefined);
      const latest = await this.repository.findAsset(
        context.actorUserId,
        context.organizationId,
        context.projectId,
        asset.id,
      );
      if (!latest || latest.status === "deleted") {
        throw new AssetStateError("asset_deleted", "Cannot upload a version to a deleted asset");
      }
      throw new Error("Concurrent asset version conflict");
    }

    const updatedAsset: AssetRecord = {
      ...asset,
      status: asset.status === "available" ? "available" : "quarantined",
      currentVersion: nextVersion,
      updatedAt: timestamp,
    };

    await this.emitAudit(context, "asset.version.upload", { policyDecision: "allow" });
    return {
      asset: toAssetSummary(updatedAsset),
      version: toAssetVersionSummary(versionRecord),
    };
  }

  async scanVersion(context: AssetActorContext, ref: AssetVersionRef): Promise<ScanVersionOutcome> {
    await this.authorize(context, "developer", "asset.scan");
    await this.validateVersionRefWithAudit(context, "asset.scan", ref);

    const asset = await this.repository.findAsset(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      ref.assetId,
    );
    if (!asset) {
      throw new AssetNotFoundError();
    }
    if (asset.status === "deleted") {
      throw new AssetStateError("asset_deleted", "Cannot scan a deleted asset");
    }

    const targetVersion = ref.version ?? asset.currentVersion;
    const version = await this.repository.findVersion(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      asset.id,
      targetVersion,
    );
    if (!version) {
      throw new AssetNotFoundError("Asset version not found");
    }
    if (version.status !== "quarantined") {
      throw new AssetStateError("version_not_quarantined", "Only quarantined asset versions can be scanned");
    }

    const ciphertext = await this.objectStore.get(version.objectKey);
    if (!ciphertext) {
      throw new AssetIntegrityError("Encrypted asset payload is missing");
    }

    const plaintext = await this.decryptVersionPayload(version, ciphertext);
    let scanResult: MalwareScanResult | undefined;
    let scannerThrew = false;

    try {
      scanResult = await this.scanner.scan({
        organizationId: context.organizationId,
        projectId: context.projectId,
        assetId: asset.id,
        version: version.version,
        mediaType: version.mediaType,
        checksumSha256: version.checksumSha256,
        bytes: plaintext,
      });
    } catch {
      scannerThrew = true;
    } finally {
      plaintext.fill(0);
    }

    const scannedAt = this.now();
    const engine = scanResult && scanResult.engine.trim().length > 0 ? scanResult.engine.trim() : "unknown";

    if (
      scannerThrew ||
      !scanResult ||
      (scanResult.verdict !== "clean" && scanResult.verdict !== "infected")
    ) {
      await this.repository.recordScanOutcome(context.actorUserId, {
        organizationId: context.organizationId,
        projectId: context.projectId,
        assetId: asset.id,
        version: version.version,
        nextVersionStatus: "quarantined",
        scanEngine: engine,
        scanVerdict: "error",
        scannedAt,
      });
      await this.tryAudit(context, "asset.scan", {
        policyDecision: "deny",
        errorCategory: "malware_scan_failed",
      });
      throw new MalwareScanError();
    }

    if (scanResult.verdict === "infected") {
      const recorded = await this.repository.recordScanOutcome(context.actorUserId, {
        organizationId: context.organizationId,
        projectId: context.projectId,
        assetId: asset.id,
        version: version.version,
        nextVersionStatus: "rejected",
        scanEngine: engine,
        scanVerdict: "infected",
        scannedAt,
      });
      if (!recorded) {
        throw new AssetStateError("version_not_quarantined", "Asset version is no longer quarantined");
      }

      let objectPurged = false;
      try {
        objectPurged = await this.objectStore.delete(version.objectKey);
      } catch {
        objectPurged = false;
      }

      await this.emitAudit(context, "asset.scan", {
        policyDecision: "deny",
        errorCategory: "malware_detected",
      });
      return {
        assetId: asset.id,
        version: version.version,
        status: "rejected",
        verdict: "infected",
        engine,
        scannedAt,
        objectPurged,
      };
    }

    const recorded = await this.repository.recordScanOutcome(context.actorUserId, {
      organizationId: context.organizationId,
      projectId: context.projectId,
      assetId: asset.id,
      version: version.version,
      nextVersionStatus: "available",
      scanEngine: engine,
      scanVerdict: "clean",
      scannedAt,
    });
    if (!recorded) {
      throw new AssetStateError("version_not_quarantined", "Asset version is no longer quarantined");
    }

    await this.emitAudit(context, "asset.scan", { policyDecision: "allow" });
    return {
      assetId: asset.id,
      version: version.version,
      status: "available",
      verdict: "clean",
      engine,
      scannedAt,
    };
  }

  async readAssetVersion(context: AssetActorContext, ref: AssetVersionRef): Promise<ReadAssetResult> {
    await this.authorize(context, "viewer", "asset.read");
    await this.validateVersionRefWithAudit(context, "asset.read", ref);

    const asset = await this.repository.findAsset(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      ref.assetId,
    );
    if (!asset) {
      throw new AssetNotFoundError();
    }
    if (asset.status === "deleted") {
      throw new AssetStateError("asset_deleted", "Asset has been deleted");
    }

    const targetVersion = ref.version ?? asset.currentVersion;
    const version = await this.repository.findVersion(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      asset.id,
      targetVersion,
    );
    if (!version) {
      throw new AssetNotFoundError("Asset version not found");
    }
    if (version.status !== "available") {
      throw new AssetStateError("version_not_available", "Asset version is not available for reading");
    }

    const ciphertext = await this.objectStore.get(version.objectKey);
    if (!ciphertext) {
      throw new AssetIntegrityError("Encrypted asset payload is missing");
    }

    const plaintext = await this.decryptVersionPayload(version, ciphertext);
    try {
      await this.emitAudit(context, "asset.read", { policyDecision: "allow" });
    } catch (error) {
      plaintext.fill(0);
      throw error;
    }

    return {
      asset: toAssetSummary(asset),
      version: toAssetVersionSummary(version),
      bytes: plaintext,
    };
  }

  async getAsset(context: AssetActorContext, assetId: string): Promise<GetAssetResult> {
    await this.authorize(context, "viewer", "asset.metadata.read");
    await this.validateAssetIdWithAudit(context, "asset.metadata.read", assetId);

    const asset = await this.repository.findAsset(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      assetId,
    );
    if (!asset) {
      throw new AssetNotFoundError();
    }

    const versions = await this.repository.listVersions(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      asset.id,
    );

    await this.emitAudit(context, "asset.metadata.read", { policyDecision: "allow" });
    return {
      asset: toAssetSummary(asset),
      versions: versions.map(toAssetVersionSummary),
    };
  }

  async listAssets(context: AssetActorContext): Promise<readonly AssetSummary[]> {
    await this.authorize(context, "viewer", "asset.list");

    const assets = await this.repository.listAssets(
      context.actorUserId,
      context.organizationId,
      context.projectId,
    );

    await this.emitAudit(context, "asset.list", { policyDecision: "allow" });
    return assets.map(toAssetSummary);
  }

  async rewrapVersionKey(
    context: AssetActorContext,
    ref: AssetVersionRef,
    destinationKeyProvider: KeyEncryptionProvider,
  ): Promise<AssetVersionSummary> {
    await this.authorize(context, "administrator", "asset.key.rewrap");
    await this.validateVersionRefWithAudit(context, "asset.key.rewrap", ref);

    const asset = await this.repository.findAsset(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      ref.assetId,
    );
    if (!asset) {
      throw new AssetNotFoundError();
    }
    if (asset.status === "deleted") {
      throw new AssetStateError("asset_deleted", "Cannot rewrap keys for a deleted asset");
    }

    const targetVersion = ref.version ?? asset.currentVersion;
    const version = await this.repository.findVersion(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      asset.id,
      targetVersion,
    );
    if (!version) {
      throw new AssetNotFoundError("Asset version not found");
    }
    if (version.status !== "quarantined" && version.status !== "available") {
      throw new AssetStateError("version_not_rewrappable", "Asset version cannot be rewrapped in its current state");
    }

    const hasObject = await this.objectStore.has(version.objectKey);
    if (!hasObject) {
      throw new AssetIntegrityError("Encrypted asset payload is missing");
    }

    const aadContext = buildAssetEncryptionContext(
      context.organizationId,
      context.projectId,
      asset.id,
      version.version,
    );
    const rewrapped = await this.crypto.rewrap(
      {
        algorithm: version.encryptionAlgorithm,
        nonce: version.encryptionNonce,
        ciphertext: "",
        tag: version.encryptionTag,
        wrappedDataKey: version.wrappedDataKey,
      },
      aadContext,
      destinationKeyProvider,
    );

    const updatedAt = this.now();
    const newKeyVersion = rewrapped.wrappedDataKey.keyId;
    const updated = await this.repository.updateWrappedKey(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      asset.id,
      version.version,
      rewrapped.wrappedDataKey,
      newKeyVersion,
      updatedAt,
    );
    if (!updated) {
      throw new AssetStateError("version_not_rewrappable", "Asset version could not be updated");
    }

    await this.emitAudit(context, "asset.key.rewrap", { policyDecision: "allow" });
    return toAssetVersionSummary({
      ...version,
      wrappedDataKey: rewrapped.wrappedDataKey,
      keyVersion: newKeyVersion,
    });
  }

  async deleteAsset(context: AssetActorContext, assetId: string): Promise<DeleteAssetResult> {
    await this.authorize(context, "administrator", "asset.delete");
    await this.validateAssetIdWithAudit(context, "asset.delete", assetId);

    const asset = await this.repository.findAsset(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      assetId,
    );
    if (!asset) {
      throw new AssetNotFoundError();
    }

    if (asset.status === "deleted") {
      await this.emitAudit(context, "asset.delete", { policyDecision: "allow" });
      return {
        assetId: asset.id,
        deletedAt: asset.deletedAt ?? this.now(),
        purgedObjectCount: 0,
        pendingPurgeCount: 0,
        alreadyDeleted: true,
      };
    }

    const versions = await this.repository.listVersions(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      asset.id,
    );

    const deletedAt = this.now();
    const marked = await this.repository.markDeleted(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      asset.id,
      deletedAt,
    );
    if (!marked) {
      const latest = await this.repository.findAsset(
        context.actorUserId,
        context.organizationId,
        context.projectId,
        asset.id,
      );
      if (latest?.status === "deleted") {
        await this.emitAudit(context, "asset.delete", { policyDecision: "allow" });
        return {
          assetId: latest.id,
          deletedAt: latest.deletedAt ?? deletedAt,
          purgedObjectCount: 0,
          pendingPurgeCount: 0,
          alreadyDeleted: true,
        };
      }
      throw new AssetStateError("asset_deleted", "Asset deletion state conflict");
    }

    let purgedObjectCount = 0;
    let pendingPurgeCount = 0;
    for (const version of versions) {
      try {
        const removed = await this.objectStore.delete(version.objectKey);
        if (removed) {
          purgedObjectCount += 1;
        }
      } catch {
        pendingPurgeCount += 1;
      }
    }

    await this.emitAudit(context, "asset.delete", {
      policyDecision: "allow",
      ...(pendingPurgeCount > 0 ? { errorCategory: "object_purge_incomplete" } : {}),
    });

    return {
      assetId: asset.id,
      deletedAt,
      purgedObjectCount,
      pendingPurgeCount,
      alreadyDeleted: false,
    };
  }

  private async authorize(context: AssetActorContext, minimumRole: Role, action: string): Promise<void> {
    assertSafeIdentifier(context.organizationId, "organizationId");
    assertSafeIdentifier(context.projectId, "projectId");
    assertSafeIdentifier(context.actorUserId, "actorUserId");
    assertSafeIdentifier(context.requestId, "requestId");

    try {
      await requireCurrentProjectRole(
        this.memberships,
        context.actorUserId,
        context.organizationId,
        context.projectId,
        minimumRole,
      );
    } catch (error) {
      if (error instanceof AuthorizationError) {
        await this.tryAudit(context, action, {
          policyDecision: "deny",
          errorCategory: "authorization_denied",
        });
      }
      throw error;
    }
  }

  private async validateUploadWithAudit(
    context: AssetActorContext,
    action: string,
    input: UploadAssetInput,
  ): Promise<ValidatedUpload> {
    try {
      return validateUpload(input, this.validation);
    } catch (error) {
      if (error instanceof AssetValidationError) {
        await this.tryAudit(context, action, {
          policyDecision: "deny",
          errorCategory: error.code,
        });
      }
      throw error;
    }
  }

  private async validateAssetIdWithAudit(
    context: AssetActorContext,
    action: string,
    assetId: string,
  ): Promise<void> {
    try {
      assertSafeIdentifier(assetId, "assetId");
    } catch (error) {
      if (error instanceof AssetValidationError) {
        await this.tryAudit(context, action, {
          policyDecision: "deny",
          errorCategory: error.code,
        });
      }
      throw error;
    }
  }

  private async validateVersionRefWithAudit(
    context: AssetActorContext,
    action: string,
    ref: AssetVersionRef,
  ): Promise<void> {
    try {
      assertSafeIdentifier(ref.assetId, "assetId");
      if (ref.version !== undefined) {
        assertValidVersion(ref.version);
      }
    } catch (error) {
      if (error instanceof AssetValidationError) {
        await this.tryAudit(context, action, {
          policyDecision: "deny",
          errorCategory: error.code,
        });
      }
      throw error;
    }
  }

  private async decryptVersionPayload(version: AssetVersionRecord, ciphertext: Buffer): Promise<Buffer> {
    const aadContext = buildAssetEncryptionContext(
      version.organizationId,
      version.projectId,
      version.assetId,
      version.version,
    );

    let plaintext: Buffer;
    try {
      plaintext = await this.crypto.decrypt(
        {
          algorithm: version.encryptionAlgorithm,
          nonce: version.encryptionNonce,
          ciphertext: ciphertext.toString("base64url"),
          tag: version.encryptionTag,
          wrappedDataKey: version.wrappedDataKey,
        },
        aadContext,
      );
    } catch {
      throw new AssetIntegrityError("Failed to decrypt or authenticate asset payload");
    }

    const actualChecksum = createHash("sha256").update(plaintext).digest("hex");
    if (actualChecksum !== version.checksumSha256) {
      plaintext.fill(0);
      throw new AssetIntegrityError("Asset payload checksum mismatch");
    }
    return plaintext;
  }

  private async emitAudit(
    context: AssetActorContext,
    action: string,
    fields: Pick<AuditInput, "policyDecision" | "errorCategory">,
  ): Promise<void> {
    const event = createAuditEvent(
      {
        requestId: context.requestId,
        organizationId: context.organizationId,
        projectId: context.projectId,
        actorId: context.actorUserId,
        action,
        ...(fields.policyDecision === undefined ? {} : { policyDecision: fields.policyDecision }),
        ...(fields.errorCategory === undefined ? {} : { errorCategory: fields.errorCategory }),
      },
      this.now,
    );
    await this.auditSink.append(event);
  }

  private async tryAudit(
    context: AssetActorContext,
    action: string,
    fields: Pick<AuditInput, "policyDecision" | "errorCategory">,
  ): Promise<void> {
    try {
      await this.emitAudit(context, action, fields);
    } catch {
      // Preserve the primary security denial or validation error if audit logging fails.
    }
  }
}

import type { EnvelopeCrypto } from "../security/envelope-crypto.ts";
import {
  buildMappingEncryptionContext,
  DisclosureError,
  type PseudonymEntry,
  type TemporaryMappingRecord,
} from "./types.ts";

export interface TemporaryMappingRepository {
  put(actorUserId: string, record: TemporaryMappingRecord): Promise<void>;
  find(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
  ): Promise<TemporaryMappingRecord | undefined>;
  delete(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
  ): Promise<boolean>;
  purgeExpired(now: Date): Promise<number>;
}

/** Test/local in-memory temporary mapping repository; production must use PostgresTemporaryMappingRepository. */
export class InMemoryTemporaryMappingRepository implements TemporaryMappingRepository {
  private readonly records = new Map<string, TemporaryMappingRecord>();

  async put(_actorUserId: string, record: TemporaryMappingRecord): Promise<void> {
    this.records.set(mappingKey(record.organizationId, record.projectId, record.taskId), {
      ...record,
      createdAt: new Date(record.createdAt.getTime()),
      expiresAt: new Date(record.expiresAt.getTime()),
    });
  }

  async find(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
  ): Promise<TemporaryMappingRecord | undefined> {
    const found = this.records.get(mappingKey(organizationId, projectId, taskId));
    if (!found) return undefined;
    return {
      ...found,
      createdAt: new Date(found.createdAt.getTime()),
      expiresAt: new Date(found.expiresAt.getTime()),
    };
  }

  async delete(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
  ): Promise<boolean> {
    return this.records.delete(mappingKey(organizationId, projectId, taskId));
  }

  async purgeExpired(now: Date): Promise<number> {
    let purged = 0;
    for (const [key, record] of this.records.entries()) {
      if (record.expiresAt <= now) {
        this.records.delete(key);
        purged += 1;
      }
    }
    return purged;
  }
}

export const DEFAULT_MAPPING_TTL_MS = 15 * 60 * 1000;
export const MIN_MAPPING_TTL_MS = 10 * 1000;
export const MAX_MAPPING_TTL_MS = 60 * 60 * 1000;

export interface TemporaryMappingVaultOptions {
  readonly crypto: EnvelopeCrypto;
  readonly repository: TemporaryMappingRepository;
  readonly defaultTtlMs?: number;
  readonly now?: () => Date;
}

/**
 * Project-scoped encrypted vault for short-lived pseudonymization mappings.
 * Mappings are authenticated against organization, project, and task identity and expire fail-closed.
 */
export class TemporaryMappingVault {
  private readonly crypto: EnvelopeCrypto;
  private readonly repository: TemporaryMappingRepository;
  private readonly defaultTtlMs: number;
  private readonly now: () => Date;

  constructor(options: TemporaryMappingVaultOptions) {
    const defaultTtlMs = options.defaultTtlMs ?? DEFAULT_MAPPING_TTL_MS;
    if (!Number.isSafeInteger(defaultTtlMs) || defaultTtlMs < MIN_MAPPING_TTL_MS || defaultTtlMs > MAX_MAPPING_TTL_MS) {
      throw new DisclosureError("invalid_input", "Mapping defaultTtlMs is outside allowed bounds");
    }

    this.crypto = options.crypto;
    this.repository = options.repository;
    this.defaultTtlMs = defaultTtlMs;
    this.now = options.now ?? (() => new Date());
  }

  async storeMappings(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
    mappings: readonly PseudonymEntry[],
    ttlMs?: number,
  ): Promise<TemporaryMappingRecord> {
    const effectiveTtl = ttlMs ?? this.defaultTtlMs;
    if (!Number.isSafeInteger(effectiveTtl) || effectiveTtl < MIN_MAPPING_TTL_MS || effectiveTtl > MAX_MAPPING_TTL_MS) {
      throw new DisclosureError("invalid_input", "Mapping TTL must be between 10s and 1h");
    }

    const context = buildMappingEncryptionContext(organizationId, projectId, taskId);
    const plaintext = Buffer.from(JSON.stringify(mappings), "utf8");
    const encrypted = await (async () => {
      try {
        return await this.crypto.encrypt(plaintext, context);
      } finally {
        plaintext.fill(0);
      }
    })();

    const createdAt = this.now();
    const record: TemporaryMappingRecord = {
      taskId,
      organizationId,
      projectId,
      encryptionAlgorithm: encrypted.algorithm,
      encryptionNonce: encrypted.nonce,
      encryptionTag: encrypted.tag,
      wrappedDataKey: encrypted.wrappedDataKey,
      mappingCiphertext: encrypted.ciphertext,
      createdAt,
      expiresAt: new Date(createdAt.getTime() + effectiveTtl),
    };

    await this.repository.put(actorUserId, record);
    return record;
  }

  async loadMappings(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
  ): Promise<readonly PseudonymEntry[]> {
    const record = await this.repository.find(actorUserId, organizationId, projectId, taskId);
    if (!record) {
      throw new DisclosureError("mapping_expired", "Temporary mapping record is missing or expired");
    }
    if (record.expiresAt <= this.now()) {
      await this.repository.delete(actorUserId, organizationId, projectId, taskId).catch(() => undefined);
      throw new DisclosureError("mapping_expired", "Temporary mapping record has expired");
    }

    const context = buildMappingEncryptionContext(organizationId, projectId, taskId);
    let plaintext: Buffer;
    try {
      plaintext = await this.crypto.decrypt(
        {
          algorithm: record.encryptionAlgorithm,
          nonce: record.encryptionNonce,
          ciphertext: record.mappingCiphertext,
          tag: record.encryptionTag,
          wrappedDataKey: record.wrappedDataKey,
        },
        context,
      );
    } catch {
      throw new DisclosureError("mapping_integrity_failed", "Failed to decrypt temporary mappings");
    }

    try {
      const parsed = JSON.parse(plaintext.toString("utf8")) as unknown;
      if (!Array.isArray(parsed)) {
        throw new Error("invalid mapping format");
      }
      return parsed as PseudonymEntry[];
    } catch {
      throw new DisclosureError("mapping_integrity_failed", "Corrupt temporary mapping payload");
    } finally {
      plaintext.fill(0);
    }
  }

  deleteMappings(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
  ): Promise<boolean> {
    return this.repository.delete(actorUserId, organizationId, projectId, taskId);
  }

  purgeExpired(now = this.now()): Promise<number> {
    return this.repository.purgeExpired(now);
  }
}

function mappingKey(organizationId: string, projectId: string, taskId: string): string {
  return JSON.stringify([organizationId, projectId, taskId]);
}

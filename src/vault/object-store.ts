import { randomUUID } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { link, lstat, mkdir, open, unlink, writeFile } from "node:fs/promises";
import path from "node:path";
import { assertValidAssetObjectKey, ObjectStoreError } from "./types.ts";

export interface ObjectStore {
  put(objectKey: string, ciphertext: Uint8Array): Promise<void>;
  get(objectKey: string): Promise<Buffer | undefined>;
  has(objectKey: string): Promise<boolean>;
  delete(objectKey: string): Promise<boolean>;
}

/** Test/local in-memory encrypted object store. Not persistent across restarts. */
export class InMemoryObjectStore implements ObjectStore {
  private readonly objects = new Map<string, Buffer>();

  async put(objectKey: string, ciphertext: Uint8Array): Promise<void> {
    assertValidAssetObjectKey(objectKey);
    if (this.objects.has(objectKey)) {
      throw new ObjectStoreError("Object already exists");
    }
    this.objects.set(objectKey, Buffer.from(ciphertext));
  }

  async get(objectKey: string): Promise<Buffer | undefined> {
    assertValidAssetObjectKey(objectKey);
    const stored = this.objects.get(objectKey);
    return stored ? Buffer.from(stored) : undefined;
  }

  async has(objectKey: string): Promise<boolean> {
    assertValidAssetObjectKey(objectKey);
    return this.objects.has(objectKey);
  }

  async delete(objectKey: string): Promise<boolean> {
    assertValidAssetObjectKey(objectKey);
    return this.objects.delete(objectKey);
  }
}

/**
 * Isolated local-filesystem encrypted object store for local development and tests only.
 * Production deployments must use S3-compatible object storage with server-side encryption and IAM.
 */
export class LocalFilesystemObjectStore implements ObjectStore {
  private readonly rootDir: string;

  constructor(rootDir: string) {
    if (rootDir.trim().length === 0) {
      throw new ObjectStoreError("Object store root directory is required");
    }
    this.rootDir = path.resolve(rootDir);
  }

  async put(objectKey: string, ciphertext: Uint8Array): Promise<void> {
    const target = await this.resolveSafePath(objectKey);
    const parentDir = path.dirname(target);

    try {
      await mkdir(parentDir, { recursive: true, mode: 0o700 });
    } catch (error) {
      if (error instanceof ObjectStoreError) throw error;
      throw new ObjectStoreError("Failed to prepare object storage directory");
    }

    // Re-verify directory chain after creation before writing temporary/target files.
    await this.resolveSafePath(objectKey);

    const tempPath = `${target}.${randomUUID()}.tmp`;
    try {
      await writeFile(tempPath, ciphertext, { flag: "wx", mode: 0o600 });
      await link(tempPath, target);
    } catch (error) {
      if (isErrno(error, "EEXIST")) {
        throw new ObjectStoreError("Object already exists");
      }
      if (error instanceof ObjectStoreError) throw error;
      throw new ObjectStoreError("Failed to write encrypted object");
    } finally {
      await unlink(tempPath).catch(() => undefined);
    }
  }

  async get(objectKey: string): Promise<Buffer | undefined> {
    const target = await this.resolveSafePath(objectKey);
    try {
      const noFollow = fsConstants.O_NOFOLLOW ?? 0;
      const handle = await open(target, fsConstants.O_RDONLY | noFollow);
      try {
        const stats = await handle.stat();
        if (!stats.isFile()) {
          throw new ObjectStoreError("Invalid object storage entry");
        }
        return await handle.readFile();
      } finally {
        await handle.close();
      }
    } catch (error) {
      if (isErrno(error, "ENOENT")) return undefined;
      if (error instanceof ObjectStoreError) throw error;
      throw new ObjectStoreError("Failed to read encrypted object");
    }
  }

  async has(objectKey: string): Promise<boolean> {
    const target = await this.resolveSafePath(objectKey);
    try {
      const stats = await lstat(target);
      if (stats.isSymbolicLink() || !stats.isFile()) {
        throw new ObjectStoreError("Invalid object storage entry");
      }
      return true;
    } catch (error) {
      if (isErrno(error, "ENOENT")) return false;
      if (error instanceof ObjectStoreError) throw error;
      throw new ObjectStoreError("Failed to inspect encrypted object");
    }
  }

  async delete(objectKey: string): Promise<boolean> {
    const target = await this.resolveSafePath(objectKey);
    try {
      const stats = await lstat(target);
      if (stats.isSymbolicLink() || !stats.isFile()) {
        throw new ObjectStoreError("Invalid object storage entry");
      }
      await unlink(target);
      return true;
    } catch (error) {
      if (isErrno(error, "ENOENT")) return false;
      if (error instanceof ObjectStoreError) throw error;
      throw new ObjectStoreError("Failed to delete encrypted object");
    }
  }

  private async resolveSafePath(objectKey: string): Promise<string> {
    assertValidAssetObjectKey(objectKey);
    const target = path.resolve(this.rootDir, objectKey);
    const rootPrefix = this.rootDir.endsWith(path.sep) ? this.rootDir : `${this.rootDir}${path.sep}`;
    if (!target.startsWith(rootPrefix)) {
      throw new ObjectStoreError("Object key escapes storage root");
    }

    const segments = objectKey.split("/");
    let current = this.rootDir;

    if (await this.inspectComponent(current, true)) {
      for (let i = 0; i < segments.length; i += 1) {
        const segment = segments[i];
        if (segment === undefined) break;
        current = path.join(current, segment);
        const isLast = i === segments.length - 1;
        const exists = await this.inspectComponent(current, !isLast);
        if (!exists) break;
      }
    }

    return target;
  }

  private async inspectComponent(candidatePath: string, expectDirectory: boolean): Promise<boolean> {
    try {
      const stats = await lstat(candidatePath);
      if (stats.isSymbolicLink()) {
        throw new ObjectStoreError("Symbolic links are not permitted in object storage");
      }
      if (expectDirectory) {
        if (!stats.isDirectory()) {
          throw new ObjectStoreError("Invalid object storage directory");
        }
      } else if (!stats.isFile()) {
        throw new ObjectStoreError("Invalid object storage entry");
      }
      return true;
    } catch (error) {
      if (isErrno(error, "ENOENT")) return false;
      if (error instanceof ObjectStoreError) throw error;
      throw new ObjectStoreError("Failed to validate object storage path");
    }
  }
}

function isErrno(error: unknown, code: string): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { readonly code?: unknown }).code === code
  );
}

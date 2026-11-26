import assert from "node:assert/strict";
import { mkdtemp, rm, symlink } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { InMemoryAuditSink } from "../src/security/audit.ts";
import { InMemoryMembershipRepository } from "../src/security/authorization.ts";
import { EnvelopeCrypto, LocalAesKeyEncryptionProvider } from "../src/security/envelope-crypto.ts";
import type { QueryResult, SqlConnection, SqlPool } from "../src/security/postgres.ts";
import { AuthorizationError } from "../src/security/types.ts";
import { InMemoryObjectStore, LocalFilesystemObjectStore } from "../src/vault/object-store.ts";
import { parseWrappedKey, PostgresAssetRepository } from "../src/vault/postgres.ts";
import { InMemoryAssetRepository } from "../src/vault/repository.ts";
import type { MalwareScanner, MalwareScanInput, MalwareScanResult } from "../src/vault/scanner.ts";
import { AssetVaultService } from "../src/vault/service.ts";
import {
  AssetIntegrityError,
  AssetStateError,
  AssetValidationError,
  buildAssetObjectKey,
  MalwareScanError,
  ObjectStoreError,
  type AssetActorContext,
} from "../src/vault/types.ts";
import { validateUpload } from "../src/vault/validation.ts";

const ORG_ID = "org-1";
const PROJECT_ID = "project-1";
const DEV_USER = "user-dev";
const VIEWER_USER = "user-viewer";
const ADMIN_USER = "user-admin";

function makeContext(actorUserId: string, overrides: Partial<AssetActorContext> = {}): AssetActorContext {
  return {
    organizationId: overrides.organizationId ?? ORG_ID,
    projectId: overrides.projectId ?? PROJECT_ID,
    actorUserId,
    requestId: overrides.requestId ?? "req-1",
  };
}

function createVaultHarness(options?: {
  scanner?: MalwareScanner;
  keyProvider?: LocalAesKeyEncryptionProvider;
  objectStore?: InMemoryObjectStore;
  maxBytes?: number;
}) {
  const memberships = new InMemoryMembershipRepository();
  memberships.grant(DEV_USER, ORG_ID, PROJECT_ID, "developer");
  memberships.grant(VIEWER_USER, ORG_ID, PROJECT_ID, "viewer");
  memberships.grant(ADMIN_USER, ORG_ID, PROJECT_ID, "administrator");

  const keyProvider = options?.keyProvider ?? new LocalAesKeyEncryptionProvider(Buffer.alloc(32, 7), "key-v1");
  const crypto = new EnvelopeCrypto(keyProvider);
  const repository = new InMemoryAssetRepository();
  const objectStore = options?.objectStore ?? new InMemoryObjectStore();
  const auditSink = new InMemoryAuditSink();

  let tick = 0;
  const now = () => {
    tick += 1;
    return new Date(Date.UTC(2026, 10, 21, 0, 0, tick));
  };

  const service = new AssetVaultService({
    memberships,
    repository,
    objectStore,
    crypto,
    auditSink,
    ...(options?.scanner === undefined ? {} : { scanner: options.scanner }),
    ...(options?.maxBytes === undefined ? {} : { validation: { maxBytes: options.maxBytes } }),
    now,
  });

  return { memberships, keyProvider, crypto, repository, objectStore, auditSink, service };
}

test("upload validation accepts supported document formats and computes sha256", () => {
  const validPdf = Buffer.from("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n", "latin1");
  const cases = [
    { mediaType: "text/plain", bytes: Buffer.from("Draft dialogue line 1\tscene 2\n", "utf8") },
    { mediaType: "text/markdown", bytes: Buffer.from("# Scene 1\n\nINT. STUDIO - DAY\n", "utf8") },
    { mediaType: "text/csv", bytes: Buffer.from("scene,speaker\n1,Alice\n", "utf8") },
    { mediaType: "application/json", bytes: Buffer.from('{"scene":1,"tags":["draft"]}', "utf8") },
    { mediaType: "application/pdf", bytes: validPdf },
  ] as const;

  for (const item of cases) {
    const validated = validateUpload({
      mediaType: item.mediaType,
      classification: "confidential",
      bytes: item.bytes,
      retentionDays: 90,
    });
    assert.equal(validated.mediaType, item.mediaType);
    assert.equal(validated.byteLength, item.bytes.byteLength);
    assert.match(validated.checksumSha256, /^[0-9a-f]{64}$/);
  }
});

test("upload validation fails closed on disallowed types, executables, disguised markup, and malformed payloads", () => {
  assert.throws(
    () => validateUpload({ mediaType: "text/plain", classification: "internal", bytes: Buffer.alloc(0) }),
    (err: unknown) => err instanceof AssetValidationError && err.code === "empty_upload",
  );
  assert.throws(
    () =>
      validateUpload(
        { mediaType: "text/plain", classification: "internal", bytes: Buffer.from("123456") },
        { maxBytes: 5 },
      ),
    (err: unknown) => err instanceof AssetValidationError && err.code === "upload_too_large",
  );
  for (const badType of ["text/html", "image/svg+xml", "application/javascript", "application/octet-stream", "text/plain; charset=utf-8"]) {
    assert.throws(
      () => validateUpload({ mediaType: badType, classification: "internal", bytes: Buffer.from("ok") }),
      (err: unknown) => err instanceof AssetValidationError && err.code === "unsupported_media_type",
    );
  }
  assert.throws(
    () => validateUpload({ mediaType: "text/plain", classification: "top-secret", bytes: Buffer.from("ok") }),
    (err: unknown) => err instanceof AssetValidationError && err.code === "invalid_classification",
  );
  assert.throws(
    () => validateUpload({ mediaType: "text/plain", classification: "internal", bytes: Buffer.from("ok"), retentionDays: 0 }),
    (err: unknown) => err instanceof AssetValidationError && err.code === "invalid_retention",
  );

  // Executables and archives disguised as text/plain
  const executables = [
    Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01]), // ELF
    Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 0x07, 0x00]), // Mach-O 64 LE
    Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00]), // Windows MZ/PE
    Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]), // ZIP
    Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0x00]), // GZIP
    Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01]), // WASM
    Buffer.from("#!/bin/sh\necho pwn\n", "utf8"), // Shebang
  ];
  for (const payload of executables) {
    assert.throws(
      () => validateUpload({ mediaType: "text/plain", classification: "internal", bytes: payload }),
      (err: unknown) => err instanceof AssetValidationError && err.code === "disallowed_executable_content",
    );
  }

  // Disguised HTML/SVG/PDF/XML as text/plain
  for (const disguised of [
    "<!DOCTYPE html><html></html>",
    "<svg onload=alert(1)>",
    "\uFEFF<script>alert(1)</script>",
    "%PDF-1.7\n%%EOF",
    "<?xml version='1.0'?>",
  ]) {
    assert.throws(
      () => validateUpload({ mediaType: "text/plain", classification: "internal", bytes: Buffer.from(disguised, "utf8") }),
      (err: unknown) => err instanceof AssetValidationError && err.code === "invalid_content_format",
    );
  }

  // Invalid UTF-8 & control chars
  assert.throws(
    () => validateUpload({ mediaType: "text/plain", classification: "internal", bytes: Buffer.from([0xff, 0xfe, 0xfd]) }),
    (err: unknown) => err instanceof AssetValidationError && err.code === "invalid_content_format",
  );
  assert.throws(
    () => validateUpload({ mediaType: "text/plain", classification: "internal", bytes: Buffer.from("hi\x00there", "utf8") }),
    (err: unknown) => err instanceof AssetValidationError && err.code === "invalid_content_format",
  );

  // Malformed JSON and deeply nested JSON bomb
  assert.throws(
    () => validateUpload({ mediaType: "application/json", classification: "internal", bytes: Buffer.from("{bad", "utf8") }),
    (err: unknown) => err instanceof AssetValidationError && err.code === "invalid_content_format",
  );
  const deepJson = `${"[".repeat(65)}1${"]".repeat(65)}`;
  assert.throws(
    () => validateUpload({ mediaType: "application/json", classification: "internal", bytes: Buffer.from(deepJson, "utf8") }),
    (err: unknown) => err instanceof AssetValidationError && err.code === "invalid_content_format",
  );

  // Malformed PDFs
  assert.throws(
    () => validateUpload({ mediaType: "application/pdf", classification: "internal", bytes: Buffer.from("not a pdf %%EOF") }),
    (err: unknown) => err instanceof AssetValidationError && err.code === "invalid_content_format",
  );
  assert.throws(
    () => validateUpload({ mediaType: "application/pdf", classification: "internal", bytes: Buffer.from("%PDF-1.7\nno trailer") }),
    (err: unknown) => err instanceof AssetValidationError && err.code === "invalid_content_format",
  );
});

test("quarantine and malware scanner fail closed until an explicit clean scan verdict", async () => {
  const defaultVault = createVaultHarness();
  const uploaded = await defaultVault.service.uploadAsset(makeContext(DEV_USER), {
    mediaType: "text/plain",
    classification: "restricted",
    bytes: Buffer.from("CONFIDENTIAL SCRIPT LINE", "utf8"),
  });
  assert.equal(uploaded.asset.status, "quarantined");
  assert.equal(uploaded.version.status, "quarantined");

  await assert.rejects(
    defaultVault.service.readAssetVersion(makeContext(VIEWER_USER), { assetId: uploaded.asset.id }),
    (err: unknown) => err instanceof AssetStateError && err.code === "version_not_available",
  );
  await assert.rejects(
    defaultVault.service.scanVersion(makeContext(DEV_USER), { assetId: uploaded.asset.id }),
    MalwareScanError,
  );
  await assert.rejects(
    defaultVault.service.readAssetVersion(makeContext(VIEWER_USER), { assetId: uploaded.asset.id }),
    (err: unknown) => err instanceof AssetStateError && err.code === "version_not_available",
  );

  // Scanner throwing keeps asset quarantined and scrubs buffer passed to scanner
  let scannedBufferRef: Uint8Array | undefined;
  const throwingScanner: MalwareScanner = {
    async scan(input: MalwareScanInput): Promise<MalwareScanResult> {
      scannedBufferRef = input.bytes;
      throw new Error("scanner crashed");
    },
  };
  const crashVault = createVaultHarness({ scanner: throwingScanner });
  const crashAsset = await crashVault.service.uploadAsset(makeContext(DEV_USER), {
    mediaType: "text/plain",
    classification: "internal",
    bytes: Buffer.from("secret payload", "utf8"),
  });
  await assert.rejects(
    crashVault.service.scanVersion(makeContext(DEV_USER), { assetId: crashAsset.asset.id }),
    MalwareScanError,
  );
  assert.ok(scannedBufferRef);
  assert.equal(scannedBufferRef.every((b) => b === 0), true);
  const crashMeta = await crashVault.service.getAsset(makeContext(VIEWER_USER), crashAsset.asset.id);
  assert.equal(crashMeta.asset.status, "quarantined");

  // Infected verdict rejects asset and purges object from storage
  const infectedVault = createVaultHarness({
    scanner: {
      async scan() {
        return { verdict: "infected", engine: "stub-av" };
      },
    },
  });
  const infectedAsset = await infectedVault.service.uploadAsset(makeContext(DEV_USER), {
    mediaType: "text/plain",
    classification: "internal",
    bytes: Buffer.from("EICAR-like test string", "utf8"),
  });
  const objectKey = buildAssetObjectKey(ORG_ID, PROJECT_ID, infectedAsset.asset.id, 1);
  assert.equal(await infectedVault.objectStore.has(objectKey), true);
  const infectedOutcome = await infectedVault.service.scanVersion(makeContext(DEV_USER), {
    assetId: infectedAsset.asset.id,
  });
  assert.equal(infectedOutcome.status, "rejected");
  assert.equal(infectedOutcome.verdict, "infected");
  assert.equal(infectedOutcome.objectPurged, true);
  assert.equal(await infectedVault.objectStore.has(objectKey), false);
  await assert.rejects(
    infectedVault.service.readAssetVersion(makeContext(VIEWER_USER), { assetId: infectedAsset.asset.id }),
    (err: unknown) => err instanceof AssetStateError && err.code === "version_not_available",
  );

  // Clean verdict transitions to available and supports verified read
  const cleanVault = createVaultHarness({
    scanner: {
      async scan(input) {
        scannedBufferRef = input.bytes;
        return { verdict: "clean", engine: "stub-av" };
      },
    },
  });
  const secretBytes = Buffer.from("CONFIDENTIAL SCRIPT CONTENT", "utf8");
  const cleanAsset = await cleanVault.service.uploadAsset(makeContext(DEV_USER), {
    mediaType: "text/plain",
    classification: "confidential",
    bytes: secretBytes,
  });
  const cleanOutcome = await cleanVault.service.scanVersion(makeContext(DEV_USER), {
    assetId: cleanAsset.asset.id,
  });
  assert.equal(cleanOutcome.status, "available");
  assert.equal(scannedBufferRef?.every((b) => b === 0), true);

  const readBack = await cleanVault.service.readAssetVersion(makeContext(VIEWER_USER), {
    assetId: cleanAsset.asset.id,
  });
  assert.deepEqual(readBack.bytes, secretBytes);
});

test("tenant isolation, role boundaries, and live membership revocation are enforced", async () => {
  const { memberships, service } = createVaultHarness({
    scanner: { async scan() { return { verdict: "clean", engine: "stub-av" }; } },
  });

  // Viewer cannot upload
  await assert.rejects(
    service.uploadAsset(makeContext(VIEWER_USER), {
      mediaType: "text/plain",
      classification: "internal",
      bytes: Buffer.from("hello", "utf8"),
    }),
    AuthorizationError,
  );

  const uploaded = await service.uploadAsset(makeContext(DEV_USER), {
    mediaType: "text/plain",
    classification: "internal",
    bytes: Buffer.from("authorized payload", "utf8"),
  });
  await service.scanVersion(makeContext(DEV_USER), { assetId: uploaded.asset.id });

  // Developer cannot rewrap or delete
  await assert.rejects(
    service.rewrapVersionKey(
      makeContext(DEV_USER),
      { assetId: uploaded.asset.id },
      new LocalAesKeyEncryptionProvider(Buffer.alloc(32, 9), "key-v2"),
    ),
    AuthorizationError,
  );
  await assert.rejects(service.deleteAsset(makeContext(DEV_USER), uploaded.asset.id), AuthorizationError);

  // Cross-org and cross-project denied even if user exists elsewhere
  memberships.grant(VIEWER_USER, "org-2", PROJECT_ID, "owner");
  await assert.rejects(
    service.readAssetVersion(makeContext(VIEWER_USER, { organizationId: "org-2" }), {
      assetId: uploaded.asset.id,
    }),
    // Note: in org-2, viewer is owner of project-1, so asset in org-1 must NOT be visible
    (err: unknown) => err instanceof Error && err.name === "AssetNotFoundError",
  );
  await assert.rejects(
    service.readAssetVersion(makeContext(VIEWER_USER, { projectId: "project-2" }), {
      assetId: uploaded.asset.id,
    }),
    AuthorizationError,
  );

  // Viewer reads successfully before revocation, then fails immediately after live revocation
  await service.readAssetVersion(makeContext(VIEWER_USER), { assetId: uploaded.asset.id });
  assert.equal(await memberships.revokeSelf(VIEWER_USER, ORG_ID, PROJECT_ID, new Date()), true);
  await assert.rejects(
    service.readAssetVersion(makeContext(VIEWER_USER), { assetId: uploaded.asset.id }),
    AuthorizationError,
  );
});

test("envelope encryption hides plaintext, rejects tampering, excludes secrets from summaries, and rewraps keys", async () => {
  const harness = createVaultHarness({
    scanner: { async scan() { return { verdict: "clean", engine: "stub-av" }; } },
  });
  const plaintext = Buffer.from("TOP SECRET SCREENPLAY SCENE", "utf8");
  const created = await harness.service.uploadAsset(makeContext(DEV_USER), {
    mediaType: "text/plain",
    classification: "restricted",
    bytes: plaintext,
  });
  await harness.service.scanVersion(makeContext(DEV_USER), { assetId: created.asset.id });

  // Summaries omit internal storage and crypto metadata
  for (const secretField of ["objectKey", "wrappedDataKey", "encryptionNonce", "encryptionTag", "encryptionAlgorithm"]) {
    assert.equal(secretField in created.version, false);
  }
  const listed = await harness.service.listAssets(makeContext(VIEWER_USER));
  assert.equal(listed.length, 1);
  assert.equal(listed[0]?.id, created.asset.id);
  const fetched = await harness.service.getAsset(makeContext(VIEWER_USER), created.asset.id);
  assert.equal(fetched.versions.length, 1);
  for (const secretField of ["objectKey", "wrappedDataKey", "encryptionNonce", "encryptionTag", "encryptionAlgorithm"]) {
    assert.equal(secretField in (fetched.versions[0] ?? {}), false);
  }

  const objectKey = buildAssetObjectKey(ORG_ID, PROJECT_ID, created.asset.id, 1);
  const storedCiphertext = await harness.objectStore.get(objectKey);
  assert.ok(storedCiphertext);
  assert.equal(storedCiphertext.includes(plaintext), false);

  // Rotate KEK v1 -> v2 and rewrap without modifying stored ciphertext bytes
  harness.keyProvider.rotate(Buffer.alloc(32, 8), "key-v2");
  const rewrappedSummary = await harness.service.rewrapVersionKey(
    makeContext(ADMIN_USER),
    { assetId: created.asset.id, version: 1 },
    harness.keyProvider,
  );
  assert.equal(rewrappedSummary.keyVersion, "key-v2");
  assert.deepEqual(await harness.objectStore.get(objectKey), storedCiphertext);

  // Retiring old KEK leaves rewrapped version decryptable
  harness.keyProvider.retire("key-v1");
  const readAfterRetire = await harness.service.readAssetVersion(makeContext(VIEWER_USER), {
    assetId: created.asset.id,
  });
  assert.deepEqual(readAfterRetire.bytes, plaintext);

  // Tampering ciphertext in object store fails closed
  const tampered = Buffer.from(storedCiphertext);
  tampered[0] = (tampered[0] ?? 0) ^ 0xff;
  await harness.objectStore.delete(objectKey);
  await harness.objectStore.put(objectKey, tampered);
  await assert.rejects(
    harness.service.readAssetVersion(makeContext(VIEWER_USER), { assetId: created.asset.id }),
    AssetIntegrityError,
  );
});

test("versioning isolates quarantined updates and deletion tombstones and purges objects", async () => {
  const harness = createVaultHarness({
    scanner: { async scan() { return { verdict: "clean", engine: "stub-av" }; } },
  });

  const v1 = await harness.service.uploadAsset(makeContext(DEV_USER), {
    mediaType: "text/plain",
    classification: "confidential",
    bytes: Buffer.from("version 1 text", "utf8"),
  });
  await harness.service.scanVersion(makeContext(DEV_USER), { assetId: v1.asset.id, version: 1 });

  // Media-type mismatch rejected on version upload
  await assert.rejects(
    harness.service.uploadVersion(makeContext(DEV_USER), {
      assetId: v1.asset.id,
      mediaType: "application/json",
      bytes: Buffer.from('{"a":1}', "utf8"),
    }),
    (err: unknown) => err instanceof AssetStateError && err.code === "media_type_mismatch",
  );

  // Upload v2: stays quarantined while v1 remains readable explicitly
  const v2 = await harness.service.uploadVersion(makeContext(DEV_USER), {
    assetId: v1.asset.id,
    mediaType: "text/plain",
    bytes: Buffer.from("version 2 text", "utf8"),
  });
  assert.equal(v2.version.version, 2);
  assert.equal(v2.version.status, "quarantined");

  // Default read (latest v2) fails closed while v2 is quarantined; explicit v1 read works
  await assert.rejects(
    harness.service.readAssetVersion(makeContext(VIEWER_USER), { assetId: v1.asset.id }),
    (err: unknown) => err instanceof AssetStateError && err.code === "version_not_available",
  );
  const v1Read = await harness.service.readAssetVersion(makeContext(VIEWER_USER), {
    assetId: v1.asset.id,
    version: 1,
  });
  assert.equal(v1Read.bytes.toString("utf8"), "version 1 text");

  // Delete asset: tombstones metadata, purges all version objects, blocks future operations, and is idempotent
  const deleted = await harness.service.deleteAsset(makeContext(ADMIN_USER), v1.asset.id);
  assert.equal(deleted.purgedObjectCount, 2);
  assert.equal(deleted.pendingPurgeCount, 0);
  assert.equal(deleted.alreadyDeleted, false);
  assert.equal(await harness.objectStore.has(buildAssetObjectKey(ORG_ID, PROJECT_ID, v1.asset.id, 1)), false);
  assert.equal(await harness.objectStore.has(buildAssetObjectKey(ORG_ID, PROJECT_ID, v1.asset.id, 2)), false);

  await assert.rejects(
    harness.service.readAssetVersion(makeContext(VIEWER_USER), { assetId: v1.asset.id, version: 1 }),
    (err: unknown) => err instanceof AssetStateError && err.code === "asset_deleted",
  );
  await assert.rejects(
    harness.service.uploadVersion(makeContext(DEV_USER), {
      assetId: v1.asset.id,
      mediaType: "text/plain",
      bytes: Buffer.from("v3", "utf8"),
    }),
    (err: unknown) => err instanceof AssetStateError && err.code === "asset_deleted",
  );
  await assert.rejects(
    harness.service.scanVersion(makeContext(DEV_USER), { assetId: v1.asset.id, version: 2 }),
    (err: unknown) => err instanceof AssetStateError && err.code === "asset_deleted",
  );
  await assert.rejects(
    harness.service.rewrapVersionKey(makeContext(ADMIN_USER), { assetId: v1.asset.id, version: 1 }, harness.keyProvider),
    (err: unknown) => err instanceof AssetStateError && err.code === "asset_deleted",
  );

  const deletedAgain = await harness.service.deleteAsset(makeContext(ADMIN_USER), v1.asset.id);
  assert.equal(deletedAgain.alreadyDeleted, true);
  assert.equal(deletedAgain.purgedObjectCount, 0);
});

test("deleteAsset reports partial object purge failure while still tombstoning access", async () => {
  class FlakyDeleteStore extends InMemoryObjectStore {
    override async delete(objectKey: string): Promise<boolean> {
      if (objectKey.endsWith("/v1.enc")) {
        throw new ObjectStoreError("transient storage failure");
      }
      return super.delete(objectKey);
    }
  }

  const objectStore = new FlakyDeleteStore();
  const harness = createVaultHarness({
    objectStore,
    scanner: { async scan() { return { verdict: "clean", engine: "stub-av" }; } },
  });

  const created = await harness.service.uploadAsset(makeContext(DEV_USER), {
    mediaType: "text/plain",
    classification: "internal",
    bytes: Buffer.from("v1", "utf8"),
  });
  await harness.service.uploadVersion(makeContext(DEV_USER), {
    assetId: created.asset.id,
    mediaType: "text/plain",
    bytes: Buffer.from("v2", "utf8"),
  });

  const deleted = await harness.service.deleteAsset(makeContext(ADMIN_USER), created.asset.id);
  assert.equal(deleted.purgedObjectCount, 1);
  assert.equal(deleted.pendingPurgeCount, 1);
  assert.equal(harness.auditSink.events.at(-1)?.errorCategory, "object_purge_incomplete");
  await assert.rejects(
    harness.service.readAssetVersion(makeContext(VIEWER_USER), { assetId: created.asset.id, version: 1 }),
    (err: unknown) => err instanceof AssetStateError && err.code === "asset_deleted",
  );
});

test("LocalFilesystemObjectStore isolates paths, rejects symlinks and overwrites, and sanitizes errors", async () => {
  const tempRoot = await mkdtemp(path.join(os.tmpdir(), "glasshouse-vault-test-"));
  try {
    const store = new LocalFilesystemObjectStore(tempRoot);
    const key = buildAssetObjectKey(ORG_ID, PROJECT_ID, "asset-1", 1);
    const payload = Buffer.from("encrypted-ciphertext-bytes", "utf8");

    await store.put(key, payload);
    assert.equal(await store.has(key), true);
    assert.deepEqual(await store.get(key), payload);

    // Immutable key cannot be overwritten
    await assert.rejects(store.put(key, payload), ObjectStoreError);

    // Path traversal / invalid key rejected
    for (const invalidKey of [
      "../escape.enc",
      "orgs/org-1/projects/project-1/assets/../other/v1.enc",
      "orgs/org-1/projects/project-1/assets/asset-1/v0.enc",
      "/etc/passwd",
    ]) {
      await assert.rejects(store.get(invalidKey), ObjectStoreError);
      await assert.rejects(store.put(invalidKey, payload), ObjectStoreError);
    }

    // Symlink inside store root is rejected with sanitized error
    const outsideTarget = path.join(tempRoot, "outside-secret.txt");
    const linkPath = path.join(tempRoot, "orgs", "symlink-org");
    await symlink(tempRoot, linkPath);
    const symlinkKey = buildAssetObjectKey("symlink-org", PROJECT_ID, "asset-1", 1);
    await assert.rejects(store.get(symlinkKey), (err: unknown) => {
      assert.ok(err instanceof ObjectStoreError);
      assert.match(err.message, /Symbolic links/);
      assert.equal(err.message.includes(tempRoot), false);
      assert.equal(err.message.includes(outsideTarget), false);
      assert.equal(err.message.includes(linkPath), false);
      return true;
    });
    await assert.rejects(store.put(symlinkKey, payload), ObjectStoreError);
    await assert.rejects(store.has(symlinkKey), ObjectStoreError);
    await assert.rejects(store.delete(symlinkKey), ObjectStoreError);

    assert.equal(await store.delete(key), true);
    assert.equal(await store.delete(key), false);
    assert.equal(await store.get(key), undefined);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("audit events emitted by AssetVaultService contain only allowlisted metadata without secrets or content", async () => {
  const harness = createVaultHarness({
    scanner: { async scan() { return { verdict: "clean", engine: "stub-av" }; } },
  });
  const sensitiveText = "UNIQUE_PLAINTEXT_NEEDLE_987654321";

  const created = await harness.service.uploadAsset(makeContext(DEV_USER), {
    mediaType: "text/plain",
    classification: "restricted",
    bytes: Buffer.from(sensitiveText, "utf8"),
  });
  await harness.service.scanVersion(makeContext(DEV_USER), { assetId: created.asset.id });
  await harness.service.readAssetVersion(makeContext(VIEWER_USER), { assetId: created.asset.id });
  await assert.rejects(
    harness.service.deleteAsset(makeContext(VIEWER_USER), created.asset.id),
    AuthorizationError,
  );
  await assert.rejects(
    harness.service.uploadAsset(makeContext(DEV_USER), {
      mediaType: "text/html",
      classification: "restricted",
      bytes: Buffer.from("<html>bad</html>", "utf8"),
    }),
    AssetValidationError,
  );
  await harness.service.deleteAsset(makeContext(ADMIN_USER), created.asset.id);

  const allowedKeys = new Set([
    "requestId",
    "organizationId",
    "projectId",
    "actorId",
    "action",
    "policyDecision",
    "errorCategory",
    "occurredAt",
  ]);
  const serialized = JSON.stringify(harness.auditSink.events);
  assert.equal(serialized.includes(sensitiveText), false);
  assert.equal(serialized.includes("v1.enc"), false);
  assert.equal(serialized.includes("local-aes-gcm"), false);
  for (const event of harness.auditSink.events) {
    for (const key of Object.keys(event)) {
      assert.equal(allowedKeys.has(key), true, `Unexpected audit key: ${key}`);
    }
  }
});

test("PostgresAssetRepository scopes every mutation to tenant transactions and rolls back on failure", async () => {
  const queries: Array<{ sql: string; values?: readonly unknown[] }> = [];
  let failOnInsert = false;

  class MockConnection implements SqlConnection {
    async query<Row = Record<string, unknown>>(sql: string, values?: readonly unknown[]): Promise<QueryResult<Row>> {
      queries.push(values === undefined ? { sql } : { sql, values });
      if (failOnInsert && sql.startsWith("INSERT INTO asset_versions")) {
        throw new Error("insert failed");
      }
      if (sql.startsWith("UPDATE assets") || sql.startsWith("UPDATE asset_versions")) {
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }
    release(): void {}
  }

  const pool: SqlPool = { async connect() { return new MockConnection(); } };
  const repo = new PostgresAssetRepository(pool);
  const now = new Date("2026-11-21T00:00:00.000Z");

  const asset = {
    id: "asset-1",
    organizationId: ORG_ID,
    projectId: PROJECT_ID,
    ownerId: DEV_USER,
    mediaType: "text/plain" as const,
    classification: "confidential" as const,
    status: "quarantined" as const,
    currentVersion: 1,
    createdAt: now,
    updatedAt: now,
  };
  const version = {
    organizationId: ORG_ID,
    projectId: PROJECT_ID,
    assetId: "asset-1",
    version: 1,
    mediaType: "text/plain" as const,
    sizeBytes: 12,
    checksumSha256: "a".repeat(64),
    status: "quarantined" as const,
    objectKey: buildAssetObjectKey(ORG_ID, PROJECT_ID, "asset-1", 1),
    encryptionAlgorithm: "AES-256-GCM" as const,
    encryptionNonce: "bm9uY2U",
    encryptionTag: "dGFn",
    wrappedDataKey: {
      provider: "local-aes-gcm" as const,
      keyId: "key-v1",
      nonce: "bm9uY2U",
      ciphertext: "Y2lwaGVy",
      tag: "dGFn",
    },
    keyVersion: "key-v1",
    createdBy: DEV_USER,
    createdAt: now,
  };

  await repo.createAsset(DEV_USER, asset, version);
  assert.equal(queries[0]?.sql, "BEGIN");
  assert.deepEqual(queries[1]?.values, [ORG_ID]);
  assert.deepEqual(queries[2]?.values, [DEV_USER]);
  assert.match(queries[3]?.sql ?? "", /^INSERT INTO assets/);
  assert.match(queries[4]?.sql ?? "", /^INSERT INTO asset_versions/);
  assert.equal(queries[5]?.sql, "COMMIT");

  queries.length = 0;
  failOnInsert = true;
  await assert.rejects(repo.createAsset(DEV_USER, asset, version), /insert failed/);
  assert.equal(queries.at(-1)?.sql, "ROLLBACK");
  failOnInsert = false;

  queries.length = 0;
  assert.equal(
    await repo.addVersion(DEV_USER, ORG_ID, PROJECT_ID, "asset-1", 1, { ...version, version: 2 }, now),
    true,
  );
  assert.equal(
    await repo.recordScanOutcome(DEV_USER, {
      organizationId: ORG_ID,
      projectId: PROJECT_ID,
      assetId: "asset-1",
      version: 2,
      nextVersionStatus: "available",
      scanEngine: "stub-av",
      scanVerdict: "clean",
      scannedAt: now,
    }),
    true,
  );
  assert.equal(
    await repo.updateWrappedKey(ADMIN_USER, ORG_ID, PROJECT_ID, "asset-1", 2, version.wrappedDataKey, "key-v2", now),
    true,
  );
  assert.equal(await repo.markDeleted(ADMIN_USER, ORG_ID, PROJECT_ID, "asset-1", now), true);

  assert.deepEqual(parseWrappedKey(JSON.stringify(version.wrappedDataKey)), version.wrappedDataKey);
  assert.throws(() => parseWrappedKey("{invalid"), AssetIntegrityError);
  assert.throws(() => parseWrappedKey({ provider: "unknown" }), AssetIntegrityError);

  const readPool: SqlPool = {
    async connect() {
      return {
        async query<Row = Record<string, unknown>>(sql: string): Promise<QueryResult<Row>> {
          if (sql.includes("FROM assets")) {
            return {
              rows: [
                {
                  id: "asset-1",
                  organization_id: ORG_ID,
                  project_id: PROJECT_ID,
                  owner_id: DEV_USER,
                  media_type: "text/plain",
                  classification: "confidential",
                  status: "available",
                  current_version: 1,
                  retention_days: 30,
                  created_at: now,
                  updated_at: now,
                  deleted_at: null,
                } as unknown as Row,
              ],
              rowCount: 1,
            };
          }
          if (sql.includes("FROM asset_versions")) {
            return {
              rows: [
                {
                  organization_id: ORG_ID,
                  project_id: PROJECT_ID,
                  asset_id: "asset-1",
                  version: 1,
                  media_type: "text/plain",
                  size_bytes: 12,
                  checksum_sha256: "a".repeat(64),
                  status: "available",
                  object_key: version.objectKey,
                  encryption_algorithm: "AES-256-GCM",
                  encryption_nonce: "bm9uY2U",
                  encryption_tag: "dGFn",
                  wrapped_data_key: version.wrappedDataKey,
                  key_version: "key-v1",
                  scan_engine: "stub-av",
                  scan_verdict: "clean",
                  scanned_at: now,
                  created_by: DEV_USER,
                  created_at: now,
                  deleted_at: null,
                } as unknown as Row,
              ],
              rowCount: 1,
            };
          }
          return { rows: [], rowCount: 0 };
        },
        release() {},
      };
    },
  };
  const readRepo = new PostgresAssetRepository(readPool);
  const loadedAsset = await readRepo.findAsset(VIEWER_USER, ORG_ID, PROJECT_ID, "asset-1");
  assert.equal(loadedAsset?.retentionDays, 30);
  assert.equal("deletedAt" in (loadedAsset ?? {}), false);
  const loadedAssets = await readRepo.listAssets(VIEWER_USER, ORG_ID, PROJECT_ID);
  assert.equal(loadedAssets.length, 1);
  const loadedVersion = await readRepo.findVersion(VIEWER_USER, ORG_ID, PROJECT_ID, "asset-1", 1);
  assert.equal(loadedVersion?.scanVerdict, "clean");
  const loadedVersions = await readRepo.listVersions(VIEWER_USER, ORG_ID, PROJECT_ID, "asset-1");
  assert.equal(loadedVersions.length, 1);
});

test("asset vault migration preserves RLS, composite tenant keys, and least privilege", async () => {
  const { readFile } = await import("node:fs/promises");
  const migration = await readFile(new URL("../migrations/002_asset_vault.sql", import.meta.url), "utf8");

  for (const table of ["assets", "asset_versions"]) {
    assert.match(migration, new RegExp(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`));
    assert.match(migration, new RegExp(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`));
  }
  assert.match(migration, /FOREIGN KEY \(organization_id, project_id\) REFERENCES projects\(organization_id, id\)/);
  assert.match(migration, /FOREIGN KEY \(organization_id, project_id, asset_id\) REFERENCES assets\(organization_id, project_id, id\)/);
  assert.match(migration, /GRANT SELECT, INSERT, UPDATE ON assets, asset_versions TO glasshouse_app/);
  assert.match(migration, /REVOKE DELETE, TRUNCATE ON assets, asset_versions FROM glasshouse_app/);
  assert.doesNotMatch(migration, /glasshouse_authenticator/);
  assert.doesNotMatch(migration, /CREATE TABLE asset_versions \([\s\S]*?\b(plaintext|raw_content|body)\b/i);
});

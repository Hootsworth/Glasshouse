import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { createAuditEvent } from "../src/security/audit.ts";
import { ApiTokenService, hashToken, type ApiTokenRecord, type ApiTokenRepository } from "../src/security/api-tokens.ts";
import { InMemoryMembershipRepository, requireCurrentProjectRole, requireProjectRole } from "../src/security/authorization.ts";
import { EnvelopeCrypto, LocalAesKeyEncryptionProvider } from "../src/security/envelope-crypto.ts";
import { GcpCloudKmsProvider } from "../src/security/gcp-kms.ts";
import { isDisclosureAllowed, resolvePolicy } from "../src/security/policy.ts";
import { PostgresMembershipRepository, withTenantTransaction, type QueryResult, type SqlConnection, type SqlPool } from "../src/security/postgres.ts";
import { AuthorizationError, type DisclosurePolicy, type Principal } from "../src/security/types.ts";

const principal: Principal = {
  userId: "user-1",
  organizationId: "org-1",
  projectRoles: { "project-1": "analyst" },
};

test("project authorization denies cross-tenant and insufficient-role access", () => {
  assert.throws(
    () => requireProjectRole(principal, { organizationId: "org-2", projectId: "project-1" }, "viewer"),
    AuthorizationError,
  );
  assert.throws(
    () => requireProjectRole(principal, { organizationId: "org-1", projectId: "missing" }, "viewer"),
    AuthorizationError,
  );
  assert.throws(
    () => requireProjectRole(principal, { organizationId: "org-1", projectId: "project-1" }, "administrator"),
    AuthorizationError,
  );
  assert.doesNotThrow(() => requireProjectRole(principal, { organizationId: "org-1", projectId: "project-1" }, "analyst"));
});

test("current membership lookup enforces permission revocation", async () => {
  const memberships = new InMemoryMembershipRepository();
  memberships.grant("user-1", "org-1", "project-1", "analyst");
  await requireCurrentProjectRole(memberships, "user-1", "org-1", "project-1", "analyst");
  assert.equal(await memberships.revokeSelf("user-1", "org-1", "project-1", new Date()), true);
  await assert.rejects(
    requireCurrentProjectRole(memberships, "user-1", "org-1", "project-1", "viewer"),
    AuthorizationError,
  );
});

test("API tokens are high-entropy, stored as hashes, expire, and revoke", async () => {
  class MemoryTokens implements ApiTokenRepository {
    readonly records = new Map<string, ApiTokenRecord>();

    async insert(record: ApiTokenRecord): Promise<void> {
      this.records.set(record.id, record);
    }

    async findActiveByHash(hash: Uint8Array, now: Date): Promise<ApiTokenRecord | undefined> {
      return [...this.records.values()].find((record) =>
        Buffer.from(record.tokenHash).equals(Buffer.from(hash)) && record.expiresAt > now,
      );
    }

    async revoke(id: string, organizationId: string, userId: string, now: Date): Promise<boolean> {
      const record = this.records.get(id);
      if (!record || record.organizationId !== organizationId || record.userId !== userId) return false;
      this.records.delete(id);
      void now;
      return true;
    }
  }

  const repository = new MemoryTokens();
  const service = new ApiTokenService(repository);
  const now = new Date("2026-11-20T00:00:00.000Z");
  const token = await service.issue(principal, {
    scopes: ["tasks:write"],
    expiresAt: new Date(now.getTime() + 60_000),
  }, now);
  const record = [...repository.records.values()][0]!;
  assert.match(token, /^gh_[A-Za-z0-9_-]{40,60}$/);
  assert.notEqual(record.tokenHash.toString(), token);
  const authenticated = await service.authenticate(token, now);
  assert.equal(authenticated?.userId, "user-1");
  assert.equal("tokenHash" in (authenticated ?? {}), false);
  assert.equal(await service.authenticate(token, new Date(now.getTime() + 60_000)), undefined);
  assert.equal(await service.revoke(record.id, { ...principal, organizationId: "other-org" }, now), false);
  assert.equal(await service.revoke(record.id, { ...principal, userId: "other-user" }, now), false);
  assert.equal(await service.revoke(record.id, principal, now), true);
  assert.equal(await service.authenticate(token, now), undefined);
  assert.equal(hashToken(token).byteLength, 32);
});

test("policy inheritance keeps the most restrictive disclosure and provider/category sets", () => {
  const policy = (maxDisclosure: DisclosurePolicy["maxDisclosure"], allowedProviders: string[], allowedCategories: string[], extra: Partial<DisclosurePolicy> = {}): DisclosurePolicy => ({
    maxDisclosure,
    allowedCategories,
    prohibitedCategories: [],
    allowedProviders,
    requireHumanApproval: false,
    ...extra,
  });
  const effective = resolvePolicy([
    { layer: "organization", policy: policy("original", ["openai", "anthropic"], ["public", "financial"]) },
    { layer: "project", policy: policy("abstracted", ["openai"], ["public", "financial"], { prohibitedCategories: ["financial"] }) },
    { layer: "asset", policy: policy("selective", ["openai"], ["public"]) },
  ]);

  assert.equal(effective.maxDisclosure, "abstracted");
  assert.deepEqual(effective.allowedProviders, ["openai"]);
  assert.deepEqual(effective.allowedCategories, ["public"]);
  assert.deepEqual(effective.prohibitedCategories, ["financial"]);
  assert.equal(isDisclosureAllowed("selective", effective), false);
  assert.equal(effective.requireHumanApproval, false);
});

test("policy resolution rejects missing or misordered organization scope", () => {
  const policy: DisclosurePolicy = {
    maxDisclosure: "structural",
    allowedCategories: [],
    prohibitedCategories: [],
    allowedProviders: [],
    requireHumanApproval: false,
  };
  assert.throws(() => resolvePolicy([{ layer: "project", policy }]));
  assert.throws(() => resolvePolicy([
    { layer: "organization", policy },
    { layer: "asset", policy },
    { layer: "project", policy },
  ]));
});

test("audit builder drops unapproved content fields", () => {
  const unsafeRuntimeInput = {
    requestId: "req-1",
    organizationId: "org-1",
    action: "task.completed",
    prompt: "sensitive screenplay text",
    response: "sensitive result",
    assetText: "private asset",
  } as unknown as Parameters<typeof createAuditEvent>[0];
  const event = createAuditEvent(unsafeRuntimeInput, () => new Date("2026-01-01T00:00:00.000Z"));
  assert.deepEqual(Object.keys(event).sort(), ["action", "occurredAt", "organizationId", "requestId"]);
  assert.equal(JSON.stringify(event).includes("sensitive"), false);
});

test("envelope encryption round-trips and binds ciphertext to its tenant/project/asset context", async () => {
  const keyProvider = new LocalAesKeyEncryptionProvider(Buffer.alloc(32, 7));
  const crypto = new EnvelopeCrypto(keyProvider);
  const plaintext = Buffer.from("private asset contents", "utf8");
  const context = "org-1/project-1/asset-1/version-1";
  const encrypted = await crypto.encrypt(plaintext, context);

  assert.notDeepEqual(Buffer.from(encrypted.ciphertext, "base64url"), plaintext);
  assert.deepEqual(await crypto.decrypt(encrypted, context), plaintext);
  await assert.rejects(crypto.decrypt(encrypted, "org-2/project-1/asset-1/version-1"));

  const replacement = encrypted.ciphertext[0] === "A" ? "B" : "A";
  const tampered = { ...encrypted, ciphertext: `${replacement}${encrypted.ciphertext.slice(1)}` };
  await assert.rejects(crypto.decrypt(tampered, context));
});

test("key rotation rewraps the data key without changing asset ciphertext", async () => {
  const keyProvider = new LocalAesKeyEncryptionProvider(Buffer.alloc(32, 1), "key-v1");
  const crypto = new EnvelopeCrypto(keyProvider);
  const context = "org-1/project-1/asset-2/version-1";
  const encrypted = await crypto.encrypt(Buffer.from("asset bytes"), context);
  const originalCiphertext = encrypted.ciphertext;
  keyProvider.rotate(Buffer.alloc(32, 2), "key-v2");
  const rewrapped = await crypto.rewrap(encrypted, context, keyProvider);

  assert.equal(rewrapped.wrappedDataKey.keyId, "key-v2");
  assert.equal(rewrapped.ciphertext, originalCiphertext);
  assert.equal((await crypto.decrypt(rewrapped, context)).toString(), "asset bytes");
  keyProvider.retire("key-v1");
  await assert.rejects(crypto.decrypt(encrypted, context));
});

test("Cloud KMS adapter wraps and unwraps data keys with context and keeps credentials out of errors", async () => {
  const keyName = "projects/glasshouse-dev/locations/us-central1/keyRings/assets/cryptoKeys/project-deks";
  const versionName = `${keyName}/cryptoKeyVersions/7`;
  const dataKey = Buffer.alloc(32, 9);
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const kms = new GcpCloudKmsProvider({
    cryptoKeyName: keyName,
    getAccessToken: async () => "mock-short-lived-workload-token-123456",
    fetcher: async (input, init) => {
      const url = String(input);
      calls.push({ url, init: init ?? {} });
      if (url.endsWith(":encrypt")) {
        return new Response(JSON.stringify({ name: versionName, ciphertext: Buffer.from("wrapped-key").toString("base64") }), { status: 200 });
      }
      return new Response(JSON.stringify({ plaintext: dataKey.toString("base64") }), { status: 200 });
    },
  });

  const context = "org-a/project-b/asset-c/version-1";
  const wrapped = await kms.wrapDataKey(dataKey, context);
  assert.equal(wrapped.provider, "gcp-cloud-kms");
  assert.equal(wrapped.keyId, keyName);
  assert.deepEqual(await kms.unwrapDataKey(wrapped, context), dataKey);
  const outbound = JSON.parse(String(calls[0]!.init.body)) as Record<string, string>;
  assert.equal(outbound.plaintext, dataKey.toString("base64"));
  assert.equal(outbound.additionalAuthenticatedData, Buffer.from(context).toString("base64"));
  assert.equal(calls[0]!.url, `https://cloudkms.googleapis.com/v1/${keyName}:encrypt`);
  assert.equal((calls[0]!.init.headers as Record<string, string>).authorization, "Bearer mock-short-lived-workload-token-123456");

  const failing = new GcpCloudKmsProvider({
    cryptoKeyName: keyName,
    getAccessToken: async () => "mock-short-lived-workload-token-123456",
    fetcher: async () => new Response("sensitive backend details", { status: 403 }),
  });
  await assert.rejects(failing.wrapDataKey(dataKey, context), (error: Error) => {
    assert.match(error.message, /403/);
    assert.doesNotMatch(error.message, /sensitive|token/i);
    return true;
  });
});

test("Cloud KMS adapter rejects unexpected versions and cross-key unwrap", async () => {
  const keyName = "projects/glasshouse-dev/locations/us-central1/keyRings/assets/cryptoKeys/project-deks";
  const kms = new GcpCloudKmsProvider({
    cryptoKeyName: keyName,
    getAccessToken: async () => "mock-short-lived-workload-token-123456",
    fetcher: async () => new Response(JSON.stringify({ name: "projects/other/locations/us/keyRings/k/cryptoKeys/x/cryptoKeyVersions/1", ciphertext: "d3JhcHBlZA==" }), { status: 200 }),
  });
  await assert.rejects(kms.wrapDataKey(Buffer.alloc(32), "context"), /unexpected key resource/);
  await assert.rejects(kms.unwrapDataKey({ provider: "gcp-cloud-kms", keyId: "other-key", ciphertext: "d3JhcHBlZA==" }, "context"), /different Cloud KMS key/);
  assert.throws(() => new GcpCloudKmsProvider({ cryptoKeyName: "http://wrong-key", getAccessToken: async () => "token" }));
});

test("tenant transaction scopes work to one transaction and rolls back errors", async () => {
  const calls: string[] = [];
  let released = false;
  class Connection implements SqlConnection {
    async query<Row = Record<string, unknown>>(sql: string): Promise<QueryResult<Row>> {
      calls.push(sql);
      if (sql === "FAIL") throw new Error("query failed");
      return { rows: [], rowCount: 0 };
    }
    release(): void { released = true; }
  }
  const pool: SqlPool = { async connect() { return new Connection(); } };

  await assert.rejects(withTenantTransaction(pool, "org-1", "user-1", async (connection) => connection.query("FAIL")));
  assert.deepEqual(calls, [
    "BEGIN",
    "SELECT set_config('glasshouse.organization_id', $1, true)",
    "SELECT set_config('glasshouse.user_id', $1, true)",
    "FAIL",
    "ROLLBACK",
  ]);
  assert.equal(released, true);
});

test("PostgreSQL self-revocation is bound to the authenticated tenant and user context", async () => {
  const calls: Array<{ sql: string; values?: readonly unknown[] }> = [];
  class Connection implements SqlConnection {
    async query<Row = Record<string, unknown>>(sql: string, values?: readonly unknown[]): Promise<QueryResult<Row>> {
      calls.push({ sql, values });
      return { rows: [], rowCount: sql.startsWith("UPDATE project_memberships") ? 1 : 0 };
    }
    release(): void {}
  }
  const pool: SqlPool = { async connect() { return new Connection(); } };
  const repository = new PostgresMembershipRepository(pool);
  const revokedAt = new Date("2026-11-20T00:00:00.000Z");
  assert.equal(await repository.revokeSelf("user-1", "org-1", "project-1", revokedAt), true);
  assert.deepEqual(calls[1]?.values, ["org-1"]);
  assert.deepEqual(calls[2]?.values, ["user-1"]);
  assert.deepEqual(calls[3]?.values, [revokedAt, "org-1", "project-1", "user-1"]);
});

test("PostgreSQL migration keeps runtime roles non-bypass and applies tenant RLS", async () => {
  const migration = await readFile(new URL("../migrations/001_security_foundation.sql", import.meta.url), "utf8");
  assert.match(migration, /CREATE ROLE glasshouse_app NOLOGIN NOBYPASSRLS/);
  assert.match(migration, /CREATE ROLE glasshouse_authenticator NOLOGIN NOBYPASSRLS/);
  for (const table of ["organizations", "projects", "project_memberships", "api_tokens", "audit_events"]) {
    assert.match(migration, new RegExp(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`));
    assert.match(migration, new RegExp(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`));
  }
  assert.match(migration, /GRANT SELECT \(id, token_hash, organization_id, user_id, scopes, expires_at, revoked_at\)/);
  assert.match(migration, /REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM glasshouse_app/);
  assert.doesNotMatch(migration, /CREATE TABLE audit_events \([\s\S]*?\b(prompt|response|asset_text|content)\b/i);
});

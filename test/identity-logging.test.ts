import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { InMemoryAuditSink } from "../src/security/audit.ts";
import { createOperationalLogEntry, InMemoryLogSink, JsonStreamLogSink, OperationalLogger } from "../src/security/logger.ts";
import {
  InMemoryAdminMembershipRepository,
  InMemoryOrganizationBootstrapRepository,
  MembershipAdminService,
  MembershipPolicyError,
  OrganizationBootstrapService,
} from "../src/security/membership-admin.ts";
import type { QueryResult, SqlConnection, SqlPool } from "../src/security/postgres.ts";
import { PostgresAdminMembershipRepository, PostgresSessionRepository } from "../src/security/postgres-identity.ts";
import {
  InMemorySessionRepository,
  OidcJwtIdentityVerifier,
  SessionService,
  UnconfiguredExternalIdentityVerifier,
  type JwkKey,
} from "../src/security/sessions.ts";
import { AuthorizationError } from "../src/security/types.ts";

function signJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  alg: "RS256" | "ES256",
  privateKey: KeyObject,
): string {
  const encodedHeader = Buffer.from(JSON.stringify(header), "utf8").toString("base64url");
  const encodedPayload = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const signingInput = Buffer.from(`${encodedHeader}.${encodedPayload}`, "ascii");
  const signature =
    alg === "ES256"
      ? sign("sha256", signingInput, { key: privateKey, dsaEncoding: "ieee-p1363" })
      : sign("sha256", signingInput, privateKey);
  return `${encodedHeader}.${encodedPayload}.${signature.toString("base64url")}`;
}

test("OperationalLogger enforces allowlisted fields, strips query strings and newlines, and writes NDJSON", () => {
  const unsafeInput = {
    level: "info" as const,
    component: "http-api\r\n",
    event: "http.request.completed\n",
    requestId: "req-1",
    organizationId: "org-1",
    projectId: "project-1",
    actorId: "user-1",
    method: "get",
    pathTemplate: "/v1/projects/:projectId/assets?secret=leak#frag",
    statusCode: 200,
    durationMs: 12.7,
    prompt: "TOP_SECRET_PROMPT",
    assetText: "TOP_SECRET_ASSET",
    authorization: "Bearer gh_secret_value",
    token: "ghs_secret_value",
    wrappedDataKey: { keyId: "k1" },
    stack: "Error: stack",
  } as unknown as Parameters<typeof createOperationalLogEntry>[0];

  const entry = createOperationalLogEntry(unsafeInput, () => new Date("2026-11-21T00:00:00.000Z"));
  assert.equal(entry.component, "http-api");
  assert.equal(entry.event, "http.request.completed");
  assert.equal(entry.method, "GET");
  assert.equal(entry.pathTemplate, "/v1/projects/:projectId/assets");
  assert.equal(entry.durationMs, 13);
  const serialized = JSON.stringify(entry);
  for (const forbidden of ["TOP_SECRET", "Bearer", "gh_secret", "ghs_secret", "wrappedDataKey", "stack", "secret=leak"]) {
    assert.equal(serialized.includes(forbidden), false);
  }

  const invalidPath = createOperationalLogEntry({
    level: "warn",
    component: "http-api",
    event: "bad.path",
    pathTemplate: "https://evil.example/path",
  });
  assert.equal(invalidPath.pathTemplate, "/invalid-path-template");

  const chunks: string[] = [];
  const logger = new OperationalLogger(new JsonStreamLogSink({ write: (chunk) => chunks.push(chunk) }));
  logger.info({ component: "vault", event: "asset.upload", requestId: "req-2" });
  logger.warn({ component: "vault", event: "asset.denied", requestId: "req-3", errorCategory: "access_denied" });
  logger.error({ component: "vault", event: "asset.error", requestId: "req-4", statusCode: 500 });
  assert.equal(chunks.length, 3);
  assert.equal(chunks[0]?.endsWith("\n"), true);
  assert.equal((JSON.parse(chunks[2]!) as { level: string }).level, "error");
});

test("OidcJwtIdentityVerifier verifies RS256 and ES256 assertions and fails closed on invalid tokens", async () => {
  const unconfigured = new UnconfiguredExternalIdentityVerifier();
  assert.equal(await unconfigured.verifyAssertion("a.b.c"), undefined);

  assert.throws(
    () => new OidcJwtIdentityVerifier({ issuer: "http://insecure.example", audience: "glasshouse", getJwks: async () => [] }),
  );
  assert.throws(
    () => new OidcJwtIdentityVerifier({ issuer: "https://idp.example", audience: "glasshouse", jwksUri: "http://idp.example/jwks" }),
  );

  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const rsaJwk = { ...(rsa.publicKey.export({ format: "jwk" }) as JwkKey), kid: "rsa-1", use: "sig", alg: "RS256" };
  const ecJwk = { ...(ec.publicKey.export({ format: "jwk" }) as JwkKey), kid: "ec-1", use: "sig", alg: "ES256" };

  const now = new Date("2026-11-21T12:00:00.000Z");
  const nowSec = Math.floor(now.getTime() / 1000);
  const issuer = "https://idp.example";
  const audience = "glasshouse-api";

  const verifier = new OidcJwtIdentityVerifier({
    issuer,
    audience,
    jwksUri: "https://idp.example/.well-known/jwks.json",
    fetcher: async () => new Response(JSON.stringify({ keys: [rsaJwk, ecJwk] }), { status: 200 }),
  });

  const rsaJwt = signJwt(
    { alg: "RS256", typ: "JWT", kid: "rsa-1" },
    { iss: issuer, aud: audience, sub: "ext-user-1", email_verified: true, exp: nowSec + 300, nbf: nowSec - 10 },
    "RS256",
    rsa.privateKey,
  );
  const verifiedRsa = await verifier.verifyAssertion(rsaJwt, now);
  assert.equal(verifiedRsa?.subject, "ext-user-1");
  assert.equal(verifiedRsa?.emailVerified, true);

  const ecJwt = signJwt(
    { alg: "ES256", typ: "JWT", kid: "ec-1" },
    { iss: issuer, aud: ["other", audience], sub: "ext-user-2", exp: nowSec + 300 },
    "ES256",
    ec.privateKey,
  );
  const verifiedEc = await verifier.verifyAssertion(ecJwt, now);
  assert.equal(verifiedEc?.subject, "ext-user-2");

  // Reject alg=none, HS256, expired, wrong issuer, wrong audience, unknown kid, tampered signature
  const noneToken = `${Buffer.from('{"alg":"none"}').toString("base64url")}.${Buffer.from(JSON.stringify({ iss: issuer, aud: audience, sub: "u", exp: nowSec + 300 })).toString("base64url")}.sig`;
  assert.equal(await verifier.verifyAssertion(noneToken, now), undefined);

  const hsToken = `${Buffer.from('{"alg":"HS256","kid":"rsa-1"}').toString("base64url")}.${Buffer.from(JSON.stringify({ iss: issuer, aud: audience, sub: "u", exp: nowSec + 300 })).toString("base64url")}.sig`;
  assert.equal(await verifier.verifyAssertion(hsToken, now), undefined);

  const expiredJwt = signJwt(
    { alg: "RS256", kid: "rsa-1" },
    { iss: issuer, aud: audience, sub: "ext-user-1", exp: nowSec - 120 },
    "RS256",
    rsa.privateKey,
  );
  assert.equal(await verifier.verifyAssertion(expiredJwt, now), undefined);

  const wrongIssuerJwt = signJwt(
    { alg: "RS256", kid: "rsa-1" },
    { iss: "https://other.example", aud: audience, sub: "ext-user-1", exp: nowSec + 300 },
    "RS256",
    rsa.privateKey,
  );
  assert.equal(await verifier.verifyAssertion(wrongIssuerJwt, now), undefined);

  const wrongAudJwt = signJwt(
    { alg: "RS256", kid: "rsa-1" },
    { iss: issuer, aud: "wrong-audience", sub: "ext-user-1", exp: nowSec + 300 },
    "RS256",
    rsa.privateKey,
  );
  assert.equal(await verifier.verifyAssertion(wrongAudJwt, now), undefined);

  const unknownKidJwt = signJwt(
    { alg: "RS256", kid: "missing" },
    { iss: issuer, aud: audience, sub: "ext-user-1", exp: nowSec + 300 },
    "RS256",
    rsa.privateKey,
  );
  assert.equal(await verifier.verifyAssertion(unknownKidJwt, now), undefined);

  const tamperedJwt = `${rsaJwt.slice(0, -4)}AAAA`;
  assert.equal(await verifier.verifyAssertion(tamperedJwt, now), undefined);
});

test("SessionService issues ghs_ sessions from verified external assertions and enforces expiry, disablement, and revocation", async () => {
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const ecJwk = { ...(ec.publicKey.export({ format: "jwk" }) as JwkKey), kid: "ec-1", alg: "ES256" };
  const now = new Date("2026-11-21T12:00:00.000Z");
  const nowSec = Math.floor(now.getTime() / 1000);

  const verifier = new OidcJwtIdentityVerifier({
    issuer: "https://idp.example",
    audience: "glasshouse",
    getJwks: async () => [ecJwk],
  });
  const repo = new InMemorySessionRepository();
  const sessions = new SessionService({ repository: repo, identityVerifier: verifier });

  const assertion = signJwt(
    { alg: "ES256", kid: "ec-1" },
    { iss: "https://idp.example", aud: "glasshouse", sub: "oidc|user-1", exp: nowSec + 300 },
    "ES256",
    ec.privateKey,
  );

  // Unmapped external subject fails closed
  assert.equal(
    await sessions.issueFromExternalAssertion(assertion, async () => undefined, { now }),
    undefined,
  );

  const issued = await sessions.issueFromExternalAssertion(
    assertion,
    async (identity) =>
      identity.subject === "oidc|user-1" ? { organizationId: "org-1", userId: "user-1" } : undefined,
    { ttlMs: 60_000, now },
  );
  assert.ok(issued);
  assert.match(issued.token, /^ghs_[A-Za-z0-9_-]{40,60}$/);

  const authenticated = await sessions.authenticate(issued.token, now);
  assert.equal(authenticated?.userId, "user-1");
  assert.equal("tokenHash" in (authenticated ?? {}), false);

  // Disabled user cannot authenticate active session
  repo.disableUser("user-1");
  assert.equal(await sessions.authenticate(issued.token, now), undefined);
  repo.enableUser("user-1");
  assert.ok(await sessions.authenticate(issued.token, now));

  // Expired session fails
  assert.equal(await sessions.authenticate(issued.token, new Date(now.getTime() + 60_000)), undefined);

  // Cross-tenant/user revocation fails; owner revocation succeeds
  assert.equal(await sessions.revoke(issued.id, "org-2", "user-1", now), false);
  assert.equal(await sessions.revoke(issued.id, "org-1", "user-2", now), false);
  assert.equal(await sessions.revoke(issued.id, "org-1", "user-1", now), true);
  assert.equal(await sessions.authenticate(issued.token, now), undefined);

  // revokeAllForUser revokes all active sessions for user in org
  const s1 = await sessions.issueForUser({ organizationId: "org-1", userId: "user-1" }, now);
  const s2 = await sessions.issueForUser({ organizationId: "org-1", userId: "user-1" }, now);
  assert.equal(await sessions.revokeAllForUser("org-1", "user-1", now), 2);
  assert.equal(await sessions.authenticate(s1.token, now), undefined);
  assert.equal(await sessions.authenticate(s2.token, now), undefined);
});

test("OrganizationBootstrapService and MembershipAdminService enforce owner anti-escalation, last-owner protection, and audit hygiene", async () => {
  const membershipRepo = new InMemoryAdminMembershipRepository();
  const bootstrapRepo = new InMemoryOrganizationBootstrapRepository(membershipRepo);
  const auditSink = new InMemoryAuditSink();
  const bootstrapService = new OrganizationBootstrapService({ repository: bootstrapRepo, auditSink });
  const adminService = new MembershipAdminService({ repository: membershipRepo, auditSink });

  const boot = await bootstrapService.bootstrap(
    { provisionerId: "prov-1", requestId: "req-boot" },
    { organizationName: "Acme Studio", initialProjectName: "Script A", ownerExternalSubject: "oidc|owner-1" },
  );
  assert.equal(bootstrapRepo.hasOrganization(boot.organizationId), true);
  assert.equal(bootstrapRepo.hasProject(boot.projectId), true);
  assert.equal(await membershipRepo.findProjectRole(boot.ownerUserId, boot.organizationId, boot.projectId), "owner");

  const ownerCtx = {
    organizationId: boot.organizationId,
    projectId: boot.projectId,
    actorUserId: boot.ownerUserId,
    requestId: "req-owner",
  };
  await adminService.grantOrUpdateRole(ownerCtx, "admin-1", "administrator");
  await adminService.grantOrUpdateRole(ownerCtx, "viewer-1", "viewer");

  const adminCtx = {
    organizationId: boot.organizationId,
    projectId: boot.projectId,
    actorUserId: "admin-1",
    requestId: "req-admin",
  };
  const viewerCtx = {
    organizationId: boot.organizationId,
    projectId: boot.projectId,
    actorUserId: "viewer-1",
    requestId: "req-viewer",
  };

  // Viewer cannot list or manage memberships
  await assert.rejects(adminService.listMembers(viewerCtx), AuthorizationError);
  await assert.rejects(adminService.grantOrUpdateRole(viewerCtx, "viewer-1", "developer"), AuthorizationError);

  // Admin can promote viewer to developer, but cannot grant owner or modify/revoke an owner
  await adminService.grantOrUpdateRole(adminCtx, "viewer-1", "developer");
  assert.equal(await membershipRepo.findProjectRole("viewer-1", boot.organizationId, boot.projectId), "developer");

  await assert.rejects(
    adminService.grantOrUpdateRole(adminCtx, "viewer-1", "owner"),
    (err: unknown) => err instanceof MembershipPolicyError && err.code === "cannot_grant_owner",
  );
  await assert.rejects(
    adminService.grantOrUpdateRole(adminCtx, boot.ownerUserId, "viewer"),
    (err: unknown) => err instanceof MembershipPolicyError && err.code === "cannot_modify_owner",
  );
  await assert.rejects(
    adminService.revokeMembership(adminCtx, boot.ownerUserId),
    (err: unknown) => err instanceof MembershipPolicyError && err.code === "cannot_modify_owner",
  );

  // Last owner cannot demote or revoke themselves
  await assert.rejects(
    adminService.grantOrUpdateRole(ownerCtx, boot.ownerUserId, "administrator"),
    (err: unknown) => err instanceof MembershipPolicyError && err.code === "cannot_remove_last_owner",
  );
  await assert.rejects(
    adminService.revokeMembership(ownerCtx, boot.ownerUserId),
    (err: unknown) => err instanceof MembershipPolicyError && err.code === "cannot_remove_last_owner",
  );

  // Admin revokes developer successfully; adding a second owner allows original owner to self-revoke
  assert.equal(await adminService.revokeMembership(adminCtx, "viewer-1"), true);
  assert.equal(await membershipRepo.findProjectRole("viewer-1", boot.organizationId, boot.projectId), undefined);

  await adminService.grantOrUpdateRole(ownerCtx, "owner-2", "owner");
  assert.equal(await adminService.revokeMembership(ownerCtx, boot.ownerUserId), true);
  assert.equal(auditSink.events.length > 0, true);
});

test("PostgresSessionRepository, PostgresAdminMembershipRepository, and migration 003 enforce RLS and least privilege", async () => {
  const queries: Array<{ sql: string; values?: readonly unknown[] }> = [];
  const now = new Date("2026-11-21T12:00:00.000Z");

  class MockConnection implements SqlConnection {
    async query<Row = Record<string, unknown>>(sql: string, values?: readonly unknown[]): Promise<QueryResult<Row>> {
      queries.push(values === undefined ? { sql } : { sql, values });
      if (sql.includes("FROM sessions s")) {
        return {
          rows: [
            {
              id: "sess-1",
              token_hash: Buffer.alloc(32, 3),
              organization_id: "org-1",
              user_id: "user-1",
              created_at: now,
              expires_at: new Date(now.getTime() + 60_000),
            } as unknown as Row,
          ],
          rowCount: 1,
        };
      }
      if (sql.includes("FROM project_memberships")) {
        return {
          rows: [
            {
              organization_id: "org-1",
              project_id: "project-1",
              user_id: "user-1",
              role: "owner",
              created_at: now,
            } as unknown as Row,
          ],
          rowCount: 1,
        };
      }
      if (sql.startsWith("UPDATE ")) {
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }
    release(): void {}
  }

  const pool: SqlPool = { async connect() { return new MockConnection(); } };
  const sessionRepo = new PostgresSessionRepository(pool, pool);
  const found = await sessionRepo.findActiveByHash(Buffer.alloc(32, 3), now);
  assert.equal(found?.userId, "user-1");
  assert.equal(queries[1]?.sql, "SET LOCAL ROLE glasshouse_authenticator");
  assert.match(queries[2]?.sql ?? "", /u\.disabled_at IS NULL/);

  queries.length = 0;
  assert.equal(await sessionRepo.revoke("sess-1", "org-1", "user-1", now), true);
  assert.equal(queries[0]?.sql, "BEGIN");
  assert.deepEqual(queries[1]?.values, ["org-1"]);
  assert.deepEqual(queries[2]?.values, ["user-1"]);

  const adminRepo = new PostgresAdminMembershipRepository(pool);
  const members = await adminRepo.listProjectMembers("user-1", "org-1", "project-1");
  assert.equal(members.length, 1);
  assert.equal(members[0]?.role, "owner");
  await adminRepo.upsertProjectRole("user-1", "org-1", "project-1", "user-2", "developer", now);
  assert.equal(await adminRepo.revokeMember("user-1", "org-1", "project-1", "user-2", now), true);

  const migration = await readFile(new URL("../migrations/003_identity_and_sessions.sql", import.meta.url), "utf8");
  for (const table of ["sessions", "users"]) {
    assert.match(migration, new RegExp(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`));
    assert.match(migration, new RegExp(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`));
  }
  assert.match(migration, /SECURITY DEFINER SET search_path = public, pg_catalog/);
  assert.match(migration, /role <> 'owner'/);
  assert.match(migration, /GRANT SELECT \(id, disabled_at\) ON users TO glasshouse_authenticator/);
  assert.match(migration, /REVOKE DELETE, TRUNCATE ON sessions, project_memberships, api_tokens FROM glasshouse_app/);
});

import assert from "node:assert/strict";
import { test } from "node:test";
import { GlasshouseHttpApp } from "../src/api/http.ts";
import { InMemoryRateLimiter } from "../src/api/rate-limit.ts";
import { ApiTokenService, type ApiTokenRecord, type ApiTokenRepository } from "../src/security/api-tokens.ts";
import { InMemoryAuditSink } from "../src/security/audit.ts";
import { EnvelopeCrypto, LocalAesKeyEncryptionProvider } from "../src/security/envelope-crypto.ts";
import { InMemoryLogSink, OperationalLogger } from "../src/security/logger.ts";
import {
  InMemoryAdminMembershipRepository,
  InMemoryOrganizationBootstrapRepository,
  MembershipAdminService,
  OrganizationBootstrapService,
} from "../src/security/membership-admin.ts";
import { InMemorySessionRepository, SessionService } from "../src/security/sessions.ts";
import { InMemoryObjectStore } from "../src/vault/object-store.ts";
import { InMemoryAssetRepository } from "../src/vault/repository.ts";
import { AssetVaultService } from "../src/vault/service.ts";

class InMemoryApiTokenRepo implements ApiTokenRepository {
  private readonly records = new Map<string, ApiTokenRecord & { revokedAt?: Date }>();

  async insert(record: ApiTokenRecord): Promise<void> {
    this.records.set(record.id, { ...record });
  }

  async findActiveByHash(hash: Uint8Array, now: Date): Promise<ApiTokenRecord | undefined> {
    const target = Buffer.from(hash);
    for (const record of this.records.values()) {
      if (!record.revokedAt && record.expiresAt > now && Buffer.from(record.tokenHash).equals(target)) {
        return record;
      }
    }
    return undefined;
  }

  async revoke(id: string, organizationId: string, userId: string, now: Date): Promise<boolean> {
    const record = this.records.get(id);
    if (!record || record.revokedAt || record.organizationId !== organizationId || record.userId !== userId) {
      return false;
    }
    record.revokedAt = now;
    return true;
  }

  listIdsForUser(userId: string): string[] {
    return [...this.records.values()].filter((r) => r.userId === userId).map((r) => r.id);
  }
}

function createApiHarness(rateMaxRequests = 100) {
  let tick = 0;
  const now = () => {
    tick += 1;
    return new Date(Date.UTC(2026, 10, 21, 12, 0, tick));
  };

  const membershipRepo = new InMemoryAdminMembershipRepository();
  const bootstrapRepo = new InMemoryOrganizationBootstrapRepository(membershipRepo);
  const auditSink = new InMemoryAuditSink();
  const logSink = new InMemoryLogSink();
  const logger = new OperationalLogger(logSink, now);

  const tokenRepo = new InMemoryApiTokenRepo();
  const apiTokens = new ApiTokenService(tokenRepo);
  const sessionRepo = new InMemorySessionRepository();
  const sessions = new SessionService({ repository: sessionRepo });
  const bootstrapService = new OrganizationBootstrapService({ repository: bootstrapRepo, auditSink, now });
  const membershipAdmin = new MembershipAdminService({ repository: membershipRepo, auditSink, now });

  const keyProvider = new LocalAesKeyEncryptionProvider(Buffer.alloc(32, 4), "key-v1");
  const vault = new AssetVaultService({
    memberships: membershipRepo,
    repository: new InMemoryAssetRepository(),
    objectStore: new InMemoryObjectStore(),
    crypto: new EnvelopeCrypto(keyProvider),
    auditSink,
    scanner: {
      async scan() {
        return { verdict: "clean", engine: "stub-av" };
      },
    },
    now,
  });

  const app = new GlasshouseHttpApp({
    apiTokens,
    sessions,
    memberships: membershipRepo,
    membershipAdmin,
    vault,
    logger,
    rateLimiter: new InMemoryRateLimiter({ maxRequests: rateMaxRequests, windowMs: 60_000 }),
    maxBodyBytes: 1024,
    now,
  });

  return {
    now,
    membershipRepo,
    auditSink,
    logSink,
    tokenRepo,
    apiTokens,
    sessions,
    bootstrapService,
    membershipAdmin,
    app,
  };
}

test("HTTP API enforces auth, scopes, security headers, asset lifecycle, revocation, policies, and log hygiene", async () => {
  const harness = createApiHarness();
  const currentNow = harness.now();

  const org1 = await harness.bootstrapService.bootstrap(
    { provisionerId: "prov-1", requestId: "req-b1" },
    { organizationName: "Org 1", initialProjectName: "Project 1", ownerExternalSubject: "oidc|owner-1" },
  );
  const org2 = await harness.bootstrapService.bootstrap(
    { provisionerId: "prov-1", requestId: "req-b2" },
    { organizationName: "Org 2", initialProjectName: "Project 2", ownerExternalSubject: "oidc|owner-2" },
  );

  await harness.membershipAdmin.grantOrUpdateRole(
    {
      organizationId: org1.organizationId,
      projectId: org1.projectId,
      actorUserId: org1.ownerUserId,
      requestId: "req-grant-dev",
    },
    "user-dev",
    "developer",
  );
  await harness.membershipAdmin.grantOrUpdateRole(
    {
      organizationId: org1.organizationId,
      projectId: org1.projectId,
      actorUserId: org1.ownerUserId,
      requestId: "req-grant-viewer",
    },
    "user-viewer",
    "viewer",
  );

  const ownerSession = await harness.sessions.issueForUser(
    { organizationId: org1.organizationId, userId: org1.ownerUserId },
    currentNow,
  );
  const devSession = await harness.sessions.issueForUser(
    { organizationId: org1.organizationId, userId: "user-dev" },
    currentNow,
  );
  const viewerSession = await harness.sessions.issueForUser(
    { organizationId: org1.organizationId, userId: "user-viewer" },
    currentNow,
  );
  const org2Session = await harness.sessions.issueForUser(
    { organizationId: org2.organizationId, userId: org2.ownerUserId },
    currentNow,
  );

  // /healthz returns 200 and security headers
  const health = await harness.app.handle({
    method: "GET",
    url: "/healthz",
    headers: {},
    body: Buffer.alloc(0),
  });
  assert.equal(health.status, 200);
  assert.equal(health.headers["x-content-type-options"], "nosniff");
  assert.equal(health.headers["x-frame-options"], "DENY");
  assert.equal(health.headers["cache-control"], "no-store");
  assert.equal(health.headers["content-security-policy"], "default-src 'none'");
  assert.ok(health.headers["x-request-id"]);

  // Unauthenticated request denied; spoofed identity headers ignored
  const unauth = await harness.app.handle({
    method: "GET",
    url: `/v1/projects/${org1.projectId}/assets?leak=ignored`,
    headers: { "x-organization-id": org1.organizationId, "x-user-id": org1.ownerUserId },
    body: Buffer.alloc(0),
  });
  assert.equal(unauth.status, 401);

  // Issue scoped API token via session (only assets:read scope) and verify insufficient scope fails closed
  const tokenIssueRes = await harness.app.handle({
    method: "POST",
    url: "/v1/auth/tokens",
    headers: { authorization: `Bearer ${viewerSession.token}` },
    body: Buffer.from(JSON.stringify({ scopes: ["assets:read"], expiresInSeconds: 3600 }), "utf8"),
  });
  assert.equal(tokenIssueRes.status, 201);
  const issuedTokenJson = JSON.parse(tokenIssueRes.body.toString("utf8")) as { token: string };
  assert.match(issuedTokenJson.token, /^gh_/);

  const insufficientScope = await harness.app.handle({
    method: "POST",
    url: `/v1/projects/${org1.projectId}/assets`,
    headers: {
      authorization: `Bearer ${issuedTokenJson.token}`,
      "content-type": "text/plain",
      "x-glasshouse-classification": "restricted",
    },
    body: Buffer.from("should fail", "utf8"),
  });
  assert.equal(insufficientScope.status, 403);

  // API token cannot revoke current session
  const sessionOnlyErr = await harness.app.handle({
    method: "DELETE",
    url: "/v1/auth/sessions/current",
    headers: { authorization: `Bearer ${issuedTokenJson.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(sessionOnlyErr.status, 403);

  // Developer uploads sensitive asset -> quarantined -> read returns 409 -> scan -> read returns 200
  const sensitivePayload = "SENSITIVE_ASSET_PAYLOAD_12345";
  const uploadRes = await harness.app.handle({
    method: "POST",
    url: `/v1/projects/${org1.projectId}/assets`,
    headers: {
      authorization: `Bearer ${devSession.token}`,
      "content-type": "text/plain",
      "x-glasshouse-classification": "restricted",
      "x-glasshouse-retention-days": "30",
    },
    body: Buffer.from(sensitivePayload, "utf8"),
  });
  assert.equal(uploadRes.status, 201);
  const uploaded = JSON.parse(uploadRes.body.toString("utf8")) as {
    asset: { id: string; status: string };
    version: { version: number; status: string };
  };
  assert.equal(uploaded.asset.status, "quarantined");
  assert.equal("objectKey" in uploaded.version, false);

  const quarantinedRead = await harness.app.handle({
    method: "GET",
    url: `/v1/projects/${org1.projectId}/assets/${uploaded.asset.id}/versions/1/content`,
    headers: { authorization: `Bearer ${issuedTokenJson.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(quarantinedRead.status, 409);

  const scanRes = await harness.app.handle({
    method: "POST",
    url: `/v1/projects/${org1.projectId}/assets/${uploaded.asset.id}/versions/1/scan`,
    headers: { authorization: `Bearer ${devSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(scanRes.status, 200);

  const contentRes = await harness.app.handle({
    method: "GET",
    url: `/v1/projects/${org1.projectId}/assets/${uploaded.asset.id}/versions/1/content`,
    headers: { authorization: `Bearer ${issuedTokenJson.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(contentRes.status, 200);
  assert.equal(contentRes.body.toString("utf8"), sensitivePayload);
  assert.equal(contentRes.headers["x-content-type-options"], "nosniff");
  assert.equal(contentRes.headers["content-disposition"], 'attachment; filename="asset-v1"');

  // Upload v2
  const v2Res = await harness.app.handle({
    method: "POST",
    url: `/v1/projects/${org1.projectId}/assets/${uploaded.asset.id}/versions`,
    headers: {
      authorization: `Bearer ${devSession.token}`,
      "content-type": "text/plain",
    },
    body: Buffer.from("SENSITIVE_ASSET_PAYLOAD_V2", "utf8"),
  });
  assert.equal(v2Res.status, 201);

  // Cross-tenant access denied even with org2 owner session and spoofed headers
  const crossTenantRes = await harness.app.handle({
    method: "GET",
    url: `/v1/projects/${org1.projectId}/assets/${uploaded.asset.id}`,
    headers: {
      authorization: `Bearer ${org2Session.token}`,
      "x-organization-id": org1.organizationId,
    },
    body: Buffer.alloc(0),
  });
  assert.equal(crossTenantRes.status, 403);

  // Policy evaluation endpoint enforces viewer role & conservative inheritance
  const policyRes = await harness.app.handle({
    method: "POST",
    url: `/v1/projects/${org1.projectId}/policies/evaluate`,
    headers: { authorization: `Bearer ${viewerSession.token}` },
    body: Buffer.from(
      JSON.stringify({
        layers: [
          {
            layer: "organization",
            policy: {
              maxDisclosure: "original",
              allowedCategories: ["public", "financial"],
              prohibitedCategories: [],
              allowedProviders: ["openai", "anthropic"],
              requireHumanApproval: false,
            },
          },
          {
            layer: "project",
            policy: {
              maxDisclosure: "abstracted",
              allowedCategories: ["public"],
              prohibitedCategories: ["financial"],
              allowedProviders: ["anthropic"],
              requireHumanApproval: true,
            },
          },
        ],
      }),
      "utf8",
    ),
  });
  assert.equal(policyRes.status, 200);
  const policyBody = JSON.parse(policyRes.body.toString("utf8")) as {
    effectivePolicy: { maxDisclosure: string; allowedProviders: string[]; requireHumanApproval: boolean };
  };
  assert.equal(policyBody.effectivePolicy.maxDisclosure, "abstracted");
  assert.deepEqual(policyBody.effectivePolicy.allowedProviders, ["anthropic"]);
  assert.equal(policyBody.effectivePolicy.requireHumanApproval, true);

  // Owner lists, updates, and revokes memberships; viewer is immediately blocked on subsequent content read
  const grantAdminRes = await harness.app.handle({
    method: "POST",
    url: `/v1/projects/${org1.projectId}/memberships`,
    headers: { authorization: `Bearer ${ownerSession.token}` },
    body: Buffer.from(JSON.stringify({ userId: "user-admin", role: "administrator" }), "utf8"),
  });
  assert.equal(grantAdminRes.status, 200);

  const adminSession = await harness.sessions.issueForUser(
    { organizationId: org1.organizationId, userId: "user-admin" },
    currentNow,
  );
  const escalateRes = await harness.app.handle({
    method: "POST",
    url: `/v1/projects/${org1.projectId}/memberships`,
    headers: { authorization: `Bearer ${adminSession.token}` },
    body: Buffer.from(JSON.stringify({ userId: "user-viewer", role: "owner" }), "utf8"),
  });
  assert.equal(escalateRes.status, 403);

  const listMembers = await harness.app.handle({
    method: "GET",
    url: `/v1/projects/${org1.projectId}/memberships`,
    headers: { authorization: `Bearer ${ownerSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(listMembers.status, 200);

  const revokeViewer = await harness.app.handle({
    method: "DELETE",
    url: `/v1/projects/${org1.projectId}/memberships/user-viewer`,
    headers: { authorization: `Bearer ${ownerSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(revokeViewer.status, 200);

  const postRevokeRead = await harness.app.handle({
    method: "GET",
    url: `/v1/projects/${org1.projectId}/assets/${uploaded.asset.id}/versions/1/content`,
    headers: { authorization: `Bearer ${issuedTokenJson.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(postRevokeRead.status, 403);

  // Owner deletes asset; subsequent read returns 409 asset_deleted
  const deleteAssetRes = await harness.app.handle({
    method: "DELETE",
    url: `/v1/projects/${org1.projectId}/assets/${uploaded.asset.id}`,
    headers: { authorization: `Bearer ${ownerSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(deleteAssetRes.status, 200);

  const readAfterDelete = await harness.app.handle({
    method: "GET",
    url: `/v1/projects/${org1.projectId}/assets/${uploaded.asset.id}/versions/1/content`,
    headers: { authorization: `Bearer ${ownerSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(readAfterDelete.status, 409);

  // Token and session revocation endpoints
  const viewerTokenId = harness.tokenRepo.listIdsForUser("user-viewer")[0]!;
  const revokeTokenRes = await harness.app.handle({
    method: "DELETE",
    url: `/v1/auth/tokens/${viewerTokenId}`,
    headers: { authorization: `Bearer ${viewerSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(revokeTokenRes.status, 200);

  const logoutRes = await harness.app.handle({
    method: "DELETE",
    url: "/v1/auth/sessions/current",
    headers: { authorization: `Bearer ${viewerSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(logoutRes.status, 200);

  const afterLogout = await harness.app.handle({
    method: "GET",
    url: `/v1/projects/${org1.projectId}/assets`,
    headers: { authorization: `Bearer ${viewerSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(afterLogout.status, 401);

  // Oversized body rejected with 413
  const tooLargeRes = await harness.app.handle({
    method: "POST",
    url: `/v1/projects/${org1.projectId}/assets`,
    headers: {
      authorization: `Bearer ${devSession.token}`,
      "content-type": "text/plain",
      "x-glasshouse-classification": "internal",
    },
    body: Buffer.alloc(1025, 0x41),
  });
  assert.equal(tooLargeRes.status, 413);

  // Verify operational logs and audit events remain content-free and credential-free
  const allLogsAndAudits = JSON.stringify({
    logs: harness.logSink.entries,
    audits: harness.auditSink.events,
  });
  for (const forbidden of [
    sensitivePayload,
    "SENSITIVE_ASSET_PAYLOAD_V2",
    ownerSession.token,
    devSession.token,
    viewerSession.token,
    issuedTokenJson.token,
    "leak=ignored",
    "wrappedDataKey",
    "objectKey",
  ]) {
    assert.equal(allLogsAndAudits.includes(forbidden), false);
  }
});

test("HTTP API enforces rate limits with 429 and retry-after", async () => {
  const harness = createApiHarness(2);
  const res1 = await harness.app.handle({
    method: "GET",
    url: "/v1/projects/p1/assets",
    headers: {},
    body: Buffer.alloc(0),
    remoteKey: "198.51.100.10",
  });
  const res2 = await harness.app.handle({
    method: "GET",
    url: "/v1/projects/p1/assets",
    headers: {},
    body: Buffer.alloc(0),
    remoteKey: "198.51.100.10",
  });
  const res3 = await harness.app.handle({
    method: "GET",
    url: "/v1/projects/p1/assets",
    headers: {},
    body: Buffer.alloc(0),
    remoteKey: "198.51.100.10",
  });
  assert.equal(res1.status, 401);
  assert.equal(res2.status, 401);
  assert.equal(res3.status, 429);
  assert.ok(Number(res3.headers["retry-after"]) >= 1);
});

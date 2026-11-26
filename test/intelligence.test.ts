import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { deflateSync } from "node:zlib";
import { GlasshouseHttpApp } from "../src/api/http.ts";
import { InMemoryRateLimiter } from "../src/api/rate-limit.ts";
import { DeterministicClassifier } from "../src/intelligence/classifier.ts";
import { createDefaultParserRegistry } from "../src/intelligence/parsers.ts";
import { PostgresKnowledgeRepository } from "../src/intelligence/postgres.ts";
import { InMemoryKnowledgeRepository } from "../src/intelligence/repository.ts";
import { IntelligenceService } from "../src/intelligence/service.ts";
import { ClassificationError, ParserError } from "../src/intelligence/types.ts";
import { ApiTokenService, type ApiTokenRecord, type ApiTokenRepository } from "../src/security/api-tokens.ts";
import { InMemoryAuditSink } from "../src/security/audit.ts";
import { EnvelopeCrypto, LocalAesKeyEncryptionProvider } from "../src/security/envelope-crypto.ts";
import { InMemoryLogSink, OperationalLogger } from "../src/security/logger.ts";
import { InMemoryAdminMembershipRepository } from "../src/security/membership-admin.ts";
import type { QueryResult, SqlConnection, SqlPool } from "../src/security/postgres.ts";
import { InMemorySessionRepository, SessionService } from "../src/security/sessions.ts";
import { AuthorizationError } from "../src/security/types.ts";
import { InMemoryObjectStore } from "../src/vault/object-store.ts";
import { InMemoryAssetRepository } from "../src/vault/repository.ts";
import { AssetVaultService } from "../src/vault/service.ts";
import { AssetStateError, type AssetActorContext } from "../src/vault/types.ts";

class MemoryApiTokens implements ApiTokenRepository {
  private readonly records = new Map<string, ApiTokenRecord>();

  async insert(record: ApiTokenRecord): Promise<void> {
    this.records.set(record.id, record);
  }

  async findActiveByHash(hash: Uint8Array, now: Date): Promise<ApiTokenRecord | undefined> {
    const target = Buffer.from(hash);
    for (const record of this.records.values()) {
      if (record.expiresAt > now && Buffer.from(record.tokenHash).equals(target)) {
        return record;
      }
    }
    return undefined;
  }

  async revoke(): Promise<boolean> {
    return false;
  }
}

function buildPdf(streamContent: string, compress: boolean): Buffer {
  const rawStream = Buffer.from(streamContent, "latin1");
  const payload = compress ? deflateSync(rawStream) : rawStream;
  const dict = compress
    ? `<< /Length ${payload.byteLength} /Filter /FlateDecode >>`
    : `<< /Length ${payload.byteLength} >>`;
  return Buffer.concat([
    Buffer.from("%PDF-1.7\n1 0 obj\n", "latin1"),
    Buffer.from(`${dict}\nstream\n`, "latin1"),
    payload,
    Buffer.from("\nendstream\nendobj\n%%EOF\n", "latin1"),
  ]);
}

function createHarness(options?: { classifier?: DeterministicClassifier }) {
  let tick = 0;
  const now = () => {
    tick += 1;
    return new Date(Date.UTC(2026, 10, 25, 12, 0, tick));
  };

  const memberships = new InMemoryAdminMembershipRepository();
  memberships.grant("user-owner", "org-1", "project-1", "owner");
  memberships.grant("user-dev", "org-1", "project-1", "developer");
  memberships.grant("user-viewer", "org-1", "project-1", "viewer");
  memberships.grant("user-org2", "org-2", "project-2", "owner");

  const auditSink = new InMemoryAuditSink();
  const logSink = new InMemoryLogSink();
  const logger = new OperationalLogger(logSink, now);

  const keyProvider = new LocalAesKeyEncryptionProvider(Buffer.alloc(32, 5), "key-v1");
  const vault = new AssetVaultService({
    memberships,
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

  const knowledgeRepo = new InMemoryKnowledgeRepository();
  const intelligence = new IntelligenceService({
    memberships,
    vault,
    repository: knowledgeRepo,
    auditSink,
    ...(options?.classifier === undefined ? {} : { classifier: options.classifier }),
    now,
  });

  const sessions = new SessionService({ repository: new InMemorySessionRepository() });
  const apiTokens = new ApiTokenService(new MemoryApiTokens());
  const app = new GlasshouseHttpApp({
    apiTokens,
    sessions,
    memberships,
    membershipAdmin: undefined as never,
    vault,
    intelligence,
    logger,
    rateLimiter: new InMemoryRateLimiter({ maxRequests: 100, windowMs: 60_000 }),
    now,
  });

  return { memberships, auditSink, logSink, vault, knowledgeRepo, intelligence, sessions, app, now };
}

function ctx(actorUserId: string, organizationId = "org-1", projectId = "project-1"): AssetActorContext {
  return { organizationId, projectId, actorUserId, requestId: "req-intel-1" };
}

test("parsers extract structured units and exact source locators across all 5 supported formats", () => {
  const registry = createDefaultParserRegistry();

  const textDoc = registry.parse(
    Buffer.from("Paragraph one line 1.\nParagraph one line 2.\n\nParagraph two.", "utf8"),
    { assetId: "a1", version: 1, mediaType: "text/plain" },
  );
  assert.equal(textDoc.units.length, 2);
  assert.equal(textDoc.units[0]?.sourceLocator.startLine, 1);
  assert.equal(textDoc.units[0]?.sourceLocator.endLine, 2);
  assert.equal(textDoc.units[1]?.sourceLocator.startLine, 4);

  const mdDoc = registry.parse(
    Buffer.from(
      "# Act One\n\nOpening scene with [external](https://example.com) and <b>text</b>.\n\n## Scene 1\n\n```ts\nconst x = 1;\n```\n",
      "utf8",
    ),
    { assetId: "a2", version: 1, mediaType: "text/markdown" },
  );
  assert.equal(mdDoc.units.length, 4);
  assert.equal(mdDoc.units[0]?.kind, "section");
  assert.deepEqual(mdDoc.units[1]?.sourceLocator.sectionPath, ["Act One"]);
  assert.equal(mdDoc.units[3]?.kind, "code_block");
  assert.deepEqual(mdDoc.units[3]?.sourceLocator.sectionPath, ["Act One", "Scene 1"]);

  const csvDoc = registry.parse(
    Buffer.from('scene,character,notes\n1,Alice,"Line 1\nLine 2"\n2,Bob,"Quoted ""hi"""\n', "utf8"),
    { assetId: "a3", version: 1, mediaType: "text/csv" },
  );
  assert.equal(csvDoc.units.length, 2);
  assert.equal(csvDoc.units[0]?.sourceLocator.rowIndex, 1);
  assert.equal(csvDoc.units[0]?.sourceLocator.startLine, 2);
  assert.equal(csvDoc.units[0]?.sourceLocator.endLine, 3);
  assert.deepEqual(csvDoc.units[0]?.sourceLocator.columnNames, ["scene", "character", "notes"]);

  const jsonDoc = registry.parse(
    Buffer.from(
      JSON.stringify({
        id: "module-a",
        dependsOn: ["/items/0"],
        items: [{ id: "item-0", title: "Alpha" }],
      }),
      "utf8",
    ),
    { assetId: "a4", version: 1, mediaType: "application/json" },
  );
  assert.equal(jsonDoc.units[0]?.sourceLocator.jsonPointer, "/");
  assert.deepEqual(jsonDoc.units[0]?.references, ["/items/0"]);
  assert.equal(jsonDoc.units.some((u) => u.sourceLocator.jsonPointer === "/items/0/title"), true);

  const uncompressedPdf = buildPdf("BT (Plain PDF Scene) Tj ET", false);
  const pdfDoc1 = registry.parse(uncompressedPdf, {
    assetId: "a5",
    version: 1,
    mediaType: "application/pdf",
  });
  assert.equal(pdfDoc1.units[0]?.text, "Plain PDF Scene");
  assert.equal(pdfDoc1.units[0]?.sourceLocator.pageNumber, 1);

  const compressedPdf = buildPdf("BT [(Flate ) -10 (PDF \\(Text\\))] TJ <4869> Tj ET", true);
  const pdfDoc2 = registry.parse(compressedPdf, {
    assetId: "a6",
    version: 1,
    mediaType: "application/pdf",
  });
  assert.equal(pdfDoc2.units[0]?.text, "Flate PDF (Text) Hi");
});

test("parsers fail closed on unsupported media types, malformed structures, prototype pollution, active PDFs, and zip bombs", () => {
  const registry = createDefaultParserRegistry();

  assert.throws(
    () => registry.parse(Buffer.from("<html></html>"), { assetId: "a1", version: 1, mediaType: "text/html" }),
    (err: unknown) => err instanceof ParserError && err.code === "unsupported_media_type",
  );

  // text/plain failures
  assert.throws(
    () => registry.parse(Buffer.from([0xff, 0xfe]), { assetId: "a1", version: 1, mediaType: "text/plain" }),
    (err: unknown) => err instanceof ParserError && err.code === "malformed_content",
  );
  assert.throws(
    () => registry.parse(Buffer.from("p1\n\np2\n\np3", "utf8"), { assetId: "a1", version: 1, mediaType: "text/plain" }, { maxUnits: 2 }),
    (err: unknown) => err instanceof ParserError && err.code === "limit_exceeded",
  );

  // text/markdown unclosed fence
  assert.throws(
    () => registry.parse(Buffer.from("# Heading\n```ts\nconst x = 1;\n", "utf8"), { assetId: "a1", version: 1, mediaType: "text/markdown" }),
    (err: unknown) => err instanceof ParserError && err.code === "malformed_content",
  );

  // text/csv failures
  for (const badCsv of [
    'a,b\n1,"unclosed',
    "a,b\n1,2,3\n",
    "a,a\n1,2\n",
    "a,\n1,2\n",
  ]) {
    assert.throws(
      () => registry.parse(Buffer.from(badCsv, "utf8"), { assetId: "a1", version: 1, mediaType: "text/csv" }),
      (err: unknown) => err instanceof ParserError && err.code === "malformed_content",
    );
  }
  assert.throws(
    () => registry.parse(Buffer.from("a,b\n1,2\n3,4\n", "utf8"), { assetId: "a1", version: 1, mediaType: "text/csv" }, { maxCsvRows: 1 }),
    (err: unknown) => err instanceof ParserError && err.code === "limit_exceeded",
  );

  // application/json failures (prototype pollution + nesting bomb)
  for (const protoPayload of [
    '{"__proto__":{"polluted":true}}',
    '{"nested":{"constructor":{"prototype":{"x":1}}}}',
  ]) {
    assert.throws(
      () => registry.parse(Buffer.from(protoPayload, "utf8"), { assetId: "a1", version: 1, mediaType: "application/json" }),
      (err: unknown) => err instanceof ParserError && err.code === "unsafe_content",
    );
  }
  const deepJson = `${"[".repeat(65)}1${"]".repeat(65)}`;
  assert.throws(
    () => registry.parse(Buffer.from(deepJson, "utf8"), { assetId: "a1", version: 1, mediaType: "application/json" }),
    (err: unknown) => err instanceof ParserError && err.code === "limit_exceeded",
  );

  // application/pdf active content, encryption, corrupt deflate, and FlateDecode zip bomb
  for (const dangerousToken of ["/JavaScript", "/JS", "/OpenAction", "/Launch", "/AA", "/SubmitForm", "/XFA"]) {
    const activePdf = Buffer.from(
      `%PDF-1.7\n1 0 obj\n<< ${dangerousToken} (alert(1)) >>\nendobj\n%%EOF\n`,
      "latin1",
    );
    assert.throws(
      () => registry.parse(activePdf, { assetId: "a1", version: 1, mediaType: "application/pdf" }),
      (err: unknown) => err instanceof ParserError && err.code === "unsafe_content",
    );
  }

  const encryptedPdf = Buffer.from("%PDF-1.7\n1 0 obj\n<< /Encrypt 2 0 R >>\nendobj\n%%EOF\n", "latin1");
  assert.throws(
    () => registry.parse(encryptedPdf, { assetId: "a1", version: 1, mediaType: "application/pdf" }),
    (err: unknown) => err instanceof ParserError && err.code === "unsupported_feature",
  );

  const zipBombPdf = buildPdf(`BT (${"A".repeat(40_000)}) Tj ET`, true);
  assert.throws(
    () =>
      registry.parse(
        zipBombPdf,
        { assetId: "a1", version: 1, mediaType: "application/pdf" },
        { maxPdfDecompressedBytes: 1024 },
      ),
    (err: unknown) => err instanceof ParserError && err.code === "limit_exceeded",
  );

  const corruptFlatePdf = Buffer.from(
    "%PDF-1.7\n1 0 obj\n<< /Length 4 /Filter /FlateDecode >>\nstream\nzzzz\nendstream\nendobj\n%%EOF\n",
    "latin1",
  );
  assert.throws(
    () => registry.parse(corruptFlatePdf, { assetId: "a1", version: 1, mediaType: "application/pdf" }),
    (err: unknown) => err instanceof ParserError && err.code === "malformed_content",
  );
});

test("DeterministicClassifier produces content-free evidence, conservative sensitivity, tracked entities, and edges", async () => {
  const registry = createDefaultParserRegistry();
  const secretToken = "sk-AbCdEfGhIjKlMnOpQrStUvWxYz";
  const ssnValue = "123-45-6789";

  const parsed = registry.parse(
    Buffer.from(
      `# Deal Memo\n\nCONFIDENTIAL: Lead studio Acme Corp agreed to $2.5 million.\n\nAcme Corp MUST NOT share ${secretToken} or SSN ${ssnValue} or alice@acme.example.\n`,
      "utf8",
    ),
    { assetId: "asset-1", version: 1, mediaType: "text/markdown" },
  );

  const classifier = new DeterministicClassifier({
    trackedEntities: [{ name: "Acme Corp", entityType: "organization", sensitivity: "internal" }],
    localClassifier: {
      id: "local-stub",
      async classify() {
        return [{ ruleId: "local-ip-tag", category: "story_bible", sensitivity: "confidential", confidence: 0.88, matchCount: 1 }];
      },
    },
  });

  const graph = await classifier.buildKnowledgeGraph({
    organizationId: "org-1",
    projectId: "project-1",
    assetId: "asset-1",
    version: 1,
    sourceClassification: "internal",
    sourceChecksumSha256: "b".repeat(64),
    parsed,
    extractedAt: new Date("2026-11-25T00:00:00.000Z"),
  });

  assert.equal(graph.highestSensitivity, "restricted");
  assert.equal(graph.categories.includes("credential_secret"), true);
  assert.equal(graph.categories.includes("pii_government_id"), true);
  assert.equal(graph.categories.includes("entity"), true);

  // Constraint passage promoted to kind "constraint"
  assert.equal(graph.units.some((u) => u.kind === "constraint"), true);

  // Tracked entity deduplicated into one unit with mentions edges
  const entityUnits = graph.units.filter((u) => u.kind === "entity");
  assert.equal(entityUnits.length, 1);
  assert.equal(entityUnits[0]?.sensitivity, "restricted");
  assert.equal(graph.edges.filter((e) => e.relation === "mentions").length, 2);
  assert.equal(graph.edges.filter((e) => e.relation === "contains").length, 2);

  // Evidence objects never store matched secret/PII values
  const allEvidenceJson = JSON.stringify(graph.units.map((u) => u.evidence));
  assert.equal(allEvidenceJson.includes(secretToken), false);
  assert.equal(allEvidenceJson.includes(ssnValue), false);
  assert.equal(allEvidenceJson.includes("alice@acme.example"), false);

  // Conservative sensitivity never downgrades below sourceClassification
  const publicParsed = registry.parse(Buffer.from("Routine benign note.", "utf8"), {
    assetId: "asset-2",
    version: 1,
    mediaType: "text/plain",
  });
  const inheritedGraph = await classifier.buildKnowledgeGraph({
    organizationId: "org-1",
    projectId: "project-1",
    assetId: "asset-2",
    version: 1,
    sourceClassification: "restricted",
    sourceChecksumSha256: "c".repeat(64),
    parsed: publicParsed,
    extractedAt: new Date("2026-11-25T00:00:00.000Z"),
  });
  assert.equal(inheritedGraph.units[0]?.sensitivity, "restricted");

  // Throwing LocalClassifier fails closed
  const failingClassifier = new DeterministicClassifier({
    localClassifier: {
      id: "broken-local",
      async classify() {
        throw new Error("local model failure");
      },
    },
  });
  await assert.rejects(
    failingClassifier.buildKnowledgeGraph({
      organizationId: "org-1",
      projectId: "project-1",
      assetId: "asset-2",
      version: 1,
      sourceClassification: "internal",
      sourceChecksumSha256: "c".repeat(64),
      parsed: publicParsed,
      extractedAt: new Date("2026-11-25T00:00:00.000Z"),
    }),
    (err: unknown) => err instanceof ClassificationError && err.code === "classifier_failed",
  );
});

test("IntelligenceService enforces vault gating, buffer zeroing, idempotency, tenant isolation, HTTP lifecycle, and log hygiene", async () => {
  const harness = createHarness();
  const sensitiveLine = "SUPER_SECRET_DIALOGUE_999111";

  // Spy on vault.readAssetVersion to confirm decrypted buffer is scrubbed in finally
  const returnedBuffers: Buffer[] = [];
  const origRead = harness.vault.readAssetVersion.bind(harness.vault);
  harness.vault.readAssetVersion = async (actorCtx, ref) => {
    const res = await origRead(actorCtx, ref);
    returnedBuffers.push(res.bytes);
    return res;
  };

  // Upload asset (quarantined) -> ingest fails closed before scan
  const uploaded = await harness.vault.uploadAsset(ctx("user-dev"), {
    mediaType: "text/markdown",
    classification: "confidential",
    bytes: Buffer.from(`# Scene\n\n${sensitiveLine}\n`, "utf8"),
  });
  await assert.rejects(
    harness.intelligence.ingestAssetVersion(ctx("user-dev"), { assetId: uploaded.asset.id, version: 1 }),
    (err: unknown) => err instanceof AssetStateError && err.code === "version_not_available",
  );

  // Scan clean -> ingest succeeds and zeroes plaintext buffer
  await harness.vault.scanVersion(ctx("user-dev"), { assetId: uploaded.asset.id, version: 1 });
  const summary1 = await harness.intelligence.ingestAssetVersion(ctx("user-dev"), {
    assetId: uploaded.asset.id,
    version: 1,
  });
  assert.equal(summary1.unitCount, 2);
  assert.equal(returnedBuffers[0]?.every((b) => b === 0), true);

  // Idempotent re-ingestion supersedes prior knowledge cleanly (no duplicate units)
  const summary2 = await harness.intelligence.ingestAssetVersion(ctx("user-dev"), {
    assetId: uploaded.asset.id,
    version: 1,
  });
  assert.equal(summary2.unitCount, 2);
  const versionKnowledge = await harness.intelligence.listAssetKnowledge(ctx("user-viewer"), {
    assetId: uploaded.asset.id,
    version: 1,
  });
  assert.equal(versionKnowledge.units.length, 2);

  // Viewer cannot ingest; cross-org owner cannot read
  await assert.rejects(
    harness.intelligence.ingestAssetVersion(ctx("user-viewer"), { assetId: uploaded.asset.id, version: 1 }),
    AuthorizationError,
  );
  await assert.rejects(
    harness.intelligence.listAssetKnowledge(ctx("user-org2", "org-2", "project-2"), {
      assetId: uploaded.asset.id,
      version: 1,
    }),
    (err: unknown) => err instanceof Error && err.name === "AssetNotFoundError",
  );

  // HTTP endpoints: ingest, version knowledge, project query, and cascading deletion
  const devSession = await harness.sessions.issueForUser(
    { organizationId: "org-1", userId: "user-dev" },
    harness.now(),
  );
  const viewerSession = await harness.sessions.issueForUser(
    { organizationId: "org-1", userId: "user-viewer" },
    harness.now(),
  );
  const ownerSession = await harness.sessions.issueForUser(
    { organizationId: "org-1", userId: "user-owner" },
    harness.now(),
  );

  const httpIngest = await harness.app.handle({
    method: "POST",
    url: `/v1/projects/project-1/assets/${uploaded.asset.id}/versions/1/ingest`,
    headers: { authorization: `Bearer ${devSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(httpIngest.status, 200);

  const httpKnowledge = await harness.app.handle({
    method: "GET",
    url: `/v1/projects/project-1/assets/${uploaded.asset.id}/versions/1/knowledge`,
    headers: { authorization: `Bearer ${viewerSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(httpKnowledge.status, 200);
  assert.equal((JSON.parse(httpKnowledge.body.toString("utf8")) as { units: unknown[] }).units.length, 2);

  const httpQuery = await harness.app.handle({
    method: "GET",
    url: `/v1/projects/project-1/knowledge?kind=passage&maxSensitivity=confidential`,
    headers: { authorization: `Bearer ${viewerSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(httpQuery.status, 200);
  assert.equal((JSON.parse(httpQuery.body.toString("utf8")) as { units: unknown[] }).units.length, 1);

  // Deleting asset over HTTP purges knowledge and blocks subsequent knowledge reads
  const httpDelete = await harness.app.handle({
    method: "DELETE",
    url: `/v1/projects/project-1/assets/${uploaded.asset.id}`,
    headers: { authorization: `Bearer ${ownerSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(httpDelete.status, 200);

  const knowledgeAfterDelete = await harness.app.handle({
    method: "GET",
    url: `/v1/projects/project-1/assets/${uploaded.asset.id}/versions/1/knowledge`,
    headers: { authorization: `Bearer ${viewerSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(knowledgeAfterDelete.status, 409);

  const queryAfterDelete = await harness.app.handle({
    method: "GET",
    url: `/v1/projects/project-1/knowledge`,
    headers: { authorization: `Bearer ${viewerSession.token}` },
    body: Buffer.alloc(0),
  });
  assert.equal(queryAfterDelete.status, 200);
  assert.equal((JSON.parse(queryAfterDelete.body.toString("utf8")) as { units: unknown[] }).units.length, 0);

  // Audit and operational logs contain zero extracted text or credentials
  const serializedLogs = JSON.stringify({
    logs: harness.logSink.entries,
    audits: harness.auditSink.events,
  });
  assert.equal(serializedLogs.includes(sensitiveLine), false);
  assert.equal(serializedLogs.includes("kind=passage"), false);
});

test("PostgresKnowledgeRepository scopes queries to tenant transactions and migration 004 enforces RLS without content indexes", async () => {
  const queries: Array<{ sql: string; values?: readonly unknown[] }> = [];
  const now = new Date("2026-11-25T00:00:00.000Z");

  class MockConnection implements SqlConnection {
    async query<Row = Record<string, unknown>>(sql: string, values?: readonly unknown[]): Promise<QueryResult<Row>> {
      queries.push(values === undefined ? { sql } : { sql, values });
      if (sql.includes("FROM knowledge_units")) {
        return {
          rows: [
            {
              id: "u1",
              organization_id: "org-1",
              project_id: "project-1",
              asset_id: "asset-1",
              version: 1,
              kind: "passage",
              normalized_data: { text: "hello" },
              sensitivity: "confidential",
              categories: ["ip_marker"],
              evidence: [],
              confidence: 0.95,
              source_locator: { assetId: "asset-1", version: 1, mediaType: "text/plain" },
              provenance: {
                parserId: "glasshouse-text-parser",
                parserVersion: "1.0.0",
                extractedAt: now.toISOString(),
                sourceChecksumSha256: "a".repeat(64),
              },
              created_at: now,
              deleted_at: null,
            } as unknown as Row,
          ],
          rowCount: 1,
        };
      }
      if (sql.includes("FROM knowledge_edges")) {
        return { rows: [], rowCount: 0 };
      }
      if (sql.startsWith("UPDATE knowledge_units")) {
        return { rows: [], rowCount: 2 };
      }
      return { rows: [], rowCount: 0 };
    }
    release(): void {}
  }

  const pool: SqlPool = { async connect() { return new MockConnection(); } };
  const repo = new PostgresKnowledgeRepository(pool);

  const unit = {
    id: "u1",
    organizationId: "org-1",
    projectId: "project-1",
    assetId: "asset-1",
    version: 1,
    kind: "passage" as const,
    normalizedData: { text: "hello" },
    sensitivity: "confidential" as const,
    categories: ["ip_marker"],
    evidence: [],
    confidence: 0.95,
    sourceLocator: { assetId: "asset-1", version: 1, mediaType: "text/plain" as const },
    provenance: {
      parserId: "glasshouse-text-parser",
      parserVersion: "1.0.0",
      extractedAt: now.toISOString(),
      sourceChecksumSha256: "a".repeat(64),
    },
    createdAt: now,
  };
  const edge = {
    id: "e1",
    organizationId: "org-1",
    projectId: "project-1",
    assetId: "asset-1",
    version: 1,
    sourceUnitId: "u1",
    relation: "contains" as const,
    targetUnitId: "u2",
    confidence: 1.0,
    provenance: unit.provenance,
    createdAt: now,
  };

  await repo.replaceAssetVersionKnowledge("user-dev", "org-1", "project-1", "asset-1", 1, [unit], [edge], now);
  assert.equal(queries[0]?.sql, "BEGIN");
  assert.deepEqual(queries[1]?.values, ["org-1"]);
  assert.deepEqual(queries[2]?.values, ["user-dev"]);
  assert.equal(queries.at(-1)?.sql, "COMMIT");

  const loaded = await repo.queryProjectKnowledge("user-viewer", "org-1", "project-1", {
    maxSensitivity: "confidential",
    category: "ip_marker",
  });
  assert.equal(loaded.units.length, 1);

  assert.equal(await repo.markAssetDeleted("user-owner", "org-1", "project-1", "asset-1", now), 2);

  const migration = await readFile(new URL("../migrations/004_ip_intelligence.sql", import.meta.url), "utf8");
  for (const table of ["knowledge_units", "knowledge_edges"]) {
    assert.match(migration, new RegExp(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`));
    assert.match(migration, new RegExp(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`));
  }
  assert.match(migration, /REFERENCES asset_versions\(organization_id, project_id, asset_id, version\)/);
  assert.match(migration, /GRANT SELECT, INSERT, UPDATE ON knowledge_units, knowledge_edges TO glasshouse_app/);
  assert.match(migration, /REVOKE DELETE, TRUNCATE ON knowledge_units, knowledge_edges FROM glasshouse_app/);
  assert.doesNotMatch(migration, /CREATE INDEX[\s\S]*?\bnormalized_data\b/i);
  assert.doesNotMatch(migration, /glasshouse_authenticator/);
});

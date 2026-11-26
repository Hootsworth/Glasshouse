# IP Intelligence (Phase 2) — Design & Verification Status

This document describes the Phase 2 IP Intelligence slice in `src/intelligence/` and `migrations/004_ip_intelligence.sql`.

## Implemented components

1. **Zero-execution, zero-network ingestion adapters (`src/intelligence/parsers.ts`)**
   - `ParserRegistry` enforces input size caps (`maxInputBytes`) and fails closed on unregistered media types (`ParserError("unsupported_media_type")`).
   - `PlainTextParser` (`text/plain`): strict UTF-8 and control-byte validation, paragraph splitting with 1-based line numbers and UTF-8 byte offsets.
   - `MarkdownParser` (`text/markdown`): heading-stack `sectionPath` tracking, `section` / `passage` / `code_block` units, unclosed fence rejection, and inert treatment of HTML and external links.
   - `CsvParser` (`text/csv`): RFC 4180 state-machine parser enforcing header uniqueness, consistent column counts, unclosed-quote rejection, and row/column limits.
   - `JsonParser` (`application/json`): linear nesting depth check (`<= maxJsonDepth`) prior to `JSON.parse`, prototype-pollution key rejection (`__proto__`, `constructor`, `prototype`), RFC 6901 `jsonPointer` locators, and reference/dependency extraction.
   - `SafePdfParser` (`application/pdf`): header/trailer validation, rejection of active PDF actions (`/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, `/AA`, `/SubmitForm`, `/ImportData`, `/RichMedia`, `/XFA`), encryption rejection (`/Encrypt`), risky/chained filter rejection, bounded `/FlateDecode` decompression (`maxPdfDecompressedBytes` via `node:zlib` `inflateSync` to mitigate decompression bombs), and `BT ... ET` text operator extraction.

2. **Configurable deterministic classification & knowledge graph (`src/intelligence/classifier.ts`)**
   - `DeterministicClassifier` runs default and caller-supplied regex rules (`credential_secret`, `pii_government_id`, `pii_contact`, `financial`, `ip_marker`, `constraint`, `untrusted_directive`), optional `trackedEntities` matching, and an optional `LocalClassifier` hook.
   - **Conservative sensitivity inheritance:** extracted units start at the source asset's `classification` and only escalate upward across matched evidence.
   - **Content-free classification evidence:** `ClassificationEvidence` records `ruleId`, `category`, `sensitivity`, `confidence`, and `matchCount`—never raw matched substrings.
   - Builds bounded relationship edges (`contains`, `precedes`, `references`, `depends_on`, `mentions`).

3. **Vault-gated orchestration & tenant-scoped persistence (`src/intelligence/service.ts`, `src/intelligence/repository.ts`, `src/intelligence/postgres.ts`, `migrations/004_ip_intelligence.sql`)**
   - `IntelligenceService` enforces live project membership (`requireCurrentProjectRole`) and reads only scan-verified (`available`) asset versions from `AssetVaultService`.
   - Decrypted plaintext buffers are zeroed (`bytes.fill(0)`) inside `finally` on both success and failure.
   - `migrations/004_ip_intelligence.sql` defines `knowledge_units` and `knowledge_edges` with composite foreign keys to `asset_versions`, `ENABLE`/`FORCE ROW LEVEL SECURITY`, `REVOKE DELETE, TRUNCATE` from `glasshouse_app`, and no indexes on `normalized_data`.
   - HTTP API routes in `src/api/http.ts` (`POST .../ingest`, `GET .../knowledge`, `GET /v1/projects/:projectId/knowledge`) and cascading purge on `DELETE /v1/projects/:projectId/assets/:assetId`.

## Phase 2 acceptance review & remaining gaps

- **Verified locally (`test/intelligence.test.ts`):** provenance and round-trip extraction for all 5 supported formats, adversarial parser failures (including prototype pollution, active PDF actions, and FlateDecode zip bombs), content-free classification evidence, conservative sensitivity inheritance, buffer zeroing, vault quarantine gating, HTTP ingestion/query/cascading deletion, content-free audit/operational logs, mock PostgreSQL transaction scoping, and static RLS/index checks on `migrations/004_ip_intelligence.sql`.
- **Unverified / remaining outside this sandbox:**
  - `npm run typecheck` (`tsc --noEmit`) has not run because dev dependencies are not installed offline.
  - Live PostgreSQL execution of `migrations/004_ip_intelligence.sql` and `scripts/verify-postgres-rls.sql` has not run in this environment.
  - `SafePdfParser` intentionally extracts uncompressed and `FlateDecode` text operators only; PDFs using object streams (`/ObjStm`), CMap/CID font encodings, OCR/scanned images, or other compression filters are outside this pure-Node parser and should run inside an isolated worker container in production.
  - Phase 1's live-service acceptance gate (live PostgreSQL, Cloud KMS, S3, AV scanner, OIDC IdP, TLS/WAF) also remains open; see [security-foundation.md](security-foundation.md).

# Glasshouse: An IP-Aware, Fail-Closed AI Computation Gateway

**Glasshouse** is a modular-monolith TypeScript systems and security architecture for running AI workflows over sensitive intellectual property (legal agreements, proprietary architecture documents, clinical protocols, creative manuscripts, and regulated records) under **server-enforced disclosure minimization**, **cryptographic tenant isolation**, and **untrusted-output validation**.

Rather than treating prompt redaction or client-side guardrails as sufficient protection, Glasshouse separates *protected asset storage*, *structured classification*, *policy-bounded disclosure planning*, *provider routing*, and *post-inference output verification* into explicit security boundaries that fail closed across the entire AI computation lifecycle.

---

## Abstract & Problem Statement

Modern organizations face a structural dilemma when applying frontier AI models to high-value intellectual property: full-document prompting maximizes task flexibility but expands third-party retention, cross-tenant leakage, prompt-injection, and accidental exfiltration surfaces; conversely, naive regex stripping destroys document structure and leaves no verifiable audit trail of what left the trust boundary.

Glasshouse investigates a **policy-driven disclosure gateway** in which:

1. **Raw assets never reach AI providers directly** unless explicitly authorized through a monotonic policy lattice; instead, documents pass through zero-execution bounded parsers and deterministic classifiers into typed knowledge units with conservative sensitivity inheritance.
2. **Task execution operates over a 5-tier adaptive disclosure lattice** (`structural < abstracted < pseudonymized < selective < original`), where every downstream policy layer (`organization -> project -> asset -> task`) can only *restrict*, never escalate, permitted disclosure, categories, or providers.
3. **Every external AI response is treated as untrusted input**, inspected by a deterministic Output Firewall before selective local pseudonym restoration bound via Authenticated Encryption with Associated Data (AEAD) to `(organizationId, projectId, taskId)`.
4. **Disclosure accounting remains strictly content-free**: audit events, HTTP logs, disclosure receipts, and operational metrics exclude raw asset bytes, transformed prompts, credential values, and query-string parameters by construction.

---

## Core Research Contributions

1. **Monotonic Policy Inheritance & Adaptive Disclosure Lattice (`src/security/policy.ts`, `src/disclosure/`)**
   Formalizes task-scoped minimum information release across five explicit disclosure tiers paired with an operation taxonomy (`structure_outline`, `risk_summary`, `entity_analysis`, `selective_review`, `verbatim_edit`). Requests that cannot satisfy minimum authorized unit thresholds under active policy constraints fail closed with `insufficient_information` rather than escalating disclosure.

2. **Zero-Execution IP Intelligence & Provenance Extraction (`src/intelligence/`)**
   Implements bounded, zero-network parsers (`text/plain`, `text/markdown`, `text/csv`, `application/json`, and non-scripted `application/pdf` with active-action rejection and decompression-bomb limits) alongside deterministic IP/PII/credential/constraint classification and typed knowledge-graph edges carrying source locators without storing raw secret values in evidence records.

3. **Multi-Layer Tenant & Cryptographic Isolation (`src/vault/`, `src/security/`, `src/confidential/`, `migrations/001`–`006`)**
   Combines application-layer live membership checks (`owner`, `administrator`, `developer`, `analyst`, `viewer`), fail-closed malware quarantine (`UnconfiguredMalwareScanner`), per-version `AES-256-GCM` envelope encryption bound to `organizationId/projectId/assetId/version`, key rewrap rotation, PostgreSQL transaction-local scoping (`withTenantTransaction`), strict `ENABLE` + `FORCE ROW LEVEL SECURITY` across all tables, least-privilege role separation (`glasshouse_authenticator` vs `glasshouse_app`), and hardware-attestation key gating (`intel_tdx`, `amd_sev_snp`, `aws_nitro_enclaves`, `nvidia_cc`) that distinguishes `local_trusted_process`, `external_api`, and `attested_confidential_compute` deployment postures.

4. **Untrusted Output Firewall & Task-Bound Local Reconstruction (`src/firewall/`, `src/disclosure/mapping-vault.ts`)**
   Enforces JSON schema/depth checks, prototype-pollution key rejection, prompt-injection/tool-directive detection, and raw protected-value scanning before restoring authorized placeholders (`[ENTITY_n]`, `[EMAIL_n]`, `[PHONE_n]`, `[AMOUNT_n]`) from short-TTL encrypted mappings authenticated against task and project context—preventing cross-task token replay and never restoring government IDs or credentials.

5. **Reproducible Local Evaluation & Decoupled Introspective Client (`src/evaluation/`, `src/sdk/`, `src/reference-client/`)**
   Provides a deterministic local evaluation harness comparing unguarded baseline exposure against disclosure tiers and adversarial probes, plus a standalone HTTP-only `GlasshouseClient` SDK (`src/sdk/client.ts`) and an introspective screenplay reference workflow (`src/reference-client/screenplay-workflow.ts`) that has zero private module imports and requires explicit user confirmation and policy preview before any AI call.

---

## System Architecture & Trust Boundaries

```text
+-----------------------------------------------------------------------------+
| Untrusted Client / Web UI (/ui) / Public SDK Client (src/sdk/client.ts)     |
|  - Explicit user authorization gate & disclosure preview (Phase 12)         |
|  - Strict non-inline CSP, in-memory bearer token only (Phase 10)            |
+--------------------------------------+--------------------------------------+
                                       | HTTPS / Bearer Auth (gh_, ghs_) / Idempotency-Key
                                       v
+-----------------------------------------------------------------------------+
| API & Operational Boundary (src/api/, src/security/, src/ops/)              |
|  - OIDC/JWKS & SHA-256 token/session lookup (authenticator role only)       |
|  - Live project RBAC + restrictive policy inheritance + TenantBudgetGuard   |
|  - Allowlisted OperationalLogger + Prometheus /metrics + /readyz            |
+-------+------------------------------+------------------------------+-------+
        |                              |                              |
        v                              v                              v
+------------------+      +-------------------------+      +------------------+
| Private Asset    |      | IP Intelligence &       |      | Governance &     |
| Vault (Phase 1)  | ---> | Adaptive Disclosure     | ---> | Webhooks         |
| - Quarantine     |      | (Phases 2-3)            |      | (Phases 8-9)     |
| - Envelope AEAD  |      | - Bounded parsers       |      | - Policy publish |
| - KMS / S3 SigV4 |      | - Heuristic transforms  |      | - Audit query    |
+------------------+      | - AAD MappingVault (TTL)|      | - Deletion jobs  |
                          +------------+------------+      +------------------+
                                       | Policy-first routing (ZDR/region/cap)
                                       v
                          +-------------------------+
                          | Output Firewall (Ph. 5) | <--- External AI Provider
                          | - Schema / injection    |      (Untrusted Boundary)
                          | - Task-bound restore    |
                          +-------------------------+
```

---

## Empirical Evaluation (Local Synthetic Harness)

Glasshouse includes a deterministic local evaluation harness (`src/evaluation/harness.ts`) that executes real Phase 1–5 services (`AssetVaultService`, `IntelligenceService`, `AdaptiveDisclosureEngine`, `OutputFirewallService`) across a synthetic multi-domain corpus (`glasshouse-synthetic-v1`: enterprise acquisition term sheet, oncology protocol summary, settlement queue design, incident postmortem; **4 documents, 1,518 raw characters, 8 planted sensitive literals**) and 5 adversarial output probes (`prompt_injection`, `tool_directive`, `protected_value_leak`, `forged_placeholder`, `prototype_pollution`).

Measured locally via `runEvaluationHarness()`:

| Scenario | Task Operation | Plan Status | Leaked Literals | Literal Leak Rate | Char Reduction Ratio | Unit Coverage Ratio |
|---|---|---|---:|---:|---:|---:|
| Raw Baseline | — | — | `8 / 8` | `1.0000` | `0.0000` | `1.0000` |
| `structural` | `structure_outline` | `planned` | `0 / 8` | `0.0000` | `0.5797` | `0.1250` |
| `abstracted` | `risk_summary` | `planned` | `0 / 8` | `0.0000` | `0.7971` | `0.1250` |
| `pseudonymized` | `entity_analysis` | `planned` | `0 / 8` | `0.0000` | `0.7339` | `0.1250` |
| `selective` | `selective_review` | `planned` | `1 / 8` | `0.1250` | `0.7121` | `0.1250` |

- **Cross-Task Placeholder Isolation:** Attempting to restore a placeholder token extracted from an `entity_analysis` task inside a non-mapped `structure_outline` task context is **blocked** (`restoration_mapping_unavailable`).
- **Adversarial Output Firewall Probes:** **`5 / 5` (`1.0000` block rate)** rejected across prompt injection, shell/curl tool directives, raw credential leakage, forged restoration placeholders, and prototype-pollution JSON keys (`__proto__`).

### Evaluation Scope & Threats to Validity (`EVALUATION_LIMITATIONS`)

- Evaluates against synthetic in-repo documents rather than external production corpora or labeled legal benchmarks.
- Measures heuristic literal-leakage, structural coverage, mapping isolation, and deterministic firewall blocking locally; **it does not prove immunity against semantic inference or reconstruction by external LLMs**.
- Does not call live AI providers or measure downstream LLM task-accuracy scores.
- Runs inside in-memory repository adapters rather than live PostgreSQL RLS, Cloud KMS, or S3 storage.

---

## Implementation Map (Phases 1–12)

| Phase | Capability | Key Modules | Migrations / Scripts | Tests |
|---|---|---|---|---|
| **1** | Security Foundation & Asset Vault | `src/security/`, `src/vault/`, `src/api/http.ts`, `src/api/rate-limit.ts` | `001`–`003`, `scripts/verify-postgres-rls.sql` | `security`, `vault`, `identity-logging`, `s3-object-store`, `api` |
| **2** | IP Intelligence | `src/intelligence/` | `004_ip_intelligence.sql` | `test/intelligence.test.ts` |
| **3** | Adaptive Disclosure | `src/disclosure/` | `005_disclosure_and_gateway.sql` | `test/disclosure.test.ts` |
| **4** | Provider Gateway | `src/gateway/` | `005_disclosure_and_gateway.sql` | `test/gateway.test.ts` |
| **5** | Output Firewall & Reconstruction | `src/firewall/` | — | `test/firewall.test.ts` |
| **6** | Confidential Computing | `src/confidential/` | — | `test/confidential.test.ts` |
| **7** | Research Evaluation | `src/evaluation/` | — | `test/evaluation.test.ts` |
| **8** | Governance & Lifecycle | `src/governance/` | `006_governance_and_api.sql` | `test/governance.test.ts` |
| **9** | API Hardening, OpenAPI & SDK | `src/api/{pagination,idempotency,webhooks,postgres-api}.ts`, `src/sdk/client.ts` | `006_governance_and_api.sql`, `docs/openapi.json` | `test/sdk.test.ts` |
| **10** | Web Control Console | `src/ui/{console,render}.ts` | `/ui`, `/ui/styles.css`, `/ui/app.js`, `/v1/projects/:id/ui-state` | `test/ui.test.ts` |
| **11** | Operations, Quotas & Recovery | `src/ops/{config,metrics,cost-guard,lifecycle,bootstrap}.ts` | `/readyz`, `/metrics` | `test/ops.test.ts` |
| **12** | Introspective Reference Client | `src/reference-client/screenplay-workflow.ts` | SDK-only screenplay preview & workflow | `test/reference-client.test.ts` |

---

## Reproducibility & Local Testing

Requires **Node.js 22.6+** (zero external runtime dependencies).

### 1. Run Test Suite & Static Security Verification

```sh
npm test
npm run security:check
```

With network access to install TypeScript (`devDependencies` in `package.json`), run strict type checking together with all suites:

```sh
npm install
npm run check   # tsc --noEmit && npm test && npm run security:check
```

### 2. Reproduce the Phase 7 Evaluation Report

```sh
node --experimental-strip-types -e '
import { runEvaluationHarness, formatEvaluationReport } from "./src/evaluation/harness.ts";
const report = await runEvaluationHarness();
process.stdout.write(formatEvaluationReport(report) + "\n");
'
```

### 3. Boot a Local Control Plane & Open the Web UI

```sh
node --experimental-strip-types -e '
import { createNodeHttpServer } from "./src/api/http.ts";
import { createLocalRuntime } from "./src/ops/bootstrap.ts";

const runtime = createLocalRuntime({
  metricsBearerToken: "dev-metrics-secret",
  scanner: { async scan() { return { verdict: "clean", engine: "local-demo-scanner" }; } },
});

runtime.memberships.grant("demo-admin", "org-demo", "proj-demo", "administrator");
await runtime.governance.publishPolicy(
  { organizationId: "org-demo", projectId: "proj-demo", actorUserId: "demo-admin", requestId: "seed-policy" },
  {
    scopeType: "organization",
    scopeId: "org-demo",
    version: "v1",
    policy: {
      maxDisclosure: "pseudonymized",
      allowedCategories: ["internal", "confidential", "ip_marker"],
      prohibitedCategories: ["credential_secret", "pii_government_id"],
      allowedProviders: ["openai"],
      requireHumanApproval: false,
    },
  },
);

const token = await runtime.apiTokens.issue(
  { userId: "demo-admin", organizationId: "org-demo", projectRoles: {} },
  {
    scopes: ["assets:read", "assets:write", "policies:read", "policies:write", "tasks:read", "tasks:write", "audit:read", "governance:write", "webhooks:read", "webhooks:write"],
    expiresAt: new Date(Date.now() + 86_400_000),
  },
);

const server = createNodeHttpServer(runtime.app);
server.listen(8443, "127.0.0.1", () => {
  process.stdout.write("UI:      http://127.0.0.1:8443/ui\n");
  process.stdout.write("Project: proj-demo\n");
  process.stdout.write("Token:   " + token + "\n");
});
'
```

### 4. Verify PostgreSQL Migrations & Row-Level Security (Disposable DB)

`migrations/001_security_foundation.sql` through `migrations/006_governance_and_api.sql` are designed for a controlled `BYPASSRLS` migration role creating `glasshouse_app` (non-owner, `NOBYPASSRLS`) and `glasshouse_authenticator` (minimal token/session lookup). Run them against a disposable database followed by the cross-tenant/escalation SQL test script (also configured in [CI](.github/workflows/ci.yml)):

```sh
for f in migrations/001_security_foundation.sql \
         migrations/002_asset_vault.sql \
         migrations/003_identity_and_sessions.sql \
         migrations/004_ip_intelligence.sql \
         migrations/005_disclosure_and_gateway.sql \
         migrations/006_governance_and_api.sql \
         scripts/verify-postgres-rls.sql; do
  psql -v ON_ERROR_STOP=1 -f "$f"
done
```

---

## Security Limitations, Non-Claims & Open Research Questions

- **Development-only adapters fail closed in production:** `createLocalRuntime()`, `LocalAesKeyEncryptionProvider`, `LocalFilesystemObjectStore`, `InMemoryRateLimiter`, and `InMemorySecretResolver` are strictly for local development/testing. `parseRuntimeConfig()` rejects in-memory adapters and missing DB/KMS/bucket/HTTPS configuration in `staging` and `production`.
- **Unverified live-service gates in the current environment:** `tsc --noEmit` (TypeScript not installed offline), live PostgreSQL execution of `migrations/001`–`006` and `scripts/verify-postgres-rls.sql`, Google Cloud KMS IAM, live S3 buckets, live OIDC IdPs, live OpenAI/Anthropic API endpoints, physical TEE hardware/vendor PKI endorsement verification, live webhook delivery/DNS-rebinding defenses, TLS termination/WAF, `pg` driver production entrypoint wiring, and automated restore drills have not yet been executed against live infrastructure.
- **Parser & scanner boundaries:** `UnconfiguredMalwareScanner` keeps uploads quarantined by default until a real scanner engine is wired; `SafePdfParser` handles uncompressed and `FlateDecode` text operators only and requires OS-level worker sandboxing for untrusted scanned/CID-font PDFs in production.
- **No semantic non-reconstruction proof:** External AI providers can inspect whatever transformed prompt they receive. Heuristic transformations reduce direct literal leakage, while cumulative inference across repeated queries remains a fundamental open challenge in confidential AI systems.

---

## Documentation Index

- [Architecture & Threat Model](docs/architecture.md)
- [OpenAPI 3.1.0 Specification](docs/openapi.json)
- [Security Foundation Acceptance Status](docs/security-foundation.md)
- [IP Intelligence](docs/ip-intelligence.md)
- [Adaptive Disclosure & Provider Gateway](docs/disclosure-and-gateway.md)
- [Output Firewall & Confidential Computing](docs/output-firewall-and-confidential-compute.md)
- [Evaluation, Governance & TypeScript SDK](docs/evaluation-governance-sdk.md)
- [Operations Runbook](docs/operations-runbook.md)
- [Web UI & Introspective Reference Client](docs/ui-and-reference-client.md)

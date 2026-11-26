# Evaluation Harness, Governance, and TypeScript SDK (Phases 7–9)

## Overview

Phases 7, 8, and 9 add reproducible research evaluation, persistent tenant governance, HTTP pagination/idempotency/webhooks, OpenAPI documentation, and a decoupled TypeScript client SDK:

- **Phase 7 — Research Evaluation (`src/evaluation/`)**
  - [datasets.ts](../src/evaluation/datasets.ts): synthetic documents (`enterprise_contract`, `healthcare_research`, `source_code_ip`, `incident_postmortem`) and adversarial firewall probe fixtures without live secret literals.
  - [harness.ts](../src/evaluation/harness.ts): runs `AssetVaultService`, `IntelligenceService`, `AdaptiveDisclosureEngine`, and `OutputFirewallService` locally and computes raw literal baseline exposure, per-disclosure-level literal leak rates, character reduction ratios, structural unit coverage, cross-task placeholder isolation, and firewall block rates, bundled with explicit `EVALUATION_LIMITATIONS`.
- **Phase 8 — Governance (`src/governance/`, `migrations/006_governance_and_api.sql`)**
  - [service.ts](../src/governance/service.ts): role-checked `publishPolicy`, `listPolicies`, `resolveEffectiveScopePolicy` (fail-closed when organization baseline is absent), `queryAuditEvents`, `executeAssetDeletion` (tracking `deletion_jobs` across vault object purge + knowledge purge), `exportProjectMetadata`, `rotateProjectAssetKeys`, and `purgeExpiredMappings`.
  - [postgres.ts](../src/governance/postgres.ts): PostgreSQL repositories using `withTenantTransaction` over RLS-enforced tables `policies`, `deletion_jobs`, and `audit_events`.
- **Phase 9 — API Hardening, OpenAPI & TypeScript SDK (`src/api/`, `src/sdk/`, `docs/openapi.json`)**
  - [pagination.ts](../src/api/pagination.ts): bounded cursor pagination (`?limit=&cursor=`) wired to project asset listing and audit queries.
  - [idempotency.ts](../src/api/idempotency.ts): SHA-256 request body fingerprinting and safe replay/conflict (`409`) handling for `Idempotency-Key` headers on `POST /v1/*`.
  - [webhooks.ts](../src/api/webhooks.ts): fail-closed HTTPS/anti-SSRF webhook validation, one-time `whsec_...` registration secret return (persisting only SHA-256 hash + preview), `t=<ts>,v1=<hex>` HMAC-SHA256 payload signatures with constant-time verification, and bounded retry delivery tracking.
  - [openapi.json](openapi.json): OpenAPI 3.1.0 specification covering `/healthz` and all `/v1/*` routes.
  - [client.ts](../src/sdk/client.ts): standalone `GlasshouseClient` with zero imports from internal domain services (`createFetchTransport()` and `createInProcessTransport()`).

## Security Boundaries & Current Limitations

- **Evaluation scope:** Metrics in `runEvaluationHarness()` measure behavior on synthetic in-repo inputs in an in-memory sandbox. They do not measure downstream live LLM accuracy or prove immunity against semantic reconstruction by external providers.
- **Database and migrations:** `migrations/006_governance_and_api.sql` defines `ENABLE` + `FORCE ROW LEVEL SECURITY` on all 5 new tables and updates `scripts/verify-postgres-rls.sql` + `.github/workflows/ci.yml`, but has **not** yet been executed against a live PostgreSQL server in this offline environment.
- **Outbound webhooks:** `WebhookService` validates HTTPS and blocks loopback/RFC1918/link-local/metadata IP literals on URL strings, while DNS-rebinding defense at connect time still requires egress proxy / custom resolver enforcement in production.
- **Typecheck:** `npm run typecheck` (`tsc --noEmit`) has not run here because `typescript` / `node_modules` are not installed in this offline environment.

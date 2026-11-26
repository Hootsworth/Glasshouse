# Adaptive Disclosure (Phase 3) & Provider Gateway (Phase 4) — Design & Verification Status

This document describes the Phase 3 Adaptive Disclosure and Phase 4 Provider Gateway slices in `src/disclosure/`, `src/gateway/`, and `migrations/005_disclosure_and_gateway.sql`.

## Implemented components

1. **Adaptive Disclosure Engine (`src/disclosure/`)**
   - `types.ts`: Defines the 5-operation taxonomy (`structure_outline`, `risk_summary`, `entity_analysis`, `selective_review`, `verbatim_edit`) with minimum disclosure floors and utility thresholds (`OPERATION_SPECS`), plus `HEURISTIC_DISCLOSURE_NOTICE`.
   - `transformers.ts`: Implements 5 deterministic heuristic transformers (`StructuralTransformer`, `AbstractedTransformer`, `PseudonymizedTransformer`, `SelectiveTransformer`, `OriginalTransformer`) and `validateOutboundPayload` checking payload bounds, policy ceiling, allowed providers, leaked protected literals, and raw credential/PEM/SSN patterns. Transformations are explicitly heuristic and never asserted to prevent semantic reconstruction.
   - `mapping-vault.ts`: `TemporaryMappingVault` encrypts short-lived `PseudonymEntry[]` records with `EnvelopeCrypto` bound via AAD to `glasshouse:mapping:v1:<orgId>/<projectId>/<taskId>`, enforcing bounded TTLs and fail-closed expiration.
   - `engine.ts`: `AdaptiveDisclosureEngine` enforces live `analyst`+ membership, conservative policy inheritance (`resolvePolicy`, stepping down when needed and never escalating), category filtering, minimum-utility fail-closed `insufficient_information` outcomes, human-approval gating, outbound validation, content-free `DisclosureReceipt` persistence, and content-free `AuditEvent` emission.

2. **Provider Gateway (`src/gateway/`)**
   - `types.ts` & `repository.ts`: Provider-neutral `AiProviderAdapter`, `ProviderConfigRecord` (storing external `secretReference` only), dated `ProviderEvidenceRecord`, `PublicProviderConfigSummary` (omitting `secretReference`), and fail-closed `UnconfiguredSecretResolver`.
   - `adapters/openai.ts` & `adapters/anthropic.ts`: Two independent HTTPS adapters (`OpenAiProviderAdapter`, `AnthropicProviderAdapter`) supporting timeouts/cancellation, usage extraction, retry classification (`429`/`5xx`/timeouts vs `4xx`), and sanitized `ProviderGatewayError`s without credential or response-body leakage.
   - `router.ts`: `selectEligibleCandidates` filters strictly by enabled flag, `allowedProviders`, `modelAllowlist`, capability, region, and verified retention/training claims (`unknown` retention fails closed for ZDR) before sorting eligible candidates by cost or latency.
   - `service.ts`: `ProviderGatewayService` orchestrates `AdaptiveDisclosureEngine` + policy-bounded routing, resolves secrets per attempt via `SecretResolver`, retries/fails over only across already-eligible candidates using the identical immutable transformed payload, and exposes `POST /v1/projects/:projectId/tasks/execute`, `GET /v1/projects/:projectId/tasks/:taskId/receipt`, and `GET /v1/providers` in `src/api/http.ts`.

3. **Persistence (`migrations/005_disclosure_and_gateway.sql`, `src/disclosure/postgres.ts`, `src/gateway/postgres.ts`)**
   - Defines `tasks`, `disclosure_receipts`, `temporary_mappings`, and `provider_configs` with composite tenant foreign keys, `ENABLE` + `FORCE ROW LEVEL SECURITY`, no raw transformed content in `disclosure_receipts`, and no `glasshouse_authenticator` grants.

## Verification status & remaining gaps

- **Verified locally (`test/disclosure.test.ts`, `test/gateway.test.ts`):** per-operation representation differences, ceiling step-down and no automatic escalation, insufficient-context / prohibited-only / approval-required / outbound-leak fail-closed paths, encrypted mapping AAD isolation and TTL expiration, OpenAI & Anthropic contract tests with stub transports, ZDR/no-training/region/capability policy routing, retry/failover with immutable payloads, HTTP task/receipt/provider routes, log/audit hygiene, mock PostgreSQL repositories, and static migration `005` checks.
- **Unverified / remaining outside this sandbox:**
  - `npm run typecheck` (`tsc --noEmit`) has not run offline without installed dev dependencies.
  - Live PostgreSQL execution of `migrations/005_disclosure_and_gateway.sql` and `scripts/verify-postgres-rls.sql` has not run.
  - Live OpenAI/Anthropic API requests, provisioned KMS/secret-manager resolvers, and **Phase 5 — Output Firewall & Reconstruction** (untreated response validation, prompt-injection/protected-value scanning, and authorized local placeholder restoration) are not implemented yet.
  - Phase 1's live-service acceptance gate remains open; see [security-foundation.md](security-foundation.md).

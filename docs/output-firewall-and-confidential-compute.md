# Output Firewall (Phase 5) & Confidential Computing (Phase 6) — Design & Verification Status

This document describes the Phase 5 Output Firewall & Reconstruction (`src/firewall/`) and Phase 6 Confidential Computing (`src/confidential/`) implementations.

## Implemented components

1. **Output Firewall & Authorized Reconstruction (`src/firewall/`)**
   - `types.ts` & `inspector.ts`: Validates untrusted provider output bounds (`output_empty`, `output_too_large`), JSON syntax, depth, prototype-pollution keys (`__proto__`, `constructor`, `prototype`), and `ResponseSchemaSpec` (`requiredKeys`, `allowedKeys`). Scans outputs for raw credentials/PEM keys, SSNs, caller-supplied protected values, prompt-injection directives, and unapproved tool directives (`<tool_call>`, `<function_call>`, shell code blocks, `curl`).
   - `service.ts`: `OutputFirewallService` enforces live `analyst`+ membership, applies configurable `block`, `redact`, `quarantine`, or `approval_required` policies, restores task-scoped placeholders (`[ENTITY_1]`, `[EMAIL_1]`, etc.) only from `TemporaryMappingVault` (cryptographically bound by AAD to `(organizationId, projectId, taskId)` so cross-project/cross-tenant/cross-task restores fail closed), rejects forged placeholders, refuses to restore secret categories, optionally deletes one-time mappings after restore, and runs a final post-restoration protected-value check.
   - `src/gateway/service.ts`: `ProviderGatewayService` optionally passes provider outputs through `OutputFirewallService` before returning responses, blocking/quarantining unsafe outputs without exposing raw provider text.

2. **Confidential Computing (`src/confidential/`)**
   - `types.ts`: Defines explicit `DeploymentMode` values (`local_trusted_process`, `external_api`, `attested_confidential_compute`) and hardware targets (`intel_tdx`, `amd_sev_snp`, `aws_nitro_enclaves`, `nvidia_cc`), preserving the architectural distinction that local dev uses an ordinary trusted-process model (never simulating an enclave) and that a Glasshouse TEE does not hide payloads transmitted to conventional external provider APIs.
   - `attestation.ts`: `AttestationVerifier` verifies canonical attestation payloads signed with `RS256` or `ES256` against trusted root JWKs, checking supported hardware platform, timing-safe challenge nonce, issuance/expiry age bounds, `debugDisabled`, expected measurement digests, workload identity, and requested key ID—failing closed on any mismatch or unsupported platform.
   - `key-release.ts`: `AttestedKeyEncryptionProvider` wraps any `KeyEncryptionProvider` to gate data-key wrap/unwrap behind hardware attestation in `attested_confidential_compute` mode, allow unattested local development in `local_trusted_process` mode, fail closed in `external_api` mode, and emit content-free `AuditEvent`s.

## Verification status & remaining gaps

- **Verified locally (`test/firewall.test.ts`, `test/confidential.test.ts`):** schema/prototype-pollution/prompt-injection/tool-directive blocking, `block`/`redact`/`quarantine`/`approval_required` modes, cross-project/cross-tenant/cross-task restoration rejection, forged-placeholder rejection, post-restore protected-value checks, end-to-end `ProviderGatewayService` + `OutputFirewallService` blocking/restoration, `ES256`/`RS256` attestation verification across all 4 hardware platforms with ephemeral keys, fail-closed rejection of invalid/stale/debug/untrusted attestation before inner KEK access, and `local_trusted_process` unattested posture reporting.
- **Unverified / remaining outside this sandbox:**
  - No physical TEE hardware (Intel TDX, AMD SEV-SNP, AWS Nitro Enclaves, NVIDIA CC) or cloud attestation root CA exists in this environment; hardware quote parsing/endorsement verification against vendor PKI must be wired when targeting a specific TEE deployment.
  - `npm run typecheck` (`tsc --noEmit`) and live PostgreSQL / KMS / S3 / provider checks remain unverified locally.
  - Next roadmap phases (**Phase 7 — Research evaluation**, **Phase 8 — Governance**, **Phase 9 — API & SDK**, **Phase 10 — UI**, **Phase 11 — Operations**, **Phase 12 — Introspective reference client**) are not implemented yet.

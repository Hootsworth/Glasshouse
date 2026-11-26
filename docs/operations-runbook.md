# Operations Runbook (Phase 11)

## Environment Configuration & Fail-Closed Boot (`src/ops/config.ts`, `src/ops/bootstrap.ts`)

`parseRuntimeConfig(env)` validates deployment settings and refuses to boot when required production safeguards are missing:

- **`development`**: Allows `GLASSHOUSE_ALLOW_IN_MEMORY_ADAPTERS=true` and `local_trusted_process` posture when `createLocalRuntime()` is used for local verification.
- **`staging` / `production`**:
  - Rejects `GLASSHOUSE_ALLOW_IN_MEMORY_ADAPTERS=true` (also enforced by `createLocalRuntime()`).
  - Requires `GLASSHOUSE_DATABASE_URL`, `GLASSHOUSE_KMS_KEY_NAME`, `GLASSHOUSE_OBJECT_STORE_BUCKET`, and `GLASSHOUSE_METRICS_TOKEN`.
  - Requires HTTPS `GLASSHOUSE_PUBLIC_BASE_URL` in `production`.
  - Rejects `GLASSHOUSE_DEPLOYMENT_POSTURE=local_trusted_process` when `GLASSHOUSE_REQUIRE_ATTESTATION=true`.
- Use `summarizeRuntimeConfig(config)` for operational diagnostics; raw database credentials, KMS tokens, and bearer secrets are never returned.

## Observability, Readiness, and Quotas (`src/ops/metrics.ts`, `src/ops/cost-guard.ts`)

- **`GET /healthz`**: Unauthenticated process liveness check returning `200`.
- **`GET /readyz`**: Runs configured `ReadinessProbe` checks with strict timeouts (`ReadinessChecker`) returning `200` (`ready`) or `503` (`degraded`) with sanitized check details.
- **`GET /metrics`**: Fail-closed Prometheus exposition requiring `metricsBearerToken` and constant-time Bearer token validation (`timingSafeEqual`); returns `404` if unconfigured or `401` on invalid/missing token. Only allowlisted label keys (`method`, `path_template`, `status_class`, `decision`, `action`, `check`) are accepted by `MetricsRegistry`.
- **`TenantBudgetGuard`**: Enforces per-project task, token, and estimated spend ceilings on `POST /v1/projects/:projectId/tasks/execute`, returning `429 budget_exceeded` and incrementing `glasshouse_budget_denials_total` before dispatching external AI calls.

## Retention Sweeps & Backup Recovery (`src/ops/lifecycle.ts`)

1. **Scheduled Retention & Mapping Sweep**: Run `MaintenanceRunner.runSweep(context)` to purge expired temporary pseudonym mappings and execute `GovernanceService.executeAssetDeletion` for non-deleted assets whose `retentionDays` window has elapsed.
2. **Backup Integrity Verification**: Before restoring any snapshot, call `verifyBackupIntegrity(manifest, observedChecksums, now)` to confirm encryption flag, KMS key references, artifact SHA-256 checksums, and RPO freshness.
3. **Tombstone Replay After Restore**: Call `planTombstoneReplay(restoredAssetIds, completedDeletionJobs)` after database restore so assets deleted after the snapshot timestamp are re-tombstoned and object deletion is re-applied rather than resurrected.

## Live Verification Status

- Tested locally with in-memory adapters and unit tests in `test/ops.test.ts`.
- Not yet wired or verified against a live PostgreSQL instance, production KMS, S3 bucket, Prometheus scraper, WAF/TLS edge, or automated restore drills.

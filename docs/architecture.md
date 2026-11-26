# Glasshouse Architecture

**Status:** Initial architecture for an empty repository  
**Decision date:** 2026-11-20  
**Scope:** Establish the boundaries and security assumptions before implementation. This is a target architecture, not evidence that these controls are implemented or certified.

## 1. System architecture

Start as a **TypeScript modular monolith** with explicit domain boundaries. This keeps deployment and local development tractable while allowing ingestion, task execution, and provider adapters to be split into separate services when load or isolation requirements justify it.

```mermaid
flowchart LR
  UI[Web application]
  SDK[TypeScript SDK / external clients]
  API[API and identity boundary]
  Policy[Policy and authorization]
  Vault[Asset vault]
  Intel[Ingestion and IP intelligence]
  Disclosure[Task and disclosure engine]
  Gateway[Provider gateway]
  Firewall[Output firewall and reconstruction]
  Audit[Audit and operations]
  DB[(PostgreSQL)]
  Objects[(Encrypted object storage)]
  KMS[KMS / envelope key service]
  Queue[Job queue]
  Providers[External or self-hosted providers]

  UI --> API
  SDK --> API
  API --> Policy
  API --> Vault
  API --> Disclosure
  Vault --> Objects
  Vault --> KMS
  Intel --> Queue
  Intel --> DB
  Disclosure --> DB
  Disclosure --> Gateway
  Gateway --> Providers
  Gateway --> Firewall
  Firewall --> Disclosure
  API --> Audit
  Policy --> DB
  Vault --> DB
```

### Runtime choices

- **Application/API:** TypeScript on Node.js, HTTP API and web UI in one repository. Keep domain modules independent of the web framework.
- **Persistence:** PostgreSQL for tenant-scoped metadata, policies, jobs, knowledge units, mappings, and audit events. Enforce tenant/project boundaries in service authorization and, where deployment configuration permits, PostgreSQL row-level security.
- **Private assets:** S3-compatible object storage with server-side encryption plus application envelope encryption for asset content. Keep ciphertext and encryption metadata separate from key-encryption keys. Local development uses a compatible local object store or an isolated filesystem adapter.
- **Keys:** Cloud KMS in deployed environments; a clearly marked local development key provider only for local use. Per-project data-encryption keys are wrapped by a KMS-managed key. Rotation rewraps data keys; it does not silently re-encrypt or change content.
- **Asynchronous work:** A queue for parsing, classification, and long-running tasks. Start with a PostgreSQL-backed queue or a small deployable queue adapter; make job handlers idempotent and retry-safe.
- **Observability:** Structured operational events with allowlisted fields. No prompt, asset text, model response, mapping, credential, or key material in default logs.
- **Deployment:** One web/API deployment, worker deployment, managed PostgreSQL, object storage, KMS, and queue. Separate worker identity and network egress controls. Introduce service separation only for a measurable isolation or scaling need.

## 2. Service and module boundaries

1. **Identity and API:** Authentication, sessions, API tokens, input validation, rate limits, request IDs, and public API versioning. All authorization decisions are server-side.
2. **Organizations and policy:** Membership, role grants, policy inheritance, provider/model allowlists, data residency, retention, disclosure ceiling, approval gates, and revocation.
3. **Private Asset Vault:** Upload lifecycle, content-type and size validation, quarantine, encryption, versions, retention, deletion requests, and access checks. Uploaded files are data, never executable input.
4. **Ingestion and Asset Intelligence:** Sandboxed parsers behind a processor registry; normalized source-located units; deterministic rules and optional local classifiers. Parser workers have no provider credentials and restricted network access.
5. **Knowledge representation:** Entities, attributes, relationships, dependencies, events, constraints, provenance spans, confidence, sensitivity labels, and derived artifacts. Embeddings, if added, are sensitive derived data and inherit source permissions and deletion rules.
6. **Task and Adaptive Disclosure:** Task typing, relevant-context selection, policy resolution, transformation planning, leakage-risk heuristics, utility constraints, and fail-closed insufficient-context outcomes. Transformations are explicitly labeled as heuristic, not privacy guarantees.
7. **Provider Gateway:** Provider-neutral request/response contract, server-side credentials, provider registry, routing against policy and capability, timeouts, retries that do not widen disclosure, and provider-specific terms/configuration records.
8. **Output Firewall and Reconstruction:** Treat provider output as untrusted. Validate schema, scan protected values and prompt-injection/tool directives, then block, redact, quarantine, or require approval. Restore only task-authorized placeholders using project-scoped mappings.
9. **Audit and lifecycle:** Append-only metadata events, retention enforcement, temporary mapping expiry, deletion workflows, export, backup procedures, and privacy-preserving operational metrics.
10. **SDK and reference integration:** TypeScript SDK over the public API. Introspective is a separate example client and must not depend on internal modules.

## 3. Data flow

1. Authenticate principal and resolve organization, project, roles, policy inheritance, and asset permissions.
2. Validate upload metadata and limits; quarantine bytes and scan them before parsing. Record a content digest and version without treating the digest as proof that data is safe.
3. Parse in a constrained worker. Persist source-linked knowledge units and classification evidence. Unsupported or malformed files fail closed; parsers do not execute file content or follow embedded links.
4. For a task, classify the operation, retrieve only authorized relevant units, and calculate the effective policy (organization → project → asset → task, with the most restrictive applicable rule winning).
5. Construct a disclosure plan at or below the configured ceiling. Keep pseudonym mappings and original source material inside the trusted boundary. If the plan cannot meet policy and the task's minimum utility conditions, return an insufficient-authorized-information result.
6. Run deterministic outbound checks and record a metadata-only decision. Only then route to an allowed provider. The provider sees the exact transformed payload; ordinary external API inference is not confidential computation.
7. Treat the response as untrusted, inspect it, and apply configured block/redact/quarantine/approval behavior. Restore authorized references locally, then perform a final protected-value check.
8. Return result plus a disclosure receipt. Emit an audit event without raw content. Delete temporary mappings and buffers according to retention rules.

## 4. Security boundaries and trust assumptions

### Boundaries

- **Client ↔ API:** TLS, authenticated identity, request validation, abuse controls. The client and browser are not trusted to enforce policy.
- **Tenant ↔ tenant:** Organization/project-scoped authorization on every operation; database constraints/RLS provide defense in depth, not a replacement for service checks.
- **Web/API ↔ workers:** Narrow job payloads by identifier, authenticated service identity, least-privilege access, and no parser-worker provider secrets.
- **Application ↔ database/object storage/KMS:** Private network paths where available, separate service identities, encrypted transport, least privilege, and audited key operations.
- **Trusted Glasshouse environment ↔ external provider:** Explicit disclosure boundary. Provider receives and can process the transmitted transformed payload under its own applicable configuration and terms.
- **Operations and backups:** Operators, telemetry systems, backup administrators, and cloud control planes are privileged trust domains requiring access controls and retention procedures.

### Assumptions and limits

- The deployment host, kernel, cloud control plane, KMS, and authorized application operators are trusted within their documented roles; a compromised host may expose plaintext during processing.
- Encryption at rest protects stored ciphertext from some storage-layer exposure, not a running authorized application or provider receiving plaintext.
- Pseudonymization, summaries, embeddings, and synthetic twins can leak or be re-identified. No transformation is assumed non-reconstructable.
- Provider retention/training/ZDR properties are provider-, model-, account-, region-, and contract-specific. Registry values require evidence and configuration; unknown is not equivalent to zero retention.
- TLS protects transport, not the provider from seeing payload content.
- Confidential compute is an optional deployment mode with hardware, firmware, runtime, measurement, and attestation trust assumptions. Attestation is required before sensitive key release; unsupported evidence fails closed.
- Application-level deletion cannot by itself prove immediate erasure from immutable backups or provider systems. Those timelines and residual copies must be disclosed.

## 5. Database design (initial logical schema)

All records carry immutable IDs and timestamps; tenant-owned rows carry `organization_id` and relevant `project_id`, with composite foreign keys to prevent cross-scope references.

- `users`, `organizations`, `memberships(user_id, organization_id, role, status)`
- `projects(id, organization_id, name, policy_id, retention_config)`
- `assets(id, organization_id, project_id, owner_id, type, classification, status, object_key, wrapped_dek, key_version, retention_config, version, checksum, created_at, deleted_at)`
- `asset_versions(asset_id, version, object_key, wrapped_dek, parser_status, created_at)`
- `knowledge_units(id, organization_id, project_id, asset_id, version, kind, normalized_data, sensitivity, confidence, source_locator, provenance, created_at)`
- `knowledge_edges(id, project_id, source_unit_id, relation, target_unit_id, confidence, provenance)`
- `policies(id, scope_type, scope_id, version, rules_json, created_by, created_at)`
- `tasks(id, organization_id, project_id, requester_id, status, operation, policy_version, provider_id, model_id, disclosure_level, decision_code, created_at, completed_at)`
- `disclosure_receipts(id, task_id, transformation_types, categories_used, categories_withheld, validation_result, metadata_json)`; never store raw transformed content here.
- `temporary_mappings(task_id, project_id, mapping_ciphertext, expires_at)` with access only to reconstruction code and short TTL.
- `provider_configs(id, organization_id, provider, model_allowlist, secret_reference, region, terms_evidence, retention_claim, training_claim, zdr_evidence, enabled)`; secrets are external references, not database plaintext.
- `api_tokens(id, organization_id, token_hash, scopes, expires_at, revoked_at)`; persist token hashes only.
- `audit_events(id, organization_id, project_id, actor_id, action, resource_ref, policy_version, metadata, occurred_at)`; append-only and content-free.
- `idempotency_records`, `webhook_endpoints`, `webhook_deliveries`, and `deletion_jobs` as API and lifecycle needs are implemented.

Policy JSON must be schema-versioned and validated. Avoid storing sensitive content in indexes, database error messages, queue metadata, analytics dimensions, or audit payloads.

## 6. AI provider integration strategy

Define a provider interface for capabilities, model metadata, structured generation, cancellation/timeouts, and usage metadata. Implement adapters independently. Credentials are retrieved server-side from a secret manager and never serialized to browser-facing responses. Routing first filters by policy (provider/model, region, capability, retention requirements), then optimizes allowed candidates by latency/cost/performance. Provider unavailability must not cause a fallback that exceeds policy. Provider registry evidence is dated and configuration-specific. Initial provider rollout should require two maintained adapters and contract tests with stub transports; live-provider tests are opt-in and must not use real sensitive customer data.

## 7. Threat model (STRIDE + attack trees)

| Threat / STRIDE | Example attack path | Primary controls | Residual risk |
|---|---|---|---|
| Spoofing | Stolen session/API token calls task API | Strong auth, hashed/revocable tokens, MFA-ready identity boundary, short sessions, scoped credentials | Credential theft and session compromise remain possible |
| Tampering | Tenant changes asset/task IDs or policy payload | Server-derived scope, schema validation, policy versioning, transaction boundaries, integrity checks | Application bugs or privileged database operator |
| Repudiation | User denies approving original-content disclosure | Immutable metadata audit event, policy snapshot/version, explicit approval record | Audit administrator or infrastructure compromise |
| Information disclosure | Cross-project query, logs, backups, provider retention, semantic reconstruction | Scoped access/RLS, encryption, allowlisted logs, output firewall, disclosure ceiling, documented provider terms | Inference and authorized-provider exposure cannot be eliminated |
| Denial of service | Parser bombs, huge uploads, request floods, expensive repeated tasks | Size/time/CPU limits, sandboxing, rate/cost controls, queue quotas, cancellation | Distributed abuse and provider outages |
| Elevation of privilege | Malicious tenant exploits worker or role bug | Least privilege, isolated workers, server-side RBAC, dependency scanning, reviewable audit | Zero-days and compromised runtime |

Attack-tree roots and branches:

1. **Exfiltrate a protected asset:** compromise credentials → access asset; exploit IDOR → cross-project retrieval; upload parser exploit → worker escape; poison prompts/documents → coax disclosure; compromise logs/backups; induce provider payload expansion. Mitigate each path at identity, isolation, parser, policy, outbound validation, and retention boundaries.
2. **Reconstruct protected IP from outputs:** collect repeated task outputs → correlate pseudonyms/relationships → infer identity or secret; exploit unique passages or embeddings; induce output to repeat original text. Mitigate through cumulative disclosure budgets where configured, query controls, transformation-risk checks, deterministic output matching, and human approval for high-risk disclosures. These reduce risk but cannot prove non-reconstruction.
3. **Cross-tenant compromise:** malicious tenant submits crafted identifiers or files → exploit authorization/query/parser flaw → read another tenant's rows or objects. Mitigate composite scope constraints, per-operation authorization, storage prefixes/access checks, RLS defense-in-depth, and adversarial isolation tests.
4. **Abuse provider credentials:** steal runtime secret or exploit SSRF/tool path → invoke provider outside policy. Mitigate secret manager, egress allowlists, no user-controlled provider URL without SSRF defense, scoped credentials, spend limits, and revocation.
5. **Exploit provider output:** malicious response embeds protected data, external instructions, malformed structures, or restoration tokens → downstream disclosure/action. Treat output as data, reject unapproved tool directives, validate schema and protected values, and keep reconstruction mappings scoped and short-lived.

Threat actors include malicious providers, compromised provider credentials, malicious tenants, prompt-injection authors, external inference attackers, compromised dependencies, insiders, and backup/log operators. The model assumes adversaries can observe multiple transformed requests and outputs when they control or compromise a provider.

## 8. Encryption and confidential computing

- TLS 1.2+ (prefer TLS 1.3) on network connections; private transport for internal service links where available.
- Envelope encryption using a maintained AEAD implementation from a vetted library; fresh nonces, authenticated metadata, explicit versioning, and no custom cryptography.
- Data-encryption keys scoped per project (or narrower when justified); wrapped by KMS key-encryption keys. Key rotation and destruction procedures are auditable.
- Keep key material out of source, logs, databases in plaintext, crash dumps, and frontend bundles. Local development keys are non-production and clearly isolated.
- Evaluate TDX, SEV-SNP, Nitro Enclaves, and NVIDIA confidential computing against deployment needs before choosing a target. Attestation validates evidence and expected measurements before narrowly scoped key release. No specialized hardware means local development uses the ordinary trusted-process model, not a simulated enclave claim.
- External API mode and attested confidential inference mode are distinct. A Glasshouse TEE does not hide data already sent to a conventional provider endpoint.

## 9. Deployment architecture

```text
Internet -> WAF/rate limiter -> Web/API (private app network)
                               |-> PostgreSQL (private, backups encrypted)
                               |-> Object storage (private, envelope encrypted)
                               |-> KMS (least-privilege workload identity)
                               |-> Queue -> isolated parser/task workers
                                              |-> allowlisted provider egress
```

Use separate development, staging, and production accounts/configurations. Staging uses synthetic assets and non-production credentials. CI runs type checking, unit/integration tests, dependency/security scans, migrations checks, and build verification. Production changes use reviewed migrations and staged rollout. Health checks expose operational status without sensitive values. Backups have documented access, retention, restore tests, and deletion limitations. Disaster recovery targets (RPO/RTO) must be set by operators before production launch.

## 10. Roadmap and gates

1. **Phase 1 — Security foundation:** choose runtime framework; identity/RBAC and tenant/project model; policy evaluator; metadata-only audit; secret handling; encrypted asset interface; threat model; isolation, authorization, logging, and crypto tests. Gate: deny-by-default scope checks and no raw-content default logging verified.
2. **Phase 2 — IP intelligence:** safe ingestion adapters, source locators, structured units/relationships, configurable deterministic classifiers, adversarial parser/classification tests. Gate: provenance and failure behavior verified for each supported format.
3. **Phase 3 — Adaptive disclosure:** operation taxonomy, transformation interface, policy-bounded plans, pseudonym map vault, insufficient-information path, disclosure receipt. Gate: no automatic policy escalation and per-task representations differ as expected.
4. **Phase 4 — Provider gateway:** provider contract and at least two adapters, registry evidence, routing, secret references, contract tests. Gate: outbound transformations and fail-closed routing verified.
5. **Phase 5 — Output firewall:** deterministic protected-value checks, response schemas, local authorized reconstruction, block/quarantine/approval actions. Gate: cross-project restore and invalid output rejected.
6. **Phase 6 — Confidential computing:** documented deployment modes, evidence verification and key-release policy for selected hardware. Gate: unsupported/invalid attestation fails closed; local development remains available.
7. **Phase 7 — Research evaluation:** reproducible synthetic/public datasets, baselines, attack harness, utility/leakage metrics and limitations. Gate: no fabricated benchmark claims.
8. **Phase 8 — Governance:** policy inheritance, admin controls, audit access, lifecycle jobs, deletion/export/rotation workflows. Gate: precedence and deletion behavior tested.
9. **Phase 9 — API and SDK:** versioned endpoints, auth, idempotency, pagination, rate limiting, webhooks, OpenAPI, TypeScript SDK. Gate: SDK examples execute against the API.
10. **Phase 10 — UI:** dashboard, asset workspace, policy center, task transparency, developer surface. Gate: all controls reflect server-enforced policy.
11. **Phase 11 — Operations:** deployment environments, CI/CD, observability, backup/restore, rate/cost controls, security scans. Gate: operational runbooks and recovery procedures demonstrated.
12. **Phase 12 — Introspective reference client:** public API/SDK-only screenplay workflow and disclosure preview. Gate: no private implementation dependency and user authorization is explicit.

Each phase starts with code and dependency review and ends with tests, type/lint/security checks, acceptance review, documentation, and an unresolved-issues record. A failed critical security gate blocks dependent phases.

## Known open decisions

- Select the web framework and hosting target when adding the application scaffold; prefer an adapter boundary over early vendor lock-in.
- Select a managed queue and object store with deployment requirements and cost in hand.
- Define measurable utility thresholds per task/domain; there is no universal threshold or single privacy score.
- Define legal review, provider contract evidence, regional residency requirements, backup expiry, and operational RPO/RTO before production use.
- A repository implementation alone cannot establish compliance certification, provider-side deletion, or resistance to a compromised runtime.

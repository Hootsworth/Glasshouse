# Web UI Console & Introspective Reference Client (Phases 10 & 12)

## Phase 10 — Server-Authoritative Web UI (`src/ui/`)

- **Console Shell (`src/ui/render.ts`)**: Serves `/ui`, `/ui/styles.css`, and `/ui/app.js` with strict Content Security Policy (`default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`), zero inline scripts/styles, zero `innerHTML`/`eval`, `escapeHtml()` output encoding, and in-memory bearer token handling (never written to `localStorage` or `sessionStorage`).
- **Role-Authoritative UI State (`src/ui/console.ts`, `GET /v1/projects/:projectId/ui-state`)**:
  - Computes `UiCapabilities` strictly from current live project membership (`owner`, `administrator`, `developer`, `analyst`, `viewer`).
  - Displays the explicit deployment posture badge and `HEURISTIC_DISCLOSURE_NOTICE`.
  - Exposes only content-free asset summaries, redacted provider summaries, masked webhook previews, and resolved policy decisions — never raw uploaded bytes, DEKs, or webhook signing secrets.

## Phase 12 — Introspective Reference Client (`src/reference-client/`)

- **SDK-Only Boundary (`src/reference-client/screenplay-workflow.ts`)**: `ScreenplayWorkflowClient` imports solely from `../sdk/client.ts` (and `node:crypto`) with zero direct imports of security, vault, gateway, governance, or persistence internals.
- **Explicit Authorization Gate**: `prepareAndPreview()` and `executeAuthorizedAnalysis()` fail closed with `ScreenplayAuthorizationError` unless `UserAuthorizationGrant` sets `explicitConfirmation: true`, names a non-empty `grantedBy`, includes the target operation in `approvedOperations`, and approves a disclosure ceiling at or above the requested level.
- **Disclosure Preview Before AI Call**: Uploads, scans, ingests, and resolves/evaluates the effective policy first, returning a `ScreenplayDisclosurePreview` before invoking `sdk.executeTask()` with an explicit `Idempotency-Key` and fetching the content-free receipt via `sdk.getTaskReceipt()`.

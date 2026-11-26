import { randomUUID, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { ApiTokenService } from "../security/api-tokens.ts";
import { requireCurrentProjectRole } from "../security/authorization.ts";
import type { OperationalLogger } from "../security/logger.ts";
import {
  MembershipPolicyError,
  type AdminMembershipRepository,
  type MembershipAdminService,
} from "../security/membership-admin.ts";
import { resolvePolicy } from "../security/policy.ts";
import type { SessionService } from "../security/sessions.ts";
import {
  AuthorizationError,
  type DisclosureLevel,
  type DisclosurePolicy,
  type PolicyAtLayer,
  type PolicyLayer,
  type Principal,
  type Role,
} from "../security/types.ts";
import {
  DisclosureError,
  OPERATION_SPECS,
  type HumanApprovalRecord,
  type TaskOperation,
} from "../disclosure/types.ts";
import { ProviderGatewayError } from "../gateway/types.ts";
import type { ExecuteTaskInput, ProviderGatewayService, ProviderRoutingOverrides } from "../gateway/service.ts";
import type { IntelligenceService } from "../intelligence/service.ts";
import {
  ClassificationError,
  ParserError,
  SENSITIVITY_RANK,
  type KnowledgeQueryFilter,
  type KnowledgeUnitKind,
  type SensitivityLevel,
} from "../intelligence/types.ts";
import type { AssetVaultService } from "../vault/service.ts";
import {
  assertSafeIdentifier,
  AssetIntegrityError,
  AssetNotFoundError,
  AssetStateError,
  AssetValidationError,
  MalwareScanError,
  ObjectStoreError,
} from "../vault/types.ts";
import {
  GovernanceError,
  type AuditQueryFilter,
  type PolicyScopeType,
  type PublishPolicyInput,
} from "../governance/types.ts";
import type { GovernanceService } from "../governance/service.ts";
import type { TenantBudgetGuard } from "../ops/cost-guard.ts";
import type { MetricsRegistry, ReadinessChecker } from "../ops/metrics.ts";
import { buildProjectUiState } from "../ui/console.ts";
import {
  renderConsoleClientJs,
  renderConsoleCss,
  renderConsoleHtml,
  UI_CSP_HEADER,
} from "../ui/render.ts";
import {
  DEFAULT_MAX_UPLOAD_BYTES,
  HARD_MAX_UPLOAD_BYTES,
} from "../vault/validation.ts";
import {
  assertValidIdempotencyKey,
  computeRequestFingerprint,
  DEFAULT_IDEMPOTENCY_TTL_MS,
  IdempotencyError,
  type IdempotencyStore,
} from "./idempotency.ts";
import {
  paginateCursorItems,
  PaginationError,
  parsePaginationQuery,
} from "./pagination.ts";
import type { RateLimiter } from "./rate-limit.ts";
import {
  SUPPORTED_WEBHOOK_EVENTS,
  WebhookError,
  type WebhookEventType,
  type WebhookService,
} from "./webhooks.ts";

export interface HttpRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Readonly<Record<string, string | undefined>>;
  readonly body: Uint8Array;
  readonly remoteKey?: string;
}

export interface HttpResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
}

export interface GlasshouseHttpAppOptions {
  readonly apiTokens: ApiTokenService;
  readonly sessions: SessionService;
  readonly memberships: AdminMembershipRepository;
  readonly membershipAdmin: MembershipAdminService;
  readonly vault: AssetVaultService;
  readonly intelligence?: IntelligenceService;
  readonly gateway?: ProviderGatewayService;
  readonly governance?: GovernanceService;
  readonly idempotencyStore?: IdempotencyStore;
  readonly webhooks?: WebhookService;
  readonly readinessChecker?: ReadinessChecker;
  readonly metrics?: MetricsRegistry;
  readonly metricsBearerToken?: string;
  readonly budgetGuard?: TenantBudgetGuard;
  readonly uiConfig?: {
    readonly enabled: boolean;
    readonly deploymentPosture: string;
    readonly version?: string;
  };
  readonly logger: OperationalLogger;
  readonly rateLimiter: RateLimiter;
  readonly maxBodyBytes?: number;
  readonly now?: () => Date;
}

export interface NodeHttpServerOptions {
  readonly maxBodyBytes?: number;
  readonly requestTimeoutMs?: number;
  readonly headersTimeoutMs?: number;
}

type AuthenticatedActor =
  | {
      readonly kind: "session";
      readonly sessionId: string;
      readonly organizationId: string;
      readonly userId: string;
    }
  | {
      readonly kind: "token";
      readonly tokenId: string;
      readonly organizationId: string;
      readonly userId: string;
      readonly scopes: readonly string[];
    };

class HttpRequestError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "HttpRequestError";
    this.status = status;
    this.code = code;
  }
}

const MAX_JSON_BODY_BYTES = 64 * 1024;
const VALID_ROLES = new Set<string>(["owner", "administrator", "developer", "analyst", "viewer"]);
const VALID_LAYERS = new Set<string>(["organization", "project", "asset", "task"]);
const VALID_DISCLOSURES = new Set<string>([
  "structural",
  "abstracted",
  "pseudonymized",
  "selective",
  "original",
]);

const VALID_UNIT_KINDS = new Set<string>([
  "section",
  "passage",
  "code_block",
  "record",
  "attribute",
  "entity",
  "event",
  "constraint",
]);

/**
 * Framework-agnostic HTTP API router enforcing bearer authentication, token scopes,
 * rate limits, security response headers, sanitized error responses, and allowlisted logs.
 */
export class GlasshouseHttpApp {
  private readonly apiTokens: ApiTokenService;
  private readonly sessions: SessionService;
  private readonly memberships: AdminMembershipRepository;
  private readonly membershipAdmin: MembershipAdminService;
  private readonly vault: AssetVaultService;
  private readonly intelligence: IntelligenceService | undefined;
  private readonly gateway: ProviderGatewayService | undefined;
  private readonly governance: GovernanceService | undefined;
  private readonly idempotencyStore: IdempotencyStore | undefined;
  private readonly webhooks: WebhookService | undefined;
  private readonly readinessChecker: ReadinessChecker | undefined;
  private readonly metrics: MetricsRegistry | undefined;
  private readonly metricsBearerToken: string | undefined;
  private readonly budgetGuard: TenantBudgetGuard | undefined;
  private readonly uiConfig:
    | {
        readonly enabled: boolean;
        readonly deploymentPosture: string;
        readonly version?: string;
      }
    | undefined;
  private readonly logger: OperationalLogger;
  private readonly rateLimiter: RateLimiter;
  private readonly maxBodyBytes: number;
  private readonly now: () => Date;

  constructor(options: GlasshouseHttpAppOptions) {
    const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_UPLOAD_BYTES;
    if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1 || maxBodyBytes > HARD_MAX_UPLOAD_BYTES) {
      throw new Error("HTTP maxBodyBytes is outside allowed bounds");
    }

    this.apiTokens = options.apiTokens;
    this.sessions = options.sessions;
    this.memberships = options.memberships;
    this.membershipAdmin = options.membershipAdmin;
    this.vault = options.vault;
    this.intelligence = options.intelligence;
    this.gateway = options.gateway;
    this.governance = options.governance;
    this.idempotencyStore = options.idempotencyStore;
    this.webhooks = options.webhooks;
    this.readinessChecker = options.readinessChecker;
    this.metrics = options.metrics;
    this.metricsBearerToken = options.metricsBearerToken;
    this.budgetGuard = options.budgetGuard;
    this.uiConfig = options.uiConfig;
    this.logger = options.logger;
    this.rateLimiter = options.rateLimiter;
    this.maxBodyBytes = maxBodyBytes;
    this.now = options.now ?? (() => new Date());
  }

  async handle(request: HttpRequest): Promise<HttpResponse> {
    const requestId = randomUUID();
    const startMs = this.now().getTime();
    const method = request.method.trim().toUpperCase();
    const pathname = extractPathname(request.url);
    const segments = splitSegments(pathname);

    let pathTemplate = "/unmatched";
    let actor: AuthenticatedActor | undefined;
    let projectIdForLog: string | undefined;
    let errorCategory: string | undefined;
    let response: HttpResponse | undefined;

    try {
      if (method === "GET" && pathname === "/healthz") {
        pathTemplate = "/healthz";
        response = jsonResponse(200, requestId, { status: "ok", service: "glasshouse" });
        return response;
      }

      if (method === "GET" && pathname === "/readyz") {
        pathTemplate = "/readyz";
        if (!this.readinessChecker) {
          response = jsonResponse(200, requestId, {
            status: "ready",
            checkedAt: this.now().toISOString(),
            checks: [],
          });
          return response;
        }
        const report = await this.readinessChecker.checkAll();
        response = jsonResponse(report.status === "ready" ? 200 : 503, requestId, report);
        return response;
      }

      if (method === "GET" && pathname === "/metrics") {
        pathTemplate = "/metrics";
        if (!this.metrics || !this.metricsBearerToken) {
          errorCategory = "not_found";
          response = errorResponse(404, requestId, "not_found", "Metrics endpoint unavailable");
          return response;
        }
        if (!matchesBearerSecret(getHeader(request.headers, "authorization"), this.metricsBearerToken)) {
          errorCategory = "unauthenticated";
          response = errorResponse(401, requestId, "unauthenticated", "Metrics authentication required");
          return response;
        }
        response = {
          status: 200,
          headers: {
            ...securityHeaders(requestId),
            "content-type": "text/plain; version=0.0.4; charset=utf-8",
          },
          body: Buffer.from(this.metrics.renderPrometheusMetrics(), "utf8"),
        };
        return response;
      }

      if (method === "GET" && this.uiConfig?.enabled && pathname === "/ui") {
        pathTemplate = "/ui";
        response = uiAssetResponse(
          requestId,
          "text/html; charset=utf-8",
          renderConsoleHtml({
            deploymentPosture: this.uiConfig.deploymentPosture,
            version: this.uiConfig.version ?? "1.0.0-local",
          }),
        );
        return response;
      }

      if (method === "GET" && this.uiConfig?.enabled && pathname === "/ui/styles.css") {
        pathTemplate = "/ui/styles.css";
        response = uiAssetResponse(requestId, "text/css; charset=utf-8", renderConsoleCss());
        return response;
      }

      if (method === "GET" && this.uiConfig?.enabled && pathname === "/ui/app.js") {
        pathTemplate = "/ui/app.js";
        response = uiAssetResponse(
          requestId,
          "application/javascript; charset=utf-8",
          renderConsoleClientJs(),
        );
        return response;
      }

      if (request.body.byteLength > this.maxBodyBytes) {
        pathTemplate = "/v1/payload-too-large";
        errorCategory = "payload_too_large";
        response = errorResponse(413, requestId, "payload_too_large", "Request body exceeds maximum size");
        return response;
      }

      if (segments[0] !== "v1") {
        errorCategory = "not_found";
        response = errorResponse(404, requestId, "not_found", "Route not found");
        return response;
      }

      actor = await this.authenticate(request.headers);

      const rateKey = actor
        ? `principal:${actor.organizationId}:${actor.userId}`
        : `remote:${sanitizeRemoteKey(request.remoteKey)}`;
      const limit = await this.rateLimiter.check(rateKey, this.now().getTime());
      if (!limit.allowed) {
        pathTemplate = "/v1/rate-limited";
        errorCategory = "rate_limit_exceeded";
        response = errorResponse(
          429,
          requestId,
          "rate_limit_exceeded",
          "Too many requests",
          limit.retryAfterSeconds === undefined
            ? undefined
            : { "retry-after": String(limit.retryAfterSeconds) },
        );
        return response;
      }

      if (!actor) {
        pathTemplate = "/v1/unauthenticated";
        errorCategory = "unauthenticated";
        response = errorResponse(401, requestId, "unauthenticated", "Authentication required");
        return response;
      }

      const idempotencyKey =
        method === "POST" ? getHeader(request.headers, "idempotency-key") : undefined;
      let idempotencyStarted = false;
      if (idempotencyKey !== undefined && this.idempotencyStore) {
        assertValidIdempotencyKey(idempotencyKey);
        const requestHash = computeRequestFingerprint(
          method,
          pathname,
          Buffer.from(request.body).toString("base64"),
        );
        const idempResult = await this.idempotencyStore.beginRequest({
          organizationId: actor.organizationId,
          actorUserId: actor.userId,
          method,
          path: pathname,
          idempotencyKey,
          requestHash,
          now: this.now(),
          ttlMs: DEFAULT_IDEMPOTENCY_TTL_MS,
        });
        if (idempResult.kind === "conflict") {
          throw new IdempotencyError(
            "payload_conflict",
            "Idempotency-Key reused with different request payload",
          );
        }
        if (idempResult.kind === "in_progress") {
          throw new IdempotencyError(
            "request_in_progress",
            "A request with this Idempotency-Key is already in progress",
          );
        }
        if (idempResult.kind === "replay") {
          pathTemplate = pathname;
          response = {
            status: idempResult.response.statusCode,
            headers: {
              ...idempResult.response.headers,
              "x-request-id": requestId,
              "x-idempotent-replay": "true",
            },
            body: Buffer.from(idempResult.response.body, "utf8"),
          };
          return response;
        }
        idempotencyStarted = true;
      }

      try {
        const routeResult = await this.dispatchV1(request, method, segments, actor, requestId);
        pathTemplate = routeResult.pathTemplate;
        projectIdForLog = routeResult.projectId;
        response = routeResult.response;
        if (idempotencyStarted && idempotencyKey !== undefined && this.idempotencyStore) {
          await this.idempotencyStore.completeRequest({
            organizationId: actor.organizationId,
            actorUserId: actor.userId,
            method,
            path: pathname,
            idempotencyKey,
            response: {
              statusCode: response.status,
              headers: response.headers,
              body: response.body.toString("utf8"),
            },
          });
        }
      } catch (routeError) {
        if (idempotencyStarted && idempotencyKey !== undefined && this.idempotencyStore) {
          await this.idempotencyStore.abortRequest({
            organizationId: actor.organizationId,
            actorUserId: actor.userId,
            method,
            path: pathname,
            idempotencyKey,
          });
        }
        throw routeError;
      }
      if (response.status >= 400) {
        errorCategory = `http_${response.status}`;
      }
      return response;
    } catch (error) {
      const mapped = mapError(error, requestId);
      errorCategory = mapped.code;
      response = mapped.response;
      return response;
    } finally {
      const statusCode = response?.status ?? 500;
      const durationMs = Math.max(0, this.now().getTime() - startMs);
      if (this.metrics) {
        const statusClass = `${Math.floor(statusCode / 100)}xx`;
        this.metrics.incCounter("glasshouse_http_requests_total", {
          method,
          path_template: pathTemplate,
          status_class: statusClass,
        });
        this.metrics.observeDurationMs(
          "glasshouse_http_duration_ms",
          { method, path_template: pathTemplate },
          durationMs,
        );
      }
      this.logger.log({
        level: statusCode >= 500 ? "error" : statusCode >= 400 ? "warn" : "info",
        component: "http-api",
        event: "http.request.completed",
        requestId,
        ...(actor === undefined
          ? {}
          : { organizationId: actor.organizationId, actorId: actor.userId }),
        ...(projectIdForLog === undefined ? {} : { projectId: projectIdForLog }),
        method,
        pathTemplate,
        statusCode,
        durationMs,
        ...(errorCategory === undefined ? {} : { errorCategory }),
      });
    }
  }

  private async dispatchV1(
    request: HttpRequest,
    method: string,
    segments: readonly string[],
    actor: AuthenticatedActor,
    requestId: string,
  ): Promise<{ readonly pathTemplate: string; readonly projectId?: string; readonly response: HttpResponse }> {
    const timestamp = this.now();

    // /v1/auth/...
    if (segments[1] === "auth") {
      if (segments.length === 3 && segments[2] === "tokens" && method === "POST") {
        requireScope(actor, "tokens:write");
        const body = parseJsonBody(request.body);
        const scopes = parseScopes(body.scopes);
        const expiresAt = parseExpiryDate(body, timestamp);
        const principal: Principal = {
          userId: actor.userId,
          organizationId: actor.organizationId,
          projectRoles: {},
        };
        const token = await this.apiTokens.issue(principal, { scopes, expiresAt }, timestamp);
        return {
          pathTemplate: "/v1/auth/tokens",
          response: jsonResponse(201, requestId, {
            token,
            scopes,
            expiresAt: expiresAt.toISOString(),
          }),
        };
      }

      if (segments.length === 4 && segments[2] === "tokens" && method === "DELETE") {
        requireScope(actor, "tokens:write");
        const tokenId = segments[3] ?? "";
        assertSafeIdentifier(tokenId, "tokenId");
        const principal: Principal = {
          userId: actor.userId,
          organizationId: actor.organizationId,
          projectRoles: {},
        };
        const revoked = await this.apiTokens.revoke(tokenId, principal, timestamp);
        if (!revoked) {
          throw new HttpRequestError(404, "not_found", "API token not found");
        }
        return {
          pathTemplate: "/v1/auth/tokens/:tokenId",
          response: jsonResponse(200, requestId, { revoked: true, tokenId }),
        };
      }

      if (segments.length === 4 && segments[2] === "sessions" && segments[3] === "current" && method === "DELETE") {
        if (actor.kind !== "session") {
          throw new HttpRequestError(403, "session_required", "Session credential required");
        }
        const revoked = await this.sessions.revoke(
          actor.sessionId,
          actor.organizationId,
          actor.userId,
          timestamp,
        );
        return {
          pathTemplate: "/v1/auth/sessions/current",
          response: jsonResponse(200, requestId, { revoked }),
        };
      }

      throw new HttpRequestError(404, "not_found", "Route not found");
    }

    // /v1/providers
    if (this.gateway && segments.length === 2 && segments[1] === "providers" && method === "GET") {
      requireScope(actor, "providers:read");
      const providers = await this.gateway.listPublicProviderConfigs({
        organizationId: actor.organizationId,
        actorUserId: actor.userId,
        requestId,
      });
      return {
        pathTemplate: "/v1/providers",
        response: jsonResponse(200, requestId, { providers }),
      };
    }

    // /v1/projects/:projectId/...
    if (segments[1] === "projects" && segments.length >= 4) {
      const projectId = segments[2] ?? "";
      assertSafeIdentifier(projectId, "projectId");
      const actorContext = {
        organizationId: actor.organizationId,
        projectId,
        actorUserId: actor.userId,
        requestId,
      };

      // Memberships routes
      if (segments[3] === "memberships") {
        if (segments.length === 4 && method === "GET") {
          requireScope(actor, "memberships:read");
          const members = await this.membershipAdmin.listMembers(actorContext);
          return {
            pathTemplate: "/v1/projects/:projectId/memberships",
            projectId,
            response: jsonResponse(200, requestId, {
              members: members.map((member) => ({
                userId: member.userId,
                role: member.role,
                createdAt: member.createdAt.toISOString(),
              })),
            }),
          };
        }

        if (segments.length === 4 && method === "POST") {
          requireScope(actor, "memberships:write");
          const body = parseJsonBody(request.body);
          if (typeof body.userId !== "string") {
            throw new HttpRequestError(400, "invalid_input", "userId must be a string");
          }
          assertSafeIdentifier(body.userId, "userId");
          if (typeof body.role !== "string" || !VALID_ROLES.has(body.role)) {
            throw new HttpRequestError(400, "invalid_input", "Invalid project role");
          }
          const role = body.role as Role;
          await this.membershipAdmin.grantOrUpdateRole(actorContext, body.userId, role);
          return {
            pathTemplate: "/v1/projects/:projectId/memberships",
            projectId,
            response: jsonResponse(200, requestId, {
              updated: true,
              projectId,
              userId: body.userId,
              role,
            }),
          };
        }

        if (segments.length === 5 && method === "DELETE") {
          requireScope(actor, "memberships:write");
          const targetUserId = segments[4] ?? "";
          assertSafeIdentifier(targetUserId, "userId");
          const revoked = await this.membershipAdmin.revokeMembership(actorContext, targetUserId);
          if (!revoked) {
            throw new HttpRequestError(404, "not_found", "Membership not found");
          }
          return {
            pathTemplate: "/v1/projects/:projectId/memberships/:userId",
            projectId,
            response: jsonResponse(200, requestId, {
              revoked: true,
              projectId,
              userId: targetUserId,
            }),
          };
        }
      }

      // Policy evaluation route
      if (segments.length === 5 && segments[3] === "policies" && segments[4] === "evaluate" && method === "POST") {
        requireScope(actor, "policies:read");
        await requireCurrentProjectRole(
          this.memberships,
          actor.userId,
          actor.organizationId,
          projectId,
          "viewer",
        );
        const body = parseJsonBody(request.body);
        const layers = parsePolicyLayers(body.layers);
        let effectivePolicy;
        try {
          effectivePolicy = resolvePolicy(layers);
        } catch {
          throw new HttpRequestError(400, "invalid_policy", "Policy layers could not be evaluated");
        }
        return {
          pathTemplate: "/v1/projects/:projectId/policies/evaluate",
          projectId,
          response: jsonResponse(200, requestId, { effectivePolicy }),
        };
      }

      // Assets routes
      if (segments[3] === "assets") {
        if (segments.length === 4 && method === "POST") {
          requireScope(actor, "assets:write");
          const mediaType = getHeader(request.headers, "content-type") ?? "";
          const classification = getHeader(request.headers, "x-glasshouse-classification") ?? "";
          const retentionRaw = getHeader(request.headers, "x-glasshouse-retention-days");
          const retentionDays = parseRetentionHeader(retentionRaw);

          const result = await this.vault.uploadAsset(actorContext, {
            mediaType,
            classification,
            bytes: request.body,
            ...(retentionDays === undefined ? {} : { retentionDays }),
          });
          return {
            pathTemplate: "/v1/projects/:projectId/assets",
            projectId,
            response: jsonResponse(201, requestId, result),
          };
        }

        if (segments.length === 4 && method === "GET") {
          requireScope(actor, "assets:read");
          const pagination = parsePaginationQuery(parseRequestUrl(request.url));
          const allAssets = await this.vault.listAssets(actorContext);
          const page = paginateCursorItems(
            allAssets,
            (asset) => ({ sortKey: asset.createdAt.toISOString(), id: asset.id }),
            pagination,
          );
          return {
            pathTemplate: "/v1/projects/:projectId/assets",
            projectId,
            response: jsonResponse(200, requestId, {
              assets: page.items,
              ...(page.nextCursor === undefined ? {} : { nextCursor: page.nextCursor }),
            }),
          };
        }

        if (segments.length === 5 && method === "GET") {
          requireScope(actor, "assets:read");
          const assetId = segments[4] ?? "";
          const result = await this.vault.getAsset(actorContext, assetId);
          return {
            pathTemplate: "/v1/projects/:projectId/assets/:assetId",
            projectId,
            response: jsonResponse(200, requestId, result),
          };
        }

        if (segments.length === 5 && method === "DELETE") {
          requireScope(actor, "assets:delete");
          const assetId = segments[4] ?? "";
          const deleted = await this.vault.deleteAsset(actorContext, assetId);
          if (this.intelligence) {
            await this.intelligence.purgeAssetKnowledge(actorContext, assetId);
          }
          return {
            pathTemplate: "/v1/projects/:projectId/assets/:assetId",
            projectId,
            response: jsonResponse(200, requestId, { deleted }),
          };
        }

        if (segments.length === 6 && segments[5] === "versions" && method === "POST") {
          requireScope(actor, "assets:write");
          const assetId = segments[4] ?? "";
          const mediaType = getHeader(request.headers, "content-type") ?? "";
          const result = await this.vault.uploadVersion(actorContext, {
            assetId,
            mediaType,
            bytes: request.body,
          });
          return {
            pathTemplate: "/v1/projects/:projectId/assets/:assetId/versions",
            projectId,
            response: jsonResponse(201, requestId, result),
          };
        }

        if (
          segments.length === 8 &&
          segments[5] === "versions" &&
          segments[7] === "scan" &&
          method === "POST"
        ) {
          requireScope(actor, "assets:write");
          const assetId = segments[4] ?? "";
          const version = parseVersionSegment(segments[6] ?? "");
          const outcome = await this.vault.scanVersion(actorContext, { assetId, version });
          return {
            pathTemplate: "/v1/projects/:projectId/assets/:assetId/versions/:version/scan",
            projectId,
            response: jsonResponse(200, requestId, { outcome }),
          };
        }

        if (
          segments.length === 8 &&
          segments[5] === "versions" &&
          segments[7] === "content" &&
          method === "GET"
        ) {
          requireScope(actor, "assets:read");
          const assetId = segments[4] ?? "";
          const version = parseVersionSegment(segments[6] ?? "");
          const result = await this.vault.readAssetVersion(actorContext, { assetId, version });
          return {
            pathTemplate: "/v1/projects/:projectId/assets/:assetId/versions/:version/content",
            projectId,
            response: {
              status: 200,
              headers: {
                ...securityHeaders(requestId),
                "content-type": result.version.mediaType,
                "content-disposition": `attachment; filename="asset-v${result.version.version}"`,
              },
              body: result.bytes,
            },
          };
        }

        if (
          this.intelligence &&
          segments.length === 8 &&
          segments[5] === "versions" &&
          segments[7] === "ingest" &&
          method === "POST"
        ) {
          requireScope(actor, "assets:write");
          const assetId = segments[4] ?? "";
          const version = parseVersionSegment(segments[6] ?? "");
          const ingestion = await this.intelligence.ingestAssetVersion(actorContext, { assetId, version });
          return {
            pathTemplate: "/v1/projects/:projectId/assets/:assetId/versions/:version/ingest",
            projectId,
            response: jsonResponse(200, requestId, { ingestion }),
          };
        }

        if (
          this.intelligence &&
          segments.length === 8 &&
          segments[5] === "versions" &&
          segments[7] === "knowledge" &&
          method === "GET"
        ) {
          requireScope(actor, "assets:read");
          const assetId = segments[4] ?? "";
          const version = parseVersionSegment(segments[6] ?? "");
          const knowledge = await this.intelligence.listAssetKnowledge(actorContext, { assetId, version });
          return {
            pathTemplate: "/v1/projects/:projectId/assets/:assetId/versions/:version/knowledge",
            projectId,
            response: jsonResponse(200, requestId, knowledge),
          };
        }
      }

      // Project knowledge query route
      if (this.intelligence && segments.length === 4 && segments[3] === "knowledge" && method === "GET") {
        requireScope(actor, "assets:read");
        const filter = parseKnowledgeQueryFilter(request.url);
        const knowledge = await this.intelligence.queryProjectKnowledge(actorContext, filter);
        return {
          pathTemplate: "/v1/projects/:projectId/knowledge",
          projectId,
          response: jsonResponse(200, requestId, knowledge),
        };
      }

      // Phase 3 & 4 task execution and receipt routes
      if (this.gateway && segments[3] === "tasks") {
        if (segments.length === 5 && segments[4] === "execute" && method === "POST") {
          requireScope(actor, "tasks:write");
          const body = parseJsonBody(request.body);
          const executeInput = parseExecuteTaskInput(body, timestamp);
          if (this.budgetGuard) {
            const estimatedTokens = Math.max(
              250,
              Math.ceil(executeInput.instruction.length / 4) +
                (executeInput.routing?.maxOutputTokens ?? 500),
            );
            const budgetDecision = this.budgetGuard.checkAndReserve(
              actorContext.organizationId,
              actorContext.projectId,
              estimatedTokens,
              1,
              timestamp.getTime(),
            );
            if (!budgetDecision.allowed) {
              this.metrics?.incCounter("glasshouse_budget_denials_total", {
                decision: budgetDecision.reasonCode ?? "budget_exceeded",
              });
              const retryAfterSeconds = Math.max(
                1,
                Math.ceil((budgetDecision.resetAtMs - timestamp.getTime()) / 1000),
              );
              return {
                pathTemplate: "/v1/projects/:projectId/tasks/execute",
                projectId,
                response: errorResponse(
                  429,
                  requestId,
                  "budget_exceeded",
                  "Project task or token budget exceeded",
                  { "retry-after": String(retryAfterSeconds) },
                ),
              };
            }
          }
          const result = await this.gateway.executeTask(actorContext, executeInput);
          const statusCode =
            result.task.status === "completed"
              ? 200
              : result.task.status === "approval_required"
                ? 202
                : result.task.status === "failed"
                  ? 503
                  : 422;
          return {
            pathTemplate: "/v1/projects/:projectId/tasks/execute",
            projectId,
            response: jsonResponse(statusCode, requestId, result),
          };
        }

        if (segments.length === 6 && segments[5] === "receipt" && method === "GET") {
          requireScope(actor, "tasks:read");
          const taskId = segments[4] ?? "";
          const receipt = await this.gateway.getTaskReceipt(actorContext, taskId);
          return {
            pathTemplate: "/v1/projects/:projectId/tasks/:taskId/receipt",
            projectId,
            response: jsonResponse(200, requestId, receipt),
          };
        }
      }

      // Phase 8 Governance routes
      if (this.governance) {
        if (segments.length === 4 && segments[3] === "policies" && method === "POST") {
          requireScope(actor, "policies:write");
          const body = parseJsonBody(request.body);
          const policyInput = parsePublishPolicyInput(body);
          const policy = await this.governance.publishPolicy(actorContext, policyInput);
          return {
            pathTemplate: "/v1/projects/:projectId/policies",
            projectId,
            response: jsonResponse(201, requestId, { policy }),
          };
        }

        if (segments.length === 4 && segments[3] === "policies" && method === "GET") {
          requireScope(actor, "policies:read");
          const parsedUrl = parseRequestUrl(request.url);
          if (parsedUrl.searchParams.get("effective") === "true") {
            const assetId = parsedUrl.searchParams.get("assetId") ?? undefined;
            const taskId = parsedUrl.searchParams.get("taskId") ?? undefined;
            const resolved = await this.governance.resolveEffectiveScopePolicy(actorContext, {
              ...(assetId === undefined ? {} : { assetId }),
              ...(taskId === undefined ? {} : { taskId }),
            });
            return {
              pathTemplate: "/v1/projects/:projectId/policies",
              projectId,
              response: jsonResponse(200, requestId, resolved),
            };
          }
          const policies = await this.governance.listPolicies(actorContext);
          return {
            pathTemplate: "/v1/projects/:projectId/policies",
            projectId,
            response: jsonResponse(200, requestId, { policies }),
          };
        }

        if (segments.length === 4 && segments[3] === "audit" && method === "GET") {
          requireScope(actor, "audit:read");
          const filter = parseAuditQueryFilter(parseRequestUrl(request.url));
          const result = await this.governance.queryAuditEvents(actorContext, filter);
          return {
            pathTemplate: "/v1/projects/:projectId/audit",
            projectId,
            response: jsonResponse(200, requestId, result),
          };
        }

        if (segments.length === 5 && segments[3] === "deletions" && method === "POST") {
          requireScope(actor, "governance:write");
          const assetId = segments[4] ?? "";
          const job = await this.governance.executeAssetDeletion(actorContext, assetId);
          return {
            pathTemplate: "/v1/projects/:projectId/deletions/:assetId",
            projectId,
            response: jsonResponse(job.status === "partial" ? 202 : 200, requestId, { job }),
          };
        }

        if (segments.length === 4 && segments[3] === "export" && method === "GET") {
          requireScope(actor, "audit:read");
          const exportBundle = await this.governance.exportProjectMetadata(actorContext);
          return {
            pathTemplate: "/v1/projects/:projectId/export",
            projectId,
            response: jsonResponse(200, requestId, exportBundle),
          };
        }
      }

      // Phase 9 Webhook routes
      if (this.webhooks && segments.length === 4 && segments[3] === "webhooks") {
        if (method === "POST") {
          requireScope(actor, "webhooks:write");
          const body = parseJsonBody(request.body);
          const input = parseRegisterWebhookInput(body);
          const created = await this.webhooks.registerEndpoint(actorContext, input);
          return {
            pathTemplate: "/v1/projects/:projectId/webhooks",
            projectId,
            response: jsonResponse(201, requestId, created),
          };
        }

        if (method === "GET") {
          requireScope(actor, "webhooks:read");
          const endpoints = await this.webhooks.listEndpoints(actorContext);
          return {
            pathTemplate: "/v1/projects/:projectId/webhooks",
            projectId,
            response: jsonResponse(200, requestId, { endpoints }),
          };
        }
      }

      // Phase 10 UI State route
      if (segments.length === 4 && segments[3] === "ui-state" && method === "GET") {
        requireScope(actor, "assets:read");
        const snapshot = await buildProjectUiState(actorContext, {
          memberships: this.memberships,
          vault: this.vault,
          ...(this.governance === undefined ? {} : { governance: this.governance }),
          ...(this.gateway === undefined ? {} : { gateway: this.gateway }),
          ...(this.webhooks === undefined ? {} : { webhooks: this.webhooks }),
          deploymentPosture: this.uiConfig?.deploymentPosture ?? "local_trusted_process",
          now: this.now,
        });
        return {
          pathTemplate: "/v1/projects/:projectId/ui-state",
          projectId,
          response: jsonResponse(200, requestId, snapshot),
        };
      }
    }

    throw new HttpRequestError(404, "not_found", "Route not found");
  }

  private async authenticate(
    headers: Readonly<Record<string, string | undefined>>,
  ): Promise<AuthenticatedActor | undefined> {
    const authHeader = getHeader(headers, "authorization");
    if (!authHeader) return undefined;
    const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
    if (!match) return undefined;
    const secret = match[1];
    if (!secret) return undefined;

    const timestamp = this.now();
    if (secret.startsWith("ghs_")) {
      const session = await this.sessions.authenticate(secret, timestamp);
      if (!session) return undefined;
      return {
        kind: "session",
        sessionId: session.id,
        organizationId: session.organizationId,
        userId: session.userId,
      };
    }

    if (secret.startsWith("gh_")) {
      const token = await this.apiTokens.authenticate(secret, timestamp);
      if (!token) return undefined;
      return {
        kind: "token",
        tokenId: token.id,
        organizationId: token.organizationId,
        userId: token.userId,
        scopes: token.scopes,
      };
    }

    return undefined;
  }
}

/** Thin Node.js `node:http` server adapter enforcing streaming body caps and timeouts. */
export function createNodeHttpServer(
  app: GlasshouseHttpApp,
  options?: NodeHttpServerOptions,
): Server {
  const maxBodyBytes = options?.maxBodyBytes ?? DEFAULT_MAX_UPLOAD_BYTES;
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void handleNodeRequest(app, req, res, maxBodyBytes);
  });
  server.requestTimeout = options?.requestTimeoutMs ?? 30_000;
  server.headersTimeout = options?.headersTimeoutMs ?? 10_000;
  return server;
}

async function handleNodeRequest(
  app: GlasshouseHttpApp,
  req: IncomingMessage,
  res: ServerResponse,
  maxBodyBytes: number,
): Promise<void> {
  const requestId = randomUUID();
  let body: Buffer;
  try {
    body = await readRequestBody(req, maxBodyBytes);
  } catch (error) {
    const response =
      error instanceof HttpRequestError
        ? errorResponse(error.status, requestId, error.code, error.message)
        : errorResponse(400, requestId, "invalid_request", "Failed to read request body");
    res.writeHead(response.status, response.headers);
    res.end(response.body);
    return;
  }

  const headers: Record<string, string | undefined> = {};
  for (const [key, value] of Object.entries(req.headers)) {
    if (Array.isArray(value)) {
      headers[key.toLowerCase()] = value.join(", ");
    } else {
      headers[key.toLowerCase()] = value;
    }
  }

  const response = await app.handle({
    method: req.method ?? "GET",
    url: req.url ?? "/",
    headers,
    body,
    remoteKey: req.socket.remoteAddress ?? "unknown",
  });
  res.writeHead(response.status, response.headers);
  res.end(response.body);
}

function readRequestBody(req: IncomingMessage, maxBodyBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    req.on("data", (chunk: Buffer | Uint8Array | string) => {
      if (settled) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk);
      totalBytes += buf.byteLength;
      if (totalBytes > maxBodyBytes) {
        settled = true;
        req.destroy();
        reject(new HttpRequestError(413, "payload_too_large", "Request body exceeds maximum size"));
        return;
      }
      chunks.push(buf);
    });

    req.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });

    req.on("error", () => {
      if (settled) return;
      settled = true;
      reject(new HttpRequestError(400, "invalid_request", "Request stream failed"));
    });
  });
}

function requireScope(actor: AuthenticatedActor, requiredScope: string): void {
  if (actor.kind === "session") return;
  if (!actor.scopes.includes(requiredScope)) {
    throw new HttpRequestError(403, "insufficient_token_scope", "API token lacks required scope");
  }
}

function getHeader(
  headers: Readonly<Record<string, string | undefined>>,
  targetName: string,
): string | undefined {
  const lowerTarget = targetName.toLowerCase();
  const direct = headers[lowerTarget];
  if (direct !== undefined) return direct;
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lowerTarget) {
      return value;
    }
  }
  return undefined;
}

function extractPathname(rawUrl: string): string {
  const cleaned = rawUrl.trim();
  const qIndex = cleaned.indexOf("?");
  const hashIndex = cleaned.indexOf("#");
  let end = cleaned.length;
  if (qIndex >= 0 && qIndex < end) end = qIndex;
  if (hashIndex >= 0 && hashIndex < end) end = hashIndex;
  const pathOnly = cleaned.slice(0, end);
  return pathOnly.startsWith("/") ? pathOnly : "/";
}

function splitSegments(pathname: string): string[] {
  return pathname.split("/").filter((segment) => segment.length > 0);
}

function parseJsonBody(body: Uint8Array): Record<string, unknown> {
  if (body.byteLength === 0) {
    throw new HttpRequestError(400, "invalid_json", "JSON request body is required");
  }
  if (body.byteLength > MAX_JSON_BODY_BYTES) {
    throw new HttpRequestError(413, "payload_too_large", "JSON request body exceeds limit");
  }
  let parsed: unknown;
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(body);
    parsed = JSON.parse(text) as unknown;
  } catch {
    throw new HttpRequestError(400, "invalid_json", "Malformed JSON request body");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new HttpRequestError(400, "invalid_json", "JSON request body must be an object");
  }
  return parsed as Record<string, unknown>;
}

function parseScopes(raw: unknown): string[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new HttpRequestError(400, "invalid_input", "scopes must be a non-empty string array");
  }
  const scopes: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string" || item.trim().length === 0 || /\s/.test(item)) {
      throw new HttpRequestError(400, "invalid_input", "Invalid API scope");
    }
    scopes.push(item);
  }
  return scopes;
}

function parseExpiryDate(body: Record<string, unknown>, now: Date): Date {
  if (typeof body.expiresInSeconds === "number") {
    if (
      !Number.isInteger(body.expiresInSeconds) ||
      body.expiresInSeconds < 60 ||
      body.expiresInSeconds > 31_536_000
    ) {
      throw new HttpRequestError(400, "invalid_input", "expiresInSeconds must be between 60 and 31536000");
    }
    return new Date(now.getTime() + body.expiresInSeconds * 1000);
  }
  if (typeof body.expiresAt === "string") {
    const parsed = new Date(body.expiresAt);
    if (Number.isNaN(parsed.getTime()) || parsed.getTime() <= now.getTime()) {
      throw new HttpRequestError(400, "invalid_input", "expiresAt must be a future timestamp");
    }
    return parsed;
  }
  throw new HttpRequestError(400, "invalid_input", "expiresInSeconds or expiresAt is required");
}

function parsePolicyLayers(raw: unknown): PolicyAtLayer[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new HttpRequestError(400, "invalid_policy", "Policy layers array is required");
  }
  const layers: PolicyAtLayer[] = [];
  for (const entry of raw) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new HttpRequestError(400, "invalid_policy", "Invalid policy layer entry");
    }
    const obj = entry as Record<string, unknown>;
    if (typeof obj.layer !== "string" || !VALID_LAYERS.has(obj.layer)) {
      throw new HttpRequestError(400, "invalid_policy", "Invalid policy layer name");
    }
    const policy = parseDisclosurePolicy(obj.policy);
    layers.push({ layer: obj.layer as PolicyLayer, policy });
  }
  return layers;
}

function parseDisclosurePolicy(raw: unknown): DisclosurePolicy {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new HttpRequestError(400, "invalid_policy", "Invalid disclosure policy object");
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.maxDisclosure !== "string" || !VALID_DISCLOSURES.has(obj.maxDisclosure)) {
    throw new HttpRequestError(400, "invalid_policy", "Invalid maxDisclosure level");
  }
  if (typeof obj.requireHumanApproval !== "boolean") {
    throw new HttpRequestError(400, "invalid_policy", "requireHumanApproval must be a boolean");
  }
  return {
    maxDisclosure: obj.maxDisclosure as DisclosureLevel,
    allowedCategories: parseStringArray(obj.allowedCategories, "allowedCategories"),
    prohibitedCategories: parseStringArray(obj.prohibitedCategories, "prohibitedCategories"),
    allowedProviders: parseStringArray(obj.allowedProviders, "allowedProviders"),
    requireHumanApproval: obj.requireHumanApproval,
  };
}

function parseStringArray(raw: unknown, fieldName: string): string[] {
  if (!Array.isArray(raw) || raw.some((item) => typeof item !== "string")) {
    throw new HttpRequestError(400, "invalid_policy", `${fieldName} must be a string array`);
  }
  return raw as string[];
}

function parseRetentionHeader(raw: string | undefined): number | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new HttpRequestError(400, "invalid_retention", "x-glasshouse-retention-days must be a positive integer");
  }
  return Number.parseInt(trimmed, 10);
}

function parseVersionSegment(raw: string): number {
  if (!/^[1-9]\d{0,9}$/.test(raw)) {
    throw new AssetValidationError("invalid_version", "Asset version must be a positive integer");
  }
  return Number.parseInt(raw, 10);
}

function parseKnowledgeQueryFilter(rawUrl: string): KnowledgeQueryFilter {
  let searchParams: URLSearchParams;
  try {
    searchParams = new URL(rawUrl, "https://glasshouse.local").searchParams;
  } catch {
    throw new HttpRequestError(400, "invalid_input", "Malformed request URL");
  }

  const assetId = searchParams.get("assetId") ?? undefined;
  if (assetId !== undefined) {
    assertSafeIdentifier(assetId, "assetId");
  }

  const versionRaw = searchParams.get("version") ?? undefined;
  const version = versionRaw === undefined ? undefined : parseVersionSegment(versionRaw);

  const kindRaw = searchParams.get("kind") ?? undefined;
  if (kindRaw !== undefined && !VALID_UNIT_KINDS.has(kindRaw)) {
    throw new HttpRequestError(400, "invalid_input", "Invalid knowledge unit kind filter");
  }
  const kind = kindRaw as KnowledgeUnitKind | undefined;

  const maxSensitivityRaw = searchParams.get("maxSensitivity") ?? undefined;
  if (maxSensitivityRaw !== undefined && !(maxSensitivityRaw in SENSITIVITY_RANK)) {
    throw new HttpRequestError(400, "invalid_input", "Invalid maxSensitivity filter");
  }
  const maxSensitivity = maxSensitivityRaw as SensitivityLevel | undefined;

  const categoryRaw = searchParams.get("category") ?? undefined;
  const category = categoryRaw !== undefined && categoryRaw.trim().length > 0 ? categoryRaw.trim() : undefined;

  return {
    ...(assetId === undefined ? {} : { assetId }),
    ...(version === undefined ? {} : { version }),
    ...(kind === undefined ? {} : { kind }),
    ...(maxSensitivity === undefined ? {} : { maxSensitivity }),
    ...(category === undefined ? {} : { category }),
  };
}

function parseExecuteTaskInput(body: Record<string, unknown>, now: Date): ExecuteTaskInput {
  if (typeof body.operation !== "string" || !(body.operation in OPERATION_SPECS)) {
    throw new HttpRequestError(400, "invalid_input", "Unsupported task operation");
  }
  if (typeof body.instruction !== "string" || body.instruction.trim().length === 0) {
    throw new HttpRequestError(400, "invalid_input", "instruction is required");
  }
  if (typeof body.policyVersion !== "string" || body.policyVersion.trim().length === 0) {
    throw new HttpRequestError(400, "invalid_input", "policyVersion is required");
  }
  const policyLayers = parsePolicyLayers(body.policyLayers);
  const assetIds =
    body.assetIds === undefined ? undefined : parseStringArray(body.assetIds, "assetIds");

  let requestedDisclosure: DisclosureLevel | undefined;
  if (body.requestedDisclosure !== undefined) {
    if (
      typeof body.requestedDisclosure !== "string" ||
      !VALID_DISCLOSURES.has(body.requestedDisclosure)
    ) {
      throw new HttpRequestError(400, "invalid_input", "Invalid requestedDisclosure");
    }
    requestedDisclosure = body.requestedDisclosure as DisclosureLevel;
  }

  let minimumUnits: number | undefined;
  if (body.minimumUnits !== undefined) {
    if (typeof body.minimumUnits !== "number" || !Number.isInteger(body.minimumUnits) || body.minimumUnits < 1) {
      throw new HttpRequestError(400, "invalid_input", "minimumUnits must be a positive integer");
    }
    minimumUnits = body.minimumUnits;
  }

  let humanApproval: HumanApprovalRecord | undefined;
  if (body.humanApproval !== undefined) {
    if (typeof body.humanApproval !== "object" || body.humanApproval === null || Array.isArray(body.humanApproval)) {
      throw new HttpRequestError(400, "invalid_input", "Invalid humanApproval object");
    }
    const appObj = body.humanApproval as Record<string, unknown>;
    if (typeof appObj.approvedBy !== "string" || appObj.approvedBy.trim().length === 0) {
      throw new HttpRequestError(400, "invalid_input", "humanApproval.approvedBy is required");
    }
    if (
      typeof appObj.maxApprovedDisclosure !== "string" ||
      !VALID_DISCLOSURES.has(appObj.maxApprovedDisclosure)
    ) {
      throw new HttpRequestError(400, "invalid_input", "Invalid humanApproval.maxApprovedDisclosure");
    }
    humanApproval = {
      approvedBy: appObj.approvedBy.trim(),
      approvedAt: now,
      maxApprovedDisclosure: appObj.maxApprovedDisclosure as DisclosureLevel,
      ...(typeof appObj.reason === "string" && appObj.reason.trim().length > 0
        ? { reason: appObj.reason.trim() }
        : {}),
    };
  }

  let routing: ProviderRoutingOverrides | undefined;
  if (body.routing !== undefined) {
    if (typeof body.routing !== "object" || body.routing === null || Array.isArray(body.routing)) {
      throw new HttpRequestError(400, "invalid_input", "Invalid routing object");
    }
    const r = body.routing as Record<string, unknown>;
    if (r.optimizeFor !== undefined && r.optimizeFor !== "cost" && r.optimizeFor !== "latency") {
      throw new HttpRequestError(400, "invalid_input", "routing.optimizeFor must be cost or latency");
    }
    routing = {
      ...(typeof r.preferredModelId === "string" && r.preferredModelId.trim().length > 0
        ? { preferredModelId: r.preferredModelId.trim() }
        : {}),
      ...(r.allowedRegions === undefined
        ? {}
        : { allowedRegions: parseStringArray(r.allowedRegions, "routing.allowedRegions") }),
      ...(typeof r.requireZeroDataRetention === "boolean"
        ? { requireZeroDataRetention: r.requireZeroDataRetention }
        : {}),
      ...(typeof r.requireNoTraining === "boolean"
        ? { requireNoTraining: r.requireNoTraining }
        : {}),
      ...(r.optimizeFor === "cost" || r.optimizeFor === "latency"
        ? { optimizeFor: r.optimizeFor }
        : {}),
      ...(typeof r.maxOutputTokens === "number" && Number.isInteger(r.maxOutputTokens) && r.maxOutputTokens > 0
        ? { maxOutputTokens: r.maxOutputTokens }
        : {}),
      ...(typeof r.timeoutMs === "number" && Number.isInteger(r.timeoutMs) && r.timeoutMs >= 100
        ? { timeoutMs: r.timeoutMs }
        : {}),
    };
  }

  return {
    operation: body.operation as TaskOperation,
    instruction: body.instruction,
    policyVersion: body.policyVersion,
    policyLayers,
    ...(assetIds === undefined ? {} : { assetIds }),
    ...(requestedDisclosure === undefined ? {} : { requestedDisclosure }),
    ...(minimumUnits === undefined ? {} : { minimumUnits }),
    ...(humanApproval === undefined ? {} : { humanApproval }),
    ...(routing === undefined ? {} : { routing }),
  };
}

function parseRequestUrl(rawUrl: string): URL {
  try {
    return new URL(rawUrl, "https://glasshouse.local");
  } catch {
    throw new HttpRequestError(400, "invalid_input", "Malformed request URL");
  }
}

function parsePublishPolicyInput(body: Record<string, unknown>): PublishPolicyInput {
  if (typeof body.scopeType !== "string" || !VALID_LAYERS.has(body.scopeType)) {
    throw new HttpRequestError(400, "invalid_policy", "scopeType must be organization, project, asset, or task");
  }
  if (typeof body.scopeId !== "string" || body.scopeId.trim().length === 0) {
    throw new HttpRequestError(400, "invalid_policy", "scopeId must be a non-empty string");
  }
  if (typeof body.version !== "string" || body.version.trim().length === 0) {
    throw new HttpRequestError(400, "invalid_policy", "version must be a non-empty string");
  }
  return {
    scopeType: body.scopeType as PolicyScopeType,
    scopeId: body.scopeId,
    version: body.version,
    policy: parseDisclosurePolicy(body.policy),
  };
}

function parseAuditQueryFilter(url: URL): AuditQueryFilter {
  const pagination = parsePaginationQuery(url, 50, 200);
  const action = url.searchParams.get("action") ?? undefined;
  const policyDecisionParam = url.searchParams.get("policyDecision") ?? undefined;
  if (
    policyDecisionParam !== undefined &&
    policyDecisionParam !== "allow" &&
    policyDecisionParam !== "deny" &&
    policyDecisionParam !== "approval_required"
  ) {
    throw new HttpRequestError(
      400,
      "invalid_input",
      "policyDecision must be allow, deny, or approval_required",
    );
  }
  const sinceParam = url.searchParams.get("since") ?? undefined;
  const untilParam = url.searchParams.get("until") ?? undefined;
  const since = sinceParam ? new Date(sinceParam) : undefined;
  const until = untilParam ? new Date(untilParam) : undefined;
  if (since && Number.isNaN(since.getTime())) {
    throw new HttpRequestError(400, "invalid_input", "Invalid 'since' timestamp");
  }
  if (until && Number.isNaN(until.getTime())) {
    throw new HttpRequestError(400, "invalid_input", "Invalid 'until' timestamp");
  }
  return {
    limit: pagination.limit,
    ...(pagination.cursor === undefined ? {} : { cursor: pagination.cursor }),
    ...(action === undefined ? {} : { action }),
    ...(policyDecisionParam === undefined ? {} : { policyDecision: policyDecisionParam }),
    ...(since === undefined ? {} : { since }),
    ...(until === undefined ? {} : { until }),
  };
}

function parseRegisterWebhookInput(body: Record<string, unknown>): {
  readonly url: string;
  readonly events: readonly WebhookEventType[];
} {
  if (typeof body.url !== "string" || body.url.trim().length === 0) {
    throw new HttpRequestError(400, "invalid_webhook_url", "Webhook url must be a string");
  }
  if (!Array.isArray(body.events) || body.events.length === 0) {
    throw new HttpRequestError(400, "invalid_webhook_event", "Webhook events must be a non-empty array");
  }
  const events: WebhookEventType[] = [];
  for (const item of body.events) {
    if (typeof item !== "string" || !SUPPORTED_WEBHOOK_EVENTS.has(item as WebhookEventType)) {
      throw new HttpRequestError(400, "invalid_webhook_event", "Unsupported webhook event");
    }
    events.push(item as WebhookEventType);
  }
  return { url: body.url, events };
}

function sanitizeRemoteKey(raw: string | undefined): string {
  if (!raw || raw.trim().length === 0) return "unknown";
  return raw.replace(/[^A-Za-z0-9_.:-]/g, "").slice(0, 64) || "unknown";
}

function mapError(
  error: unknown,
  requestId: string,
): { readonly code: string; readonly response: HttpResponse } {
  if (error instanceof HttpRequestError) {
    return {
      code: error.code,
      response: errorResponse(error.status, requestId, error.code, error.message),
    };
  }
  if (error instanceof IdempotencyError) {
    const status =
      error.code === "invalid_idempotency_key"
        ? 400
        : error.code === "payload_conflict" || error.code === "request_in_progress"
          ? 409
          : 400;
    return {
      code: error.code,
      response: errorResponse(status, requestId, error.code, error.message),
    };
  }
  if (error instanceof PaginationError) {
    return {
      code: error.code,
      response: errorResponse(400, requestId, error.code, error.message),
    };
  }
  if (error instanceof WebhookError) {
    const status = error.code === "webhook_delivery_failed" ? 502 : 400;
    return {
      code: error.code,
      response: errorResponse(status, requestId, error.code, error.message),
    };
  }
  if (error instanceof GovernanceError) {
    const status =
      error.code === "policy_not_found"
        ? 404
        : error.code === "conflict"
          ? 409
          : error.code === "deletion_failed"
            ? 500
            : 400;
    return {
      code: error.code,
      response: errorResponse(status, requestId, error.code, error.message),
    };
  }
  if (error instanceof AuthorizationError) {
    return {
      code: "access_denied",
      response: errorResponse(403, requestId, "access_denied", "Access denied"),
    };
  }
  if (error instanceof MembershipPolicyError) {
    const status = error.code === "invalid_input" ? 400 : 403;
    return {
      code: error.code,
      response: errorResponse(status, requestId, error.code, error.message),
    };
  }
  if (error instanceof AssetValidationError) {
    return {
      code: error.code,
      response: errorResponse(400, requestId, error.code, error.message),
    };
  }
  if (error instanceof DisclosureError) {
    return {
      code: error.code,
      response: errorResponse(400, requestId, error.code, error.message),
    };
  }
  if (error instanceof ProviderGatewayError) {
    const status = error.code === "invalid_configuration" ? 500 : 502;
    return {
      code: error.code,
      response: errorResponse(status, requestId, error.code, "AI provider gateway error"),
    };
  }
  if (error instanceof ParserError) {
    return {
      code: error.code,
      response: errorResponse(422, requestId, error.code, error.message),
    };
  }
  if (error instanceof ClassificationError) {
    return {
      code: error.code,
      response: errorResponse(500, requestId, error.code, "Classification failed"),
    };
  }
  if (error instanceof AssetNotFoundError) {
    return {
      code: "asset_not_found",
      response: errorResponse(404, requestId, "asset_not_found", "Asset not found"),
    };
  }
  if (error instanceof AssetStateError) {
    return {
      code: error.code,
      response: errorResponse(409, requestId, error.code, error.message),
    };
  }
  if (error instanceof MalwareScanError) {
    return {
      code: "malware_scan_unavailable",
      response: errorResponse(503, requestId, "malware_scan_unavailable", "Malware scanning unavailable"),
    };
  }
  if (error instanceof AssetIntegrityError) {
    return {
      code: "integrity_check_failed",
      response: errorResponse(500, requestId, "integrity_check_failed", "Asset integrity check failed"),
    };
  }
  if (error instanceof ObjectStoreError) {
    return {
      code: "storage_unavailable",
      response: errorResponse(502, requestId, "storage_unavailable", "Encrypted storage operation failed"),
    };
  }
  return {
    code: "internal_error",
    response: errorResponse(500, requestId, "internal_error", "Internal server error"),
  };
}

function matchesBearerSecret(headerValue: string | undefined, expectedSecret: string): boolean {
  if (!headerValue) return false;
  const match = /^Bearer\s+(\S+)$/i.exec(headerValue.trim());
  if (!match?.[1]) return false;
  const provided = Buffer.from(match[1], "utf8");
  const expected = Buffer.from(expectedSecret, "utf8");
  return provided.length === expected.length && timingSafeEqual(provided, expected);
}

function uiAssetResponse(requestId: string, contentType: string, bodyText: string): HttpResponse {
  return {
    status: 200,
    headers: {
      ...securityHeaders(requestId),
      "content-security-policy": UI_CSP_HEADER,
      "content-type": contentType,
    },
    body: Buffer.from(bodyText, "utf8"),
  };
}

function securityHeaders(requestId: string): Record<string, string> {
  return {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
    "content-security-policy": "default-src 'none'",
    "x-request-id": requestId,
  };
}

function jsonResponse(status: number, requestId: string, payload: unknown): HttpResponse {
  return {
    status,
    headers: {
      ...securityHeaders(requestId),
      "content-type": "application/json; charset=utf-8",
    },
    body: Buffer.from(JSON.stringify(payload), "utf8"),
  };
}

function errorResponse(
  status: number,
  requestId: string,
  code: string,
  message: string,
  extraHeaders?: Readonly<Record<string, string>>,
): HttpResponse {
  return {
    status,
    headers: {
      ...securityHeaders(requestId),
      "content-type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
    body: Buffer.from(JSON.stringify({ error: { code, message, requestId } }), "utf8"),
  };
}

import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import { createAuditEvent, type AuditSink } from "../security/audit.ts";
import { requireCurrentProjectRole, type MembershipRepository } from "../security/authorization.ts";
import { assertSafeIdentifier, type AssetActorContext } from "../vault/types.ts";

export type WebhookEventType =
  | "asset.uploaded"
  | "asset.scanned"
  | "asset.deleted"
  | "task.completed"
  | "task.blocked"
  | "policy.published"
  | "deletion.completed";

export const SUPPORTED_WEBHOOK_EVENTS: ReadonlySet<WebhookEventType> = new Set([
  "asset.uploaded",
  "asset.scanned",
  "asset.deleted",
  "task.completed",
  "task.blocked",
  "policy.published",
  "deletion.completed",
]);

export interface WebhookEndpointRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId: string;
  readonly url: string;
  readonly events: readonly WebhookEventType[];
  readonly signingSecretHash: string;
  readonly signingSecretPreview: string;
  readonly active: boolean;
  readonly createdBy: string;
  readonly createdAt: Date;
}

export interface RegisterWebhookResult {
  readonly endpoint: WebhookEndpointRecord;
  /** Returned only once at registration time so callers can verify HMAC signatures. */
  readonly signingSecret: string;
}

export interface WebhookDeliveryRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId: string;
  readonly endpointId: string;
  readonly eventId: string;
  readonly eventType: WebhookEventType;
  readonly status: "delivered" | "failed";
  readonly attemptCount: number;
  readonly httpStatus?: number;
  readonly errorCode?: string;
  readonly deliveredAt?: Date;
  readonly createdAt: Date;
}

export interface WebhookContentFreeEvent {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId: string;
  readonly eventType: WebhookEventType;
  readonly resourceId: string;
  readonly occurredAt: string;
}

export interface WebhookTransportRequest {
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
  readonly timeoutMs: number;
}

export interface WebhookTransportResponse {
  readonly statusCode: number;
}

export type WebhookTransport = (
  request: WebhookTransportRequest,
) => Promise<WebhookTransportResponse>;

export class WebhookError extends Error {
  readonly code: "invalid_webhook_url" | "invalid_webhook_event" | "webhook_delivery_failed";

  constructor(
    code: "invalid_webhook_url" | "invalid_webhook_event" | "webhook_delivery_failed",
    message: string,
  ) {
    super(message);
    this.name = "WebhookError";
    this.code = code;
  }
}

export interface WebhookRepository {
  saveEndpoint(actorUserId: string, endpoint: WebhookEndpointRecord): Promise<void>;
  listProjectEndpoints(
    actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly WebhookEndpointRecord[]>;
  recordDelivery(actorUserId: string, delivery: WebhookDeliveryRecord): Promise<void>;
  listProjectDeliveries(
    actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly WebhookDeliveryRecord[]>;
}

/** Test/local in-memory webhook repository; production must use PostgresWebhookRepository. */
export class InMemoryWebhookRepository implements WebhookRepository {
  private readonly endpoints = new Map<string, WebhookEndpointRecord>();
  private readonly deliveries: WebhookDeliveryRecord[] = [];

  async saveEndpoint(_actorUserId: string, endpoint: WebhookEndpointRecord): Promise<void> {
    this.endpoints.set(
      JSON.stringify([endpoint.organizationId, endpoint.projectId, endpoint.id]),
      {
        ...endpoint,
        events: [...endpoint.events],
        createdAt: new Date(endpoint.createdAt.getTime()),
      },
    );
  }

  async listProjectEndpoints(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly WebhookEndpointRecord[]> {
    const out: WebhookEndpointRecord[] = [];
    for (const item of this.endpoints.values()) {
      if (item.organizationId === organizationId && item.projectId === projectId) {
        out.push({
          ...item,
          events: [...item.events],
          createdAt: new Date(item.createdAt.getTime()),
        });
      }
    }
    return out.sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
  }

  async recordDelivery(_actorUserId: string, delivery: WebhookDeliveryRecord): Promise<void> {
    this.deliveries.push({
      ...delivery,
      createdAt: new Date(delivery.createdAt.getTime()),
      ...(delivery.deliveredAt === undefined
        ? {}
        : { deliveredAt: new Date(delivery.deliveredAt.getTime()) }),
    });
  }

  async listProjectDeliveries(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly WebhookDeliveryRecord[]> {
    return this.deliveries
      .filter((d) => d.organizationId === organizationId && d.projectId === projectId)
      .map((d) => ({
        ...d,
        createdAt: new Date(d.createdAt.getTime()),
        ...(d.deliveredAt === undefined
          ? {}
          : { deliveredAt: new Date(d.deliveredAt.getTime()) }),
      }));
  }
}

export function validateWebhookUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new WebhookError("invalid_webhook_url", "Webhook URL is invalid");
  }

  if (parsed.protocol !== "https:") {
    throw new WebhookError("invalid_webhook_url", "Webhook URL must use HTTPS");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new WebhookError("invalid_webhook_url", "Webhook URL must not embed credentials");
  }

  const hostname = parsed.hostname.toLowerCase();
  if (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal") ||
    hostname.includes("metadata")
  ) {
    throw new WebhookError("invalid_webhook_url", "Webhook host cannot target internal endpoints");
  }

  const normalizedIpHost =
    hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
  if (isIP(normalizedIpHost) !== 0 && isDisallowedIpAddress(normalizedIpHost)) {
    throw new WebhookError("invalid_webhook_url", "Webhook IP target is restricted");
  }
  if (/^(0x[0-9a-f]+|[0-9]+)$/i.test(hostname)) {
    throw new WebhookError("invalid_webhook_url", "Webhook host must use a valid public domain or IP");
  }

  return parsed.toString();
}

function isDisallowedIpAddress(ip: string): boolean {
  if (ip === "::1" || ip === "::") return true;
  const lower = ip.toLowerCase();
  if (lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("fe80")) {
    return true;
  }
  const parts = ip.split(".").map((segment) => Number.parseInt(segment, 10));
  if (parts.length !== 4 || parts.some((part) => !Number.isSafeInteger(part))) {
    return true;
  }
  const [a, b] = parts as [number, number, number, number];
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

export function signWebhookPayload(
  secret: string,
  timestampSeconds: number,
  rawBody: string,
): string {
  const signature = createHmac("sha256", secret)
    .update(`${timestampSeconds}.${rawBody}`, "utf8")
    .digest("hex");
  return `t=${timestampSeconds},v1=${signature}`;
}

export function verifyWebhookSignature(
  secret: string,
  signatureHeader: string,
  rawBody: string,
  maxSkewSeconds = 300,
  nowSeconds = Math.floor(Date.now() / 1000),
): boolean {
  const parts = signatureHeader.split(",").map((item) => item.trim());
  const timestampPart = parts.find((item) => item.startsWith("t="));
  const sigPart = parts.find((item) => item.startsWith("v1="));
  if (!timestampPart || !sigPart) return false;

  const timestamp = Number.parseInt(timestampPart.slice(2), 10);
  if (!Number.isSafeInteger(timestamp) || Math.abs(nowSeconds - timestamp) > maxSkewSeconds) {
    return false;
  }

  const providedHex = sigPart.slice(3);
  if (!/^[a-f0-9]{64}$/i.test(providedHex)) return false;

  const expectedHex = createHmac("sha256", secret)
    .update(`${timestamp}.${rawBody}`, "utf8")
    .digest("hex");

  const providedBuf = Buffer.from(providedHex.toLowerCase(), "utf8");
  const expectedBuf = Buffer.from(expectedHex, "utf8");
  return providedBuf.length === expectedBuf.length && timingSafeEqual(providedBuf, expectedBuf);
}

export interface WebhookServiceOptions {
  readonly memberships: MembershipRepository;
  readonly repository: WebhookRepository;
  readonly auditSink: AuditSink;
  readonly transport?: WebhookTransport;
  readonly maxAttempts?: number;
  readonly timeoutMs?: number;
  readonly now?: () => Date;
}

/**
 * Project-scoped webhook registry and signed content-free event dispatcher.
 * Enforces HTTPS/SSRF endpoint validation, HMAC-SHA256 payload signatures, and bounded retries.
 */
export class WebhookService {
  private readonly memberships: MembershipRepository;
  private readonly repository: WebhookRepository;
  private readonly auditSink: AuditSink;
  private readonly transport: WebhookTransport;
  private readonly maxAttempts: number;
  private readonly timeoutMs: number;
  private readonly now: () => Date;
  private readonly ephemeralSecrets = new Map<string, string>();

  constructor(options: WebhookServiceOptions) {
    this.memberships = options.memberships;
    this.repository = options.repository;
    this.auditSink = options.auditSink;
    this.transport = options.transport ?? defaultFetchTransport;
    this.maxAttempts = options.maxAttempts ?? 3;
    this.timeoutMs = options.timeoutMs ?? 5000;
    this.now = options.now ?? (() => new Date());
  }

  async registerEndpoint(
    context: AssetActorContext,
    input: { readonly url: string; readonly events: readonly WebhookEventType[] },
  ): Promise<RegisterWebhookResult> {
    assertSafeIdentifier(context.organizationId, "organizationId");
    assertSafeIdentifier(context.projectId, "projectId");
    assertSafeIdentifier(context.actorUserId, "actorUserId");
    assertSafeIdentifier(context.requestId, "requestId");

    await requireCurrentProjectRole(
      this.memberships,
      context.actorUserId,
      context.organizationId,
      context.projectId,
      "administrator",
    );

    const validatedUrl = validateWebhookUrl(input.url);
    if (!Array.isArray(input.events) || input.events.length === 0) {
      throw new WebhookError("invalid_webhook_event", "At least one webhook event is required");
    }
    const uniqueEvents: WebhookEventType[] = [];
    for (const event of input.events) {
      if (!SUPPORTED_WEBHOOK_EVENTS.has(event)) {
        throw new WebhookError("invalid_webhook_event", `Unsupported webhook event '${event}'`);
      }
      if (!uniqueEvents.includes(event)) {
        uniqueEvents.push(event);
      }
    }

    const endpointId = randomUUID();
    const signingSecret = `whsec_${randomBytes(24).toString("base64url")}`;
    const signingSecretHash = createHash("sha256").update(signingSecret, "utf8").digest("hex");
    const signingSecretPreview = `whsec_...${signingSecret.slice(-4)}`;

    const endpoint: WebhookEndpointRecord = {
      id: endpointId,
      organizationId: context.organizationId,
      projectId: context.projectId,
      url: validatedUrl,
      events: uniqueEvents,
      signingSecretHash,
      signingSecretPreview,
      active: true,
      createdBy: context.actorUserId,
      createdAt: this.now(),
    };

    await this.repository.saveEndpoint(context.actorUserId, endpoint);
    this.ephemeralSecrets.set(endpointId, signingSecret);

    await this.auditSink.append(
      createAuditEvent(
        {
          organizationId: context.organizationId,
          projectId: context.projectId,
          actorId: context.actorUserId,
          requestId: context.requestId,
          action: "webhook.endpoint.register",
          policyDecision: "allow",
        },
        this.now,
      ),
    );

    return { endpoint, signingSecret };
  }

  async listEndpoints(context: AssetActorContext): Promise<readonly WebhookEndpointRecord[]> {
    assertSafeIdentifier(context.organizationId, "organizationId");
    assertSafeIdentifier(context.projectId, "projectId");
    assertSafeIdentifier(context.actorUserId, "actorUserId");
    assertSafeIdentifier(context.requestId, "requestId");

    await requireCurrentProjectRole(
      this.memberships,
      context.actorUserId,
      context.organizationId,
      context.projectId,
      "analyst",
    );

    return this.repository.listProjectEndpoints(
      context.actorUserId,
      context.organizationId,
      context.projectId,
    );
  }

  async dispatchEvent(
    context: AssetActorContext,
    eventType: WebhookEventType,
    resourceId: string,
  ): Promise<readonly WebhookDeliveryRecord[]> {
    assertSafeIdentifier(context.organizationId, "organizationId");
    assertSafeIdentifier(context.projectId, "projectId");
    assertSafeIdentifier(context.actorUserId, "actorUserId");
    assertSafeIdentifier(resourceId, "resourceId");

    const endpoints = await this.repository.listProjectEndpoints(
      context.actorUserId,
      context.organizationId,
      context.projectId,
    );

    const matching = endpoints.filter(
      (endpoint) => endpoint.active && endpoint.events.includes(eventType),
    );
    const deliveries: WebhookDeliveryRecord[] = [];
    const timestamp = this.now();
    const payload: WebhookContentFreeEvent = {
      id: randomUUID(),
      organizationId: context.organizationId,
      projectId: context.projectId,
      eventType,
      resourceId,
      occurredAt: timestamp.toISOString(),
    };
    const body = JSON.stringify(payload);
    const timestampSeconds = Math.floor(timestamp.getTime() / 1000);

    for (const endpoint of matching) {
      const secret = this.ephemeralSecrets.get(endpoint.id) ?? endpoint.signingSecretHash;
      const signature = signWebhookPayload(secret, timestampSeconds, body);

      let attemptCount = 0;
      let httpStatus: number | undefined;
      let errorCode: string | undefined;
      let deliveredAt: Date | undefined;

      while (attemptCount < this.maxAttempts) {
        attemptCount += 1;
        try {
          const response = await this.transport({
            url: endpoint.url,
            headers: {
              "content-type": "application/json",
              "x-glasshouse-event": eventType,
              "x-glasshouse-delivery": payload.id,
              "x-glasshouse-signature": signature,
            },
            body,
            timeoutMs: this.timeoutMs,
          });
          httpStatus = response.statusCode;
          if (response.statusCode >= 200 && response.statusCode < 300) {
            deliveredAt = this.now();
            errorCode = undefined;
            break;
          }
          errorCode = `http_${response.statusCode}`;
        } catch {
          errorCode = "transport_error";
        }
      }

      const record: WebhookDeliveryRecord = {
        id: randomUUID(),
        organizationId: context.organizationId,
        projectId: context.projectId,
        endpointId: endpoint.id,
        eventId: payload.id,
        eventType,
        status: deliveredAt ? "delivered" : "failed",
        attemptCount,
        ...(httpStatus === undefined ? {} : { httpStatus }),
        ...(errorCode === undefined ? {} : { errorCode }),
        ...(deliveredAt === undefined ? {} : { deliveredAt }),
        createdAt: timestamp,
      };
      await this.repository.recordDelivery(context.actorUserId, record);
      deliveries.push(record);
    }

    return deliveries;
  }
}

async function defaultFetchTransport(
  request: WebhookTransportRequest,
): Promise<WebhookTransportResponse> {
  validateWebhookUrl(request.url);
  const response = await fetch(request.url, {
    method: "POST",
    headers: request.headers,
    body: request.body,
    redirect: "error",
    signal: AbortSignal.timeout(request.timeoutMs),
  });
  return { statusCode: response.status };
}

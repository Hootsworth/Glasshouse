import { withTenantTransaction, type SqlPool } from "../security/postgres.ts";
import type {
  BeginIdempotencyResult,
  IdempotencyStore,
  StoredHttpResponse,
} from "./idempotency.ts";
import {
  SUPPORTED_WEBHOOK_EVENTS,
  type WebhookDeliveryRecord,
  type WebhookEndpointRecord,
  type WebhookEventType,
  type WebhookRepository,
} from "./webhooks.ts";

interface IdempotencyRow {
  readonly request_hash: string;
  readonly status: "in_progress" | "completed";
  readonly response_status: number | null;
  readonly response_headers: Readonly<Record<string, string>> | null;
  readonly response_body: string | null;
}

interface WebhookEndpointRow {
  readonly id: string;
  readonly organization_id: string;
  readonly project_id: string;
  readonly url: string;
  readonly events: readonly string[];
  readonly signing_secret_hash: string;
  readonly signing_secret_preview: string;
  readonly active: boolean;
  readonly created_by: string;
  readonly created_at: Date | string;
}

interface WebhookDeliveryRow {
  readonly id: string;
  readonly organization_id: string;
  readonly project_id: string;
  readonly endpoint_id: string;
  readonly event_id: string;
  readonly event_type: WebhookEventType;
  readonly status: "delivered" | "failed";
  readonly attempt_count: number;
  readonly http_status: number | null;
  readonly error_code: string | null;
  readonly delivered_at: Date | string | null;
  readonly created_at: Date | string;
}

/** PostgreSQL tenant-scoped idempotency store backed by `idempotency_records`. */
export class PostgresIdempotencyStore implements IdempotencyStore {
  private readonly pool: SqlPool;

  constructor(pool: SqlPool) {
    this.pool = pool;
  }

  async beginRequest(input: {
    readonly organizationId: string;
    readonly actorUserId: string;
    readonly method: string;
    readonly path: string;
    readonly idempotencyKey: string;
    readonly requestHash: string;
    readonly now: Date;
    readonly ttlMs: number;
  }): Promise<BeginIdempotencyResult> {
    const method = input.method.toUpperCase();
    const expiresAt = new Date(input.now.getTime() + input.ttlMs).toISOString();

    return withTenantTransaction(this.pool, input.organizationId, input.actorUserId, async (client) => {
      await client.query(
        `DELETE FROM idempotency_records
          WHERE organization_id = $1 AND expires_at <= $2`,
        [input.organizationId, input.now.toISOString()],
      );

      const inserted = await client.query(
        `INSERT INTO idempotency_records (
          organization_id, actor_user_id, method, path, idempotency_key,
          request_hash, status, created_at, expires_at
        ) VALUES ($1, $2, $3, $4, $5, $6, 'in_progress', $7, $8)
        ON CONFLICT (organization_id, actor_user_id, method, path, idempotency_key) DO NOTHING`,
        [
          input.organizationId,
          input.actorUserId,
          method,
          input.path,
          input.idempotencyKey,
          input.requestHash,
          input.now.toISOString(),
          expiresAt,
        ],
      );

      if (inserted.rowCount > 0) {
        return { kind: "started" };
      }

      const existing = await client.query<IdempotencyRow>(
        `SELECT request_hash, status, response_status, response_headers, response_body
           FROM idempotency_records
          WHERE organization_id = $1
            AND actor_user_id = $2
            AND method = $3
            AND path = $4
            AND idempotency_key = $5
          LIMIT 1`,
        [
          input.organizationId,
          input.actorUserId,
          method,
          input.path,
          input.idempotencyKey,
        ],
      );

      const row = existing.rows[0];
      if (!row) {
        return { kind: "in_progress" };
      }
      if (row.request_hash !== input.requestHash) {
        return { kind: "conflict" };
      }
      if (
        row.status === "completed" &&
        row.response_status !== null &&
        row.response_headers !== null &&
        row.response_body !== null
      ) {
        return {
          kind: "replay",
          response: {
            statusCode: row.response_status,
            headers: row.response_headers,
            body: row.response_body,
          },
        };
      }
      return { kind: "in_progress" };
    });
  }

  async completeRequest(input: {
    readonly organizationId: string;
    readonly actorUserId: string;
    readonly method: string;
    readonly path: string;
    readonly idempotencyKey: string;
    readonly response: StoredHttpResponse;
  }): Promise<void> {
    await withTenantTransaction(this.pool, input.organizationId, input.actorUserId, async (client) => {
      await client.query(
        `UPDATE idempotency_records
            SET status = 'completed',
                response_status = $6,
                response_headers = $7::jsonb,
                response_body = $8
          WHERE organization_id = $1
            AND actor_user_id = $2
            AND method = $3
            AND path = $4
            AND idempotency_key = $5`,
        [
          input.organizationId,
          input.actorUserId,
          input.method.toUpperCase(),
          input.path,
          input.idempotencyKey,
          input.response.statusCode,
          JSON.stringify(input.response.headers),
          input.response.body,
        ],
      );
    });
  }

  async abortRequest(input: {
    readonly organizationId: string;
    readonly actorUserId: string;
    readonly method: string;
    readonly path: string;
    readonly idempotencyKey: string;
  }): Promise<void> {
    await withTenantTransaction(this.pool, input.organizationId, input.actorUserId, async (client) => {
      await client.query(
        `DELETE FROM idempotency_records
          WHERE organization_id = $1
            AND actor_user_id = $2
            AND method = $3
            AND path = $4
            AND idempotency_key = $5
            AND status = 'in_progress'`,
        [
          input.organizationId,
          input.actorUserId,
          input.method.toUpperCase(),
          input.path,
          input.idempotencyKey,
        ],
      );
    });
  }
}

/** PostgreSQL tenant-scoped repository for webhook endpoints and delivery logs. */
export class PostgresWebhookRepository implements WebhookRepository {
  private readonly pool: SqlPool;

  constructor(pool: SqlPool) {
    this.pool = pool;
  }

  async saveEndpoint(actorUserId: string, endpoint: WebhookEndpointRecord): Promise<void> {
    await withTenantTransaction(this.pool, endpoint.organizationId, actorUserId, async (client) => {
      await client.query(
        `INSERT INTO webhook_endpoints (
          id, organization_id, project_id, url, events,
          signing_secret_hash, signing_secret_preview, active, created_by, created_at
        ) VALUES ($1, $2, $3, $4, $5::text[], $6, $7, $8, $9, $10)`,
        [
          endpoint.id,
          endpoint.organizationId,
          endpoint.projectId,
          endpoint.url,
          endpoint.events,
          endpoint.signingSecretHash,
          endpoint.signingSecretPreview,
          endpoint.active,
          endpoint.createdBy,
          endpoint.createdAt.toISOString(),
        ],
      );
    });
  }

  async listProjectEndpoints(
    actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly WebhookEndpointRecord[]> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (client) => {
      const result = await client.query<WebhookEndpointRow>(
        `SELECT id, organization_id, project_id, url, events,
                signing_secret_hash, signing_secret_preview, active, created_by, created_at
           FROM webhook_endpoints
          WHERE organization_id = $1
            AND project_id = $2
          ORDER BY created_at DESC`,
        [organizationId, projectId],
      );
      return result.rows.map(mapEndpointRow);
    });
  }

  async recordDelivery(actorUserId: string, delivery: WebhookDeliveryRecord): Promise<void> {
    await withTenantTransaction(this.pool, delivery.organizationId, actorUserId, async (client) => {
      await client.query(
        `INSERT INTO webhook_deliveries (
          id, organization_id, project_id, endpoint_id, event_id, event_type,
          status, attempt_count, http_status, error_code, delivered_at, created_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
        [
          delivery.id,
          delivery.organizationId,
          delivery.projectId,
          delivery.endpointId,
          delivery.eventId,
          delivery.eventType,
          delivery.status,
          delivery.attemptCount,
          delivery.httpStatus ?? null,
          delivery.errorCode ?? null,
          delivery.deliveredAt ? delivery.deliveredAt.toISOString() : null,
          delivery.createdAt.toISOString(),
        ],
      );
    });
  }

  async listProjectDeliveries(
    actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly WebhookDeliveryRecord[]> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (client) => {
      const result = await client.query<WebhookDeliveryRow>(
        `SELECT id, organization_id, project_id, endpoint_id, event_id, event_type,
                status, attempt_count, http_status, error_code, delivered_at, created_at
           FROM webhook_deliveries
          WHERE organization_id = $1
            AND project_id = $2
          ORDER BY created_at DESC`,
        [organizationId, projectId],
      );
      return result.rows.map(mapDeliveryRow);
    });
  }
}

function mapEndpointRow(row: WebhookEndpointRow): WebhookEndpointRecord {
  const validEvents: WebhookEventType[] = row.events.filter((item): item is WebhookEventType =>
    SUPPORTED_WEBHOOK_EVENTS.has(item as WebhookEventType),
  );
  return {
    id: row.id,
    organizationId: row.organization_id,
    projectId: row.project_id,
    url: row.url,
    events: validEvents,
    signingSecretHash: row.signing_secret_hash,
    signingSecretPreview: row.signing_secret_preview,
    active: row.active,
    createdBy: row.created_by,
    createdAt: new Date(row.created_at),
  };
}

function mapDeliveryRow(row: WebhookDeliveryRow): WebhookDeliveryRecord {
  return {
    id: row.id,
    organizationId: row.organization_id,
    projectId: row.project_id,
    endpointId: row.endpoint_id,
    eventId: row.event_id,
    eventType: row.event_type,
    status: row.status,
    attemptCount: Number(row.attempt_count),
    ...(row.http_status === null ? {} : { httpStatus: Number(row.http_status) }),
    ...(row.error_code === null ? {} : { errorCode: row.error_code }),
    ...(row.delivered_at === null ? {} : { deliveredAt: new Date(row.delivered_at) }),
    createdAt: new Date(row.created_at),
  };
}

import type { AuditEvent, AuditSink } from "./audit.ts";
import type { ApiTokenRecord, ApiTokenRepository } from "./api-tokens.ts";
import type { MembershipRepository } from "./authorization.ts";
import type { Role } from "./types.ts";

export interface QueryResult<Row> {
  readonly rows: readonly Row[];
  readonly rowCount: number | null;
}

export interface SqlConnection {
  query<Row = Record<string, unknown>>(sql: string, values?: readonly unknown[]): Promise<QueryResult<Row>>;
  release(): void;
}

export interface SqlPool {
  connect(): Promise<SqlConnection>;
}

/** Runs queries with transaction-local tenant identity for PostgreSQL RLS. */
export async function withTenantTransaction<T>(
  pool: SqlPool,
  organizationId: string,
  userId: string,
  action: (connection: SqlConnection) => Promise<T>,
): Promise<T> {
  const connection = await pool.connect();
  try {
    await connection.query("BEGIN");
    await connection.query("SELECT set_config('glasshouse.organization_id', $1, true)", [organizationId]);
    await connection.query("SELECT set_config('glasshouse.user_id', $1, true)", [userId]);
    const result = await action(connection);
    await connection.query("COMMIT");
    return result;
  } catch (error) {
    try {
      await connection.query("ROLLBACK");
    } catch {
      // Preserve the original failure; the connection is released below.
    }
    throw error;
  } finally {
    connection.release();
  }
}

export class PostgresMembershipRepository implements MembershipRepository {
  private readonly pool: SqlPool;

  constructor(pool: SqlPool) {
    this.pool = pool;
  }

  async findProjectRole(userId: string, organizationId: string, projectId: string): Promise<Role | undefined> {
    return withTenantTransaction(this.pool, organizationId, userId, async (connection) => {
      const result = await connection.query<{ role: Role }>(
        `SELECT role FROM project_memberships
         WHERE organization_id = $1 AND project_id = $2 AND user_id = $3 AND revoked_at IS NULL`,
        [organizationId, projectId, userId],
      );
      return result.rows[0]?.role;
    });
  }

  async revokeSelf(userId: string, organizationId: string, projectId: string, revokedAt: Date): Promise<boolean> {
    return withTenantTransaction(this.pool, organizationId, userId, async (connection) => {
      const result = await connection.query(
        `UPDATE project_memberships SET revoked_at = $1
         WHERE organization_id = $2 AND project_id = $3 AND user_id = $4 AND revoked_at IS NULL`,
        [revokedAt, organizationId, projectId, userId],
      );
      return result.rowCount === 1;
    });
  }
}

/** Only writes fields represented by AuditEvent; callers cannot persist arbitrary payloads. */
export class PostgresAuditSink implements AuditSink {
  private readonly pool: SqlPool;

  constructor(pool: SqlPool) {
    this.pool = pool;
  }

  async append(event: AuditEvent): Promise<void> {
    if (!event.actorId) throw new Error("Audit event requires an authenticated actor or service principal");
    await withTenantTransaction(this.pool, event.organizationId, event.actorId, async (connection) => {
      await connection.query(
        `INSERT INTO audit_events
          (request_id, organization_id, project_id, actor_id, action, provider_id, model_id,
           disclosure_level, policy_decision, duration_ms, token_usage, error_category, occurred_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
        [
          event.requestId,
          event.organizationId,
          event.projectId ?? null,
          event.actorId,
          event.action,
          event.providerId ?? null,
          event.modelId ?? null,
          event.disclosureLevel ?? null,
          event.policyDecision ?? null,
          event.durationMs ?? null,
          event.tokenUsage ?? null,
          event.errorCategory ?? null,
          event.occurredAt,
        ],
      );
    });
  }
}

export class PostgresApiTokenRepository implements ApiTokenRepository {
  private readonly writePool: SqlPool;
  private readonly lookupPool: SqlPool;

  constructor(writePool: SqlPool, lookupPool: SqlPool) {
    this.writePool = writePool;
    this.lookupPool = lookupPool;
  }

  async insert(record: ApiTokenRecord): Promise<void> {
    await withTenantTransaction(this.writePool, record.organizationId, record.userId, async (connection) => {
      await connection.query(
        `INSERT INTO api_tokens (id, token_hash, organization_id, user_id, scopes, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6)`,
        [record.id, Buffer.from(record.tokenHash), record.organizationId, record.userId, record.scopes, record.expiresAt],
      );
    });
  }

  async findActiveByHash(hash: Uint8Array, now: Date): Promise<ApiTokenRecord | undefined> {
    // Authentication uses a separate PostgreSQL role with SELECT limited to token metadata.
    const connection = await this.lookupPool.connect();
    try {
      await connection.query("BEGIN");
      await connection.query("SET LOCAL ROLE glasshouse_authenticator");
      const result = await connection.query<{
        id: string; token_hash: Buffer; organization_id: string; user_id: string; scopes: string[]; expires_at: Date;
      }>(
        `SELECT id, token_hash, organization_id, user_id, scopes, expires_at FROM api_tokens
         WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $2 LIMIT 1`,
        [Buffer.from(hash), now],
      );
      await connection.query("COMMIT");
      const row = result.rows[0];
      if (!row) return undefined;
      return {
        id: row.id,
        tokenHash: row.token_hash,
        organizationId: row.organization_id,
        userId: row.user_id,
        scopes: row.scopes,
        expiresAt: row.expires_at,
      };
    } catch (error) {
      try { await connection.query("ROLLBACK"); } catch { /* preserve original error */ }
      throw error;
    } finally {
      connection.release();
    }
  }

  async revoke(id: string, organizationId: string, userId: string, now: Date): Promise<boolean> {
    return withTenantTransaction(this.writePool, organizationId, userId, async (connection) => {
      const result = await connection.query(
        "UPDATE api_tokens SET revoked_at = $1 WHERE id = $2 AND organization_id = $3 AND revoked_at IS NULL",
        [now, id, organizationId],
      );
      return result.rowCount === 1;
    });
  }
}

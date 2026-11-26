import type { AdminMembershipRepository, ProjectMembershipRecord } from "./membership-admin.ts";
import { PostgresMembershipRepository, withTenantTransaction, type SqlPool } from "./postgres.ts";
import type { SessionRecord, SessionRepository } from "./sessions.ts";
import type { Role } from "./types.ts";

interface SessionRow {
  readonly id: string;
  readonly token_hash: Buffer;
  readonly organization_id: string;
  readonly user_id: string;
  readonly created_at: Date | string;
  readonly expires_at: Date | string;
}

interface MembershipRow {
  readonly organization_id: string;
  readonly project_id: string;
  readonly user_id: string;
  readonly role: Role;
  readonly created_at: Date | string;
}

/** PostgreSQL session repository with dedicated glasshouse_authenticator lookup pool. */
export class PostgresSessionRepository implements SessionRepository {
  private readonly writePool: SqlPool;
  private readonly lookupPool: SqlPool;

  constructor(writePool: SqlPool, lookupPool: SqlPool) {
    this.writePool = writePool;
    this.lookupPool = lookupPool;
  }

  async insert(record: SessionRecord): Promise<void> {
    await withTenantTransaction(this.writePool, record.organizationId, record.userId, async (connection) => {
      await connection.query(
        `INSERT INTO sessions (id, token_hash, organization_id, user_id, created_at, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6)`,
        [
          record.id,
          Buffer.from(record.tokenHash),
          record.organizationId,
          record.userId,
          record.createdAt,
          record.expiresAt,
        ],
      );
    });
  }

  async findActiveByHash(hash: Uint8Array, now: Date): Promise<SessionRecord | undefined> {
    const connection = await this.lookupPool.connect();
    try {
      await connection.query("BEGIN");
      await connection.query("SET LOCAL ROLE glasshouse_authenticator");
      const result = await connection.query<SessionRow>(
        `SELECT s.id, s.token_hash, s.organization_id, s.user_id, s.created_at, s.expires_at
         FROM sessions s
         INNER JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1
           AND s.revoked_at IS NULL
           AND s.expires_at > $2
           AND u.disabled_at IS NULL
         LIMIT 1`,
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
        createdAt: toDate(row.created_at),
        expiresAt: toDate(row.expires_at),
      };
    } catch (error) {
      try {
        await connection.query("ROLLBACK");
      } catch {
        // Preserve the original failure.
      }
      throw error;
    } finally {
      connection.release();
    }
  }

  async revoke(id: string, organizationId: string, userId: string, now: Date): Promise<boolean> {
    return withTenantTransaction(this.writePool, organizationId, userId, async (connection) => {
      const result = await connection.query(
        `UPDATE sessions SET revoked_at = $1
         WHERE id = $2 AND organization_id = $3 AND user_id = $4 AND revoked_at IS NULL`,
        [now, id, organizationId, userId],
      );
      return result.rowCount === 1;
    });
  }

  async revokeAllForUser(organizationId: string, userId: string, now: Date): Promise<number> {
    return withTenantTransaction(this.writePool, organizationId, userId, async (connection) => {
      const result = await connection.query(
        `UPDATE sessions SET revoked_at = $1
         WHERE organization_id = $2 AND user_id = $3 AND revoked_at IS NULL`,
        [now, organizationId, userId],
      );
      return result.rowCount ?? 0;
    });
  }
}

/** PostgreSQL administrative membership repository scoped by transaction-local RLS context. */
export class PostgresAdminMembershipRepository
  extends PostgresMembershipRepository
  implements AdminMembershipRepository
{
  private readonly adminPool: SqlPool;

  constructor(pool: SqlPool) {
    super(pool);
    this.adminPool = pool;
  }

  async listProjectMembers(
    actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly ProjectMembershipRecord[]> {
    return withTenantTransaction(this.adminPool, organizationId, actorUserId, async (connection) => {
      const result = await connection.query<MembershipRow>(
        `SELECT organization_id, project_id, user_id, role, created_at
         FROM project_memberships
         WHERE organization_id = $1 AND project_id = $2 AND revoked_at IS NULL
         ORDER BY created_at ASC, user_id ASC`,
        [organizationId, projectId],
      );
      return result.rows.map((row) => ({
        organizationId: row.organization_id,
        projectId: row.project_id,
        userId: row.user_id,
        role: row.role,
        createdAt: toDate(row.created_at),
      }));
    });
  }

  async upsertProjectRole(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    targetUserId: string,
    role: Role,
    now: Date,
  ): Promise<void> {
    await withTenantTransaction(this.adminPool, organizationId, actorUserId, async (connection) => {
      await connection.query(
        `INSERT INTO project_memberships (organization_id, project_id, user_id, role, created_at, revoked_at)
         VALUES ($1,$2,$3,$4,$5,NULL)
         ON CONFLICT (organization_id, project_id, user_id)
         DO UPDATE SET role = EXCLUDED.role, revoked_at = NULL`,
        [organizationId, projectId, targetUserId, role, now],
      );
    });
  }

  async revokeMember(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    targetUserId: string,
    revokedAt: Date,
  ): Promise<boolean> {
    return withTenantTransaction(this.adminPool, organizationId, actorUserId, async (connection) => {
      const result = await connection.query(
        `UPDATE project_memberships
         SET revoked_at = $1
         WHERE organization_id = $2 AND project_id = $3 AND user_id = $4 AND revoked_at IS NULL`,
        [revokedAt, organizationId, projectId, targetUserId],
      );
      return result.rowCount === 1;
    });
  }
}

function toDate(value: Date | string): Date {
  return value instanceof Date ? new Date(value.getTime()) : new Date(value);
}

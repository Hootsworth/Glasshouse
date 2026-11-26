import type { AuditEvent } from "../security/audit.ts";
import { withTenantTransaction, type SqlPool } from "../security/postgres.ts";
import type { DisclosureLevel, DisclosurePolicy } from "../security/types.ts";
import type { DeletionJobUpdate, GovernanceRepository } from "./repository.ts";
import {
  GovernanceError,
  type AuditQueryFilter,
  type AuditQueryResult,
  type DeletionJobRecord,
  type DeletionJobStatus,
  type PolicyScopeType,
  type StoredPolicyRecord,
} from "./types.ts";

interface PolicyRow {
  readonly id: string;
  readonly organization_id: string;
  readonly project_id: string | null;
  readonly scope_type: PolicyScopeType;
  readonly scope_id: string;
  readonly version: string;
  readonly policy_json: DisclosurePolicy;
  readonly created_by: string;
  readonly created_at: Date | string;
  readonly updated_at: Date | string;
}

interface DeletionJobRow {
  readonly id: string;
  readonly organization_id: string;
  readonly project_id: string;
  readonly asset_id: string;
  readonly requested_by: string;
  readonly status: DeletionJobStatus;
  readonly purged_object_count: number;
  readonly pending_purge_count: number;
  readonly purged_knowledge_units: number;
  readonly requested_at: Date | string;
  readonly completed_at: Date | string | null;
  readonly error_code: string | null;
}

interface AuditRow {
  readonly id: string;
  readonly request_id: string;
  readonly organization_id: string;
  readonly project_id: string | null;
  readonly actor_id: string | null;
  readonly action: string;
  readonly provider_id: string | null;
  readonly model_id: string | null;
  readonly disclosure_level: string | null;
  readonly policy_decision: "allow" | "deny" | "approval_required" | null;
  readonly duration_ms: number | null;
  readonly token_usage: number | null;
  readonly error_category: string | null;
  readonly occurred_at: Date | string;
}

/** PostgreSQL tenant-scoped repository for policies, deletion jobs, and content-free audit queries. */
export class PostgresGovernanceRepository implements GovernanceRepository {
  private readonly pool: SqlPool;

  constructor(pool: SqlPool) {
    this.pool = pool;
  }

  async upsertPolicy(actorUserId: string, record: StoredPolicyRecord): Promise<StoredPolicyRecord> {
    return withTenantTransaction(this.pool, record.organizationId, actorUserId, async (client) => {
      const result = await client.query<PolicyRow>(
        `INSERT INTO policies (
          id, organization_id, project_id, scope_type, scope_id,
          version, policy_json, created_by, created_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10)
        ON CONFLICT (organization_id, scope_type, scope_id)
        DO UPDATE SET
          project_id = EXCLUDED.project_id,
          version = EXCLUDED.version,
          policy_json = EXCLUDED.policy_json,
          updated_at = EXCLUDED.updated_at
        RETURNING id, organization_id, project_id, scope_type, scope_id,
          version, policy_json, created_by, created_at, updated_at`,
        [
          record.id,
          record.organizationId,
          record.projectId ?? null,
          record.scopeType,
          record.scopeId,
          record.version,
          JSON.stringify(record.policy),
          record.createdBy,
          record.createdAt.toISOString(),
          record.updatedAt.toISOString(),
        ],
      );
      const row = result.rows[0];
      if (!row) {
        throw new GovernanceError("invalid_input", "Failed to persist policy record");
      }
      return mapPolicyRow(row);
    });
  }

  async findPolicy(
    actorUserId: string,
    organizationId: string,
    scopeType: PolicyScopeType,
    scopeId: string,
    projectId?: string,
  ): Promise<StoredPolicyRecord | undefined> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (client) => {
      const result = projectId
        ? await client.query<PolicyRow>(
            `SELECT id, organization_id, project_id, scope_type, scope_id,
                    version, policy_json, created_by, created_at, updated_at
               FROM policies
              WHERE organization_id = $1
                AND scope_type = $2
                AND scope_id = $3
                AND (project_id = $4 OR project_id IS NULL)
              LIMIT 1`,
            [organizationId, scopeType, scopeId, projectId],
          )
        : await client.query<PolicyRow>(
            `SELECT id, organization_id, project_id, scope_type, scope_id,
                    version, policy_json, created_by, created_at, updated_at
               FROM policies
              WHERE organization_id = $1
                AND scope_type = $2
                AND scope_id = $3
              LIMIT 1`,
            [organizationId, scopeType, scopeId],
          );
      const row = result.rows[0];
      return row ? mapPolicyRow(row) : undefined;
    });
  }

  async listProjectPolicies(
    actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly StoredPolicyRecord[]> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (client) => {
      const result = await client.query<PolicyRow>(
        `SELECT id, organization_id, project_id, scope_type, scope_id,
                version, policy_json, created_by, created_at, updated_at
           FROM policies
          WHERE organization_id = $1
            AND (scope_type = 'organization' OR project_id = $2)
          ORDER BY updated_at DESC`,
        [organizationId, projectId],
      );
      return result.rows.map(mapPolicyRow);
    });
  }

  async createDeletionJob(actorUserId: string, job: DeletionJobRecord): Promise<void> {
    await withTenantTransaction(this.pool, job.organizationId, actorUserId, async (client) => {
      await client.query(
        `INSERT INTO deletion_jobs (
          id, organization_id, project_id, asset_id, requested_by, status,
          purged_object_count, pending_purge_count, purged_knowledge_units,
          requested_at, completed_at, error_code
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
        [
          job.id,
          job.organizationId,
          job.projectId,
          job.assetId,
          job.requestedBy,
          job.status,
          job.purgedObjectCount,
          job.pendingPurgeCount,
          job.purgedKnowledgeUnits,
          job.requestedAt.toISOString(),
          job.completedAt ? job.completedAt.toISOString() : null,
          job.errorCode ?? null,
        ],
      );
    });
  }

  async updateDeletionJob(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    jobId: string,
    update: DeletionJobUpdate,
  ): Promise<boolean> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (client) => {
      const result = await client.query(
        `UPDATE deletion_jobs
            SET status = $4,
                purged_object_count = $5,
                pending_purge_count = $6,
                purged_knowledge_units = $7,
                completed_at = $8,
                error_code = $9
          WHERE organization_id = $1
            AND project_id = $2
            AND id = $3`,
        [
          organizationId,
          projectId,
          jobId,
          update.status,
          update.purgedObjectCount,
          update.pendingPurgeCount,
          update.purgedKnowledgeUnits,
          update.completedAt ? update.completedAt.toISOString() : null,
          update.errorCode ?? null,
        ],
      );
      return result.rowCount > 0;
    });
  }

  async listDeletionJobs(
    actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly DeletionJobRecord[]> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (client) => {
      const result = await client.query<DeletionJobRow>(
        `SELECT id, organization_id, project_id, asset_id, requested_by, status,
                purged_object_count, pending_purge_count, purged_knowledge_units,
                requested_at, completed_at, error_code
           FROM deletion_jobs
          WHERE organization_id = $1
            AND project_id = $2
          ORDER BY requested_at DESC`,
        [organizationId, projectId],
      );
      return result.rows.map(mapDeletionJobRow);
    });
  }

  async queryAuditEvents(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    filter: AuditQueryFilter = {},
  ): Promise<AuditQueryResult> {
    const limit = clampLimit(filter.limit);
    const decoded = decodeAuditCursor(filter.cursor);

    return withTenantTransaction(this.pool, organizationId, actorUserId, async (client) => {
      const params: unknown[] = [organizationId, projectId];
      const clauses: string[] = ["organization_id = $1", "project_id = $2"];

      if (filter.action !== undefined) {
        params.push(filter.action);
        clauses.push(`action = $${params.length}`);
      }
      if (filter.policyDecision !== undefined) {
        params.push(filter.policyDecision);
        clauses.push(`policy_decision = $${params.length}`);
      }
      if (filter.since !== undefined) {
        params.push(filter.since.toISOString());
        clauses.push(`occurred_at >= $${params.length}`);
      }
      if (filter.until !== undefined) {
        params.push(filter.until.toISOString());
        clauses.push(`occurred_at <= $${params.length}`);
      }
      if (decoded !== undefined) {
        params.push(decoded.occurredAt, decoded.id);
        clauses.push(`(occurred_at, id) < ($${params.length - 1}, $${params.length})`);
      }

      params.push(limit + 1);
      const result = await client.query<AuditRow>(
        `SELECT id, request_id, organization_id, project_id, actor_id, action,
                provider_id, model_id, disclosure_level, policy_decision,
                duration_ms, token_usage, error_category, occurred_at
           FROM audit_events
          WHERE ${clauses.join(" AND ")}
          ORDER BY occurred_at DESC, id DESC
          LIMIT $${params.length}`,
        params,
      );

      const hasMore = result.rows.length > limit;
      const rows = hasMore ? result.rows.slice(0, limit) : result.rows;
      const events = rows.map(mapAuditRow);
      const lastRow = rows[rows.length - 1];
      const nextCursor =
        hasMore && lastRow
          ? encodeAuditCursor(new Date(lastRow.occurred_at).toISOString(), lastRow.id)
          : undefined;

      return {
        events,
        ...(nextCursor === undefined ? {} : { nextCursor }),
      };
    });
  }
}

function clampLimit(limit: number | undefined): number {
  if (limit === undefined || !Number.isSafeInteger(limit) || limit < 1) return 50;
  return Math.min(limit, 200);
}

function encodeAuditCursor(occurredAt: string, id: string): string {
  return Buffer.from(JSON.stringify({ occurredAt, id }), "utf8").toString("base64url");
}

function decodeAuditCursor(cursor: string | undefined): { occurredAt: string; id: string } | undefined {
  if (!cursor) return undefined;
  try {
    const parsed = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8")) as {
      occurredAt?: unknown;
      id?: unknown;
    };
    if (typeof parsed.occurredAt === "string" && typeof parsed.id === "string") {
      return { occurredAt: parsed.occurredAt, id: parsed.id };
    }
    throw new GovernanceError("invalid_input", "Malformed audit pagination cursor");
  } catch (error) {
    if (error instanceof GovernanceError) throw error;
    throw new GovernanceError("invalid_input", "Malformed audit pagination cursor");
  }
}

function mapPolicyRow(row: PolicyRow): StoredPolicyRecord {
  return {
    id: row.id,
    organizationId: row.organization_id,
    ...(row.project_id === null ? {} : { projectId: row.project_id }),
    scopeType: row.scope_type,
    scopeId: row.scope_id,
    version: row.version,
    policy: {
      maxDisclosure: row.policy_json.maxDisclosure as DisclosureLevel,
      allowedCategories: [...row.policy_json.allowedCategories],
      prohibitedCategories: [...row.policy_json.prohibitedCategories],
      allowedProviders: [...row.policy_json.allowedProviders],
      requireHumanApproval: Boolean(row.policy_json.requireHumanApproval),
    },
    createdBy: row.created_by,
    createdAt: new Date(row.created_at),
    updatedAt: new Date(row.updated_at),
  };
}

function mapDeletionJobRow(row: DeletionJobRow): DeletionJobRecord {
  return {
    id: row.id,
    organizationId: row.organization_id,
    projectId: row.project_id,
    assetId: row.asset_id,
    requestedBy: row.requested_by,
    status: row.status,
    purgedObjectCount: Number(row.purged_object_count),
    pendingPurgeCount: Number(row.pending_purge_count),
    purgedKnowledgeUnits: Number(row.purged_knowledge_units),
    requestedAt: new Date(row.requested_at),
    ...(row.completed_at === null ? {} : { completedAt: new Date(row.completed_at) }),
    ...(row.error_code === null ? {} : { errorCode: row.error_code }),
  };
}

function mapAuditRow(row: AuditRow): AuditEvent {
  return {
    requestId: row.request_id,
    organizationId: row.organization_id,
    action: row.action,
    occurredAt: new Date(row.occurred_at).toISOString(),
    ...(row.project_id === null ? {} : { projectId: row.project_id }),
    ...(row.actor_id === null ? {} : { actorId: row.actor_id }),
    ...(row.provider_id === null ? {} : { providerId: row.provider_id }),
    ...(row.model_id === null ? {} : { modelId: row.model_id }),
    ...(row.disclosure_level === null ? {} : { disclosureLevel: row.disclosure_level }),
    ...(row.policy_decision === null ? {} : { policyDecision: row.policy_decision }),
    ...(row.duration_ms === null ? {} : { durationMs: Number(row.duration_ms) }),
    ...(row.token_usage === null ? {} : { tokenUsage: Number(row.token_usage) }),
    ...(row.error_category === null ? {} : { errorCategory: row.error_category }),
  };
}

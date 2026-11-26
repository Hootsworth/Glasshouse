import { withTenantTransaction, type SqlPool } from "../security/postgres.ts";
import type { DisclosureLevel } from "../security/types.ts";
import { parseWrappedKey } from "../vault/postgres.ts";
import type { TemporaryMappingRepository } from "./mapping-vault.ts";
import type { TaskRepository, TaskStatusUpdate } from "./repository.ts";
import type {
  DisclosureReceipt,
  TaskDecisionCode,
  TaskOperation,
  TaskRecord,
  TaskStatus,
  TemporaryMappingRecord,
  TransformationType,
} from "./types.ts";

interface TaskRow {
  readonly id: string;
  readonly organization_id: string;
  readonly project_id: string;
  readonly requester_id: string;
  readonly status: TaskStatus;
  readonly operation: TaskOperation;
  readonly policy_version: string;
  readonly provider_id: string | null;
  readonly model_id: string | null;
  readonly disclosure_level: DisclosureLevel;
  readonly decision_code: TaskDecisionCode;
  readonly created_at: Date | string;
  readonly completed_at: Date | string | null;
}

interface ReceiptRow {
  readonly id: string;
  readonly task_id: string;
  readonly organization_id: string;
  readonly project_id: string;
  readonly metadata_json: unknown;
  readonly transformation_types: readonly TransformationType[];
  readonly categories_used: readonly string[];
  readonly categories_withheld: readonly string[];
  readonly validation_result: "passed" | "failed" | "skipped";
  readonly created_at: Date | string;
}

interface MappingRow {
  readonly task_id: string;
  readonly organization_id: string;
  readonly project_id: string;
  readonly encryption_algorithm: "AES-256-GCM";
  readonly encryption_nonce: string;
  readonly encryption_tag: string;
  readonly wrapped_data_key: unknown;
  readonly mapping_ciphertext: string;
  readonly created_at: Date | string;
  readonly expires_at: Date | string;
}

/** PostgreSQL task and disclosure receipt repository scoped by tenant RLS. */
export class PostgresTaskRepository implements TaskRepository {
  private readonly pool: SqlPool;

  constructor(pool: SqlPool) {
    this.pool = pool;
  }

  async saveTaskAndReceipt(
    actorUserId: string,
    task: TaskRecord,
    receipt: DisclosureReceipt,
  ): Promise<void> {
    await withTenantTransaction(this.pool, task.organizationId, actorUserId, async (connection) => {
      await connection.query(
        `INSERT INTO tasks
          (id, organization_id, project_id, requester_id, status, operation, policy_version,
           provider_id, model_id, disclosure_level, decision_code, created_at, completed_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
        [
          task.id,
          task.organizationId,
          task.projectId,
          task.requesterId,
          task.status,
          task.operation,
          task.policyVersion,
          task.providerId ?? null,
          task.modelId ?? null,
          task.disclosureLevel,
          task.decisionCode,
          task.createdAt,
          task.completedAt ?? null,
        ],
      );

      await connection.query(
        `INSERT INTO disclosure_receipts
          (id, task_id, organization_id, project_id, transformation_types, categories_used,
           categories_withheld, validation_result, metadata_json, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10)`,
        [
          receipt.id,
          receipt.taskId,
          receipt.organizationId,
          receipt.projectId,
          receipt.transformationTypes,
          receipt.categoriesUsed,
          receipt.categoriesWithheld,
          receipt.validationResult,
          JSON.stringify({
            operation: receipt.operation,
            disclosureLevel: receipt.disclosureLevel,
            unitsIncludedCount: receipt.unitsIncludedCount,
            unitsWithheldCount: receipt.unitsWithheldCount,
            validationCodes: receipt.validationCodes,
            heuristicNotice: receipt.heuristicNotice,
            ...(receipt.mappingId === undefined ? {} : { mappingId: receipt.mappingId }),
          }),
          receipt.createdAt,
        ],
      );
    });
  }

  async updateTaskStatus(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
    update: TaskStatusUpdate,
  ): Promise<boolean> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const result = await connection.query(
        `UPDATE tasks
         SET status = $1,
             decision_code = $2,
             provider_id = COALESCE($3, provider_id),
             model_id = COALESCE($4, model_id),
             completed_at = COALESCE($5, completed_at)
         WHERE organization_id = $6 AND project_id = $7 AND id = $8`,
        [
          update.status,
          update.decisionCode,
          update.providerId ?? null,
          update.modelId ?? null,
          update.completedAt ?? null,
          organizationId,
          projectId,
          taskId,
        ],
      );
      return result.rowCount === 1;
    });
  }

  async findTask(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
  ): Promise<TaskRecord | undefined> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const result = await connection.query<TaskRow>(
        `SELECT id, organization_id, project_id, requester_id, status, operation, policy_version,
                provider_id, model_id, disclosure_level, decision_code, created_at, completed_at
         FROM tasks
         WHERE organization_id = $1 AND project_id = $2 AND id = $3`,
        [organizationId, projectId, taskId],
      );
      const row = result.rows[0];
      return row ? mapTaskRow(row) : undefined;
    });
  }

  async findReceiptByTask(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
  ): Promise<DisclosureReceipt | undefined> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const result = await connection.query<ReceiptRow>(
        `SELECT id, task_id, organization_id, project_id, transformation_types, categories_used,
                categories_withheld, validation_result, metadata_json, created_at
         FROM disclosure_receipts
         WHERE organization_id = $1 AND project_id = $2 AND task_id = $3`,
        [organizationId, projectId, taskId],
      );
      const row = result.rows[0];
      return row ? mapReceiptRow(row) : undefined;
    });
  }
}

/** PostgreSQL temporary pseudonym mapping repository scoped by tenant RLS. */
export class PostgresTemporaryMappingRepository implements TemporaryMappingRepository {
  private readonly pool: SqlPool;

  constructor(pool: SqlPool) {
    this.pool = pool;
  }

  async put(actorUserId: string, record: TemporaryMappingRecord): Promise<void> {
    await withTenantTransaction(this.pool, record.organizationId, actorUserId, async (connection) => {
      await connection.query(
        `INSERT INTO temporary_mappings
          (task_id, organization_id, project_id, encryption_algorithm, encryption_nonce,
           encryption_tag, wrapped_data_key, mapping_ciphertext, created_at, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10)
         ON CONFLICT (organization_id, project_id, task_id)
         DO UPDATE SET encryption_algorithm = EXCLUDED.encryption_algorithm,
                       encryption_nonce = EXCLUDED.encryption_nonce,
                       encryption_tag = EXCLUDED.encryption_tag,
                       wrapped_data_key = EXCLUDED.wrapped_data_key,
                       mapping_ciphertext = EXCLUDED.mapping_ciphertext,
                       expires_at = EXCLUDED.expires_at`,
        [
          record.taskId,
          record.organizationId,
          record.projectId,
          record.encryptionAlgorithm,
          record.encryptionNonce,
          record.encryptionTag,
          JSON.stringify(record.wrappedDataKey),
          record.mappingCiphertext,
          record.createdAt,
          record.expiresAt,
        ],
      );
    });
  }

  async find(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
  ): Promise<TemporaryMappingRecord | undefined> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const result = await connection.query<MappingRow>(
        `SELECT task_id, organization_id, project_id, encryption_algorithm, encryption_nonce,
                encryption_tag, wrapped_data_key, mapping_ciphertext, created_at, expires_at
         FROM temporary_mappings
         WHERE organization_id = $1 AND project_id = $2 AND task_id = $3`,
        [organizationId, projectId, taskId],
      );
      const row = result.rows[0];
      if (!row) return undefined;
      return {
        taskId: row.task_id,
        organizationId: row.organization_id,
        projectId: row.project_id,
        encryptionAlgorithm: row.encryption_algorithm,
        encryptionNonce: row.encryption_nonce,
        encryptionTag: row.encryption_tag,
        wrappedDataKey: parseWrappedKey(row.wrapped_data_key),
        mappingCiphertext: row.mapping_ciphertext,
        createdAt: toDate(row.created_at),
        expiresAt: toDate(row.expires_at),
      };
    });
  }

  async delete(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
  ): Promise<boolean> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const result = await connection.query(
        `DELETE FROM temporary_mappings
         WHERE organization_id = $1 AND project_id = $2 AND task_id = $3`,
        [organizationId, projectId, taskId],
      );
      return result.rowCount === 1;
    });
  }

  async purgeExpired(_now: Date): Promise<number> {
    return 0;
  }
}

function mapTaskRow(row: TaskRow): TaskRecord {
  const completedAt = row.completed_at === null ? undefined : toDate(row.completed_at);
  return {
    id: row.id,
    organizationId: row.organization_id,
    projectId: row.project_id,
    requesterId: row.requester_id,
    status: row.status,
    operation: row.operation,
    policyVersion: row.policy_version,
    ...(row.provider_id === null ? {} : { providerId: row.provider_id }),
    ...(row.model_id === null ? {} : { modelId: row.model_id }),
    disclosureLevel: row.disclosure_level,
    decisionCode: row.decision_code,
    createdAt: toDate(row.created_at),
    ...(completedAt === undefined ? {} : { completedAt }),
  };
}

function mapReceiptRow(row: ReceiptRow): DisclosureReceipt {
  const meta = (
    typeof row.metadata_json === "string" ? JSON.parse(row.metadata_json) : row.metadata_json
  ) as {
    readonly operation: TaskOperation;
    readonly disclosureLevel: DisclosureLevel;
    readonly unitsIncludedCount: number;
    readonly unitsWithheldCount: number;
    readonly validationCodes: readonly string[];
    readonly heuristicNotice: string;
    readonly mappingId?: string;
  };
  return {
    id: row.id,
    taskId: row.task_id,
    organizationId: row.organization_id,
    projectId: row.project_id,
    operation: meta.operation,
    disclosureLevel: meta.disclosureLevel,
    transformationTypes: [...row.transformation_types],
    categoriesUsed: [...row.categories_used],
    categoriesWithheld: [...row.categories_withheld],
    unitsIncludedCount: meta.unitsIncludedCount,
    unitsWithheldCount: meta.unitsWithheldCount,
    validationResult: row.validation_result,
    validationCodes: [...meta.validationCodes],
    heuristicNotice: meta.heuristicNotice,
    ...(meta.mappingId === undefined ? {} : { mappingId: meta.mappingId }),
    createdAt: toDate(row.created_at),
  };
}

function toDate(value: Date | string): Date {
  return value instanceof Date ? new Date(value.getTime()) : new Date(value);
}

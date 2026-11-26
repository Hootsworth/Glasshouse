import { withTenantTransaction, type SqlPool } from "../security/postgres.ts";
import type { KnowledgeRepository } from "./repository.ts";
import {
  SENSITIVITY_RANK,
  type AssetKnowledgeResult,
  type ClassificationEvidence,
  type KnowledgeEdgeRecord,
  type KnowledgeQueryFilter,
  type KnowledgeRelation,
  type KnowledgeUnitKind,
  type KnowledgeUnitRecord,
  type Provenance,
  type SensitivityLevel,
  type SourceLocator,
} from "./types.ts";

interface KnowledgeUnitRow {
  readonly id: string;
  readonly organization_id: string;
  readonly project_id: string;
  readonly asset_id: string;
  readonly version: number;
  readonly kind: KnowledgeUnitKind;
  readonly normalized_data: unknown;
  readonly sensitivity: SensitivityLevel;
  readonly categories: readonly string[];
  readonly evidence: unknown;
  readonly confidence: number;
  readonly source_locator: unknown;
  readonly provenance: unknown;
  readonly created_at: Date | string;
  readonly deleted_at: Date | string | null;
}

interface KnowledgeEdgeRow {
  readonly id: string;
  readonly organization_id: string;
  readonly project_id: string;
  readonly asset_id: string;
  readonly version: number;
  readonly source_unit_id: string;
  readonly relation: KnowledgeRelation;
  readonly target_unit_id: string;
  readonly confidence: number;
  readonly provenance: unknown;
  readonly created_at: Date | string;
  readonly deleted_at: Date | string | null;
}

/** PostgreSQL knowledge-graph repository bound to transaction-local tenant RLS context. */
export class PostgresKnowledgeRepository implements KnowledgeRepository {
  private readonly pool: SqlPool;

  constructor(pool: SqlPool) {
    this.pool = pool;
  }

  async replaceAssetVersionKnowledge(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    version: number,
    units: readonly KnowledgeUnitRecord[],
    edges: readonly KnowledgeEdgeRecord[],
    replacedAt: Date,
  ): Promise<void> {
    await withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      await connection.query(
        `UPDATE knowledge_edges
         SET deleted_at = $1
         WHERE organization_id = $2
           AND project_id = $3
           AND asset_id = $4
           AND version = $5
           AND deleted_at IS NULL`,
        [replacedAt, organizationId, projectId, assetId, version],
      );

      await connection.query(
        `UPDATE knowledge_units
         SET deleted_at = $1
         WHERE organization_id = $2
           AND project_id = $3
           AND asset_id = $4
           AND version = $5
           AND deleted_at IS NULL`,
        [replacedAt, organizationId, projectId, assetId, version],
      );

      for (const unit of units) {
        await connection.query(
          `INSERT INTO knowledge_units
            (id, organization_id, project_id, asset_id, version, kind, normalized_data,
             sensitivity, categories, evidence, confidence, source_locator, provenance, created_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10::jsonb,$11,$12::jsonb,$13::jsonb,$14)`,
          [
            unit.id,
            unit.organizationId,
            unit.projectId,
            unit.assetId,
            unit.version,
            unit.kind,
            JSON.stringify(unit.normalizedData),
            unit.sensitivity,
            unit.categories,
            JSON.stringify(unit.evidence),
            unit.confidence,
            JSON.stringify(unit.sourceLocator),
            JSON.stringify(unit.provenance),
            unit.createdAt,
          ],
        );
      }

      for (const edge of edges) {
        await connection.query(
          `INSERT INTO knowledge_edges
            (id, organization_id, project_id, asset_id, version, source_unit_id,
             relation, target_unit_id, confidence, provenance, created_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11)`,
          [
            edge.id,
            edge.organizationId,
            edge.projectId,
            edge.assetId,
            edge.version,
            edge.sourceUnitId,
            edge.relation,
            edge.targetUnitId,
            edge.confidence,
            JSON.stringify(edge.provenance),
            edge.createdAt,
          ],
        );
      }
    });
  }

  async listAssetVersionKnowledge(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    version: number,
  ): Promise<AssetKnowledgeResult> {
    return this.queryProjectKnowledge(actorUserId, organizationId, projectId, {
      assetId,
      version,
    });
  }

  async queryProjectKnowledge(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    filter?: KnowledgeQueryFilter,
  ): Promise<AssetKnowledgeResult> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const conditions: string[] = [
        "organization_id = $1",
        "project_id = $2",
        "deleted_at IS NULL",
      ];
      const values: unknown[] = [organizationId, projectId];

      if (filter?.assetId !== undefined) {
        values.push(filter.assetId);
        conditions.push(`asset_id = $${values.length}`);
      }
      if (filter?.version !== undefined) {
        values.push(filter.version);
        conditions.push(`version = $${values.length}`);
      }
      if (filter?.kind !== undefined) {
        values.push(filter.kind);
        conditions.push(`kind = $${values.length}`);
      }
      if (filter?.maxSensitivity !== undefined) {
        const allowedSensitivities = (Object.keys(SENSITIVITY_RANK) as SensitivityLevel[]).filter(
          (level) => SENSITIVITY_RANK[level] <= SENSITIVITY_RANK[filter.maxSensitivity!],
        );
        values.push(allowedSensitivities);
        conditions.push(`sensitivity = ANY($${values.length})`);
      }
      if (filter?.category !== undefined) {
        values.push(filter.category);
        conditions.push(`$${values.length} = ANY(categories)`);
      }

      const unitResult = await connection.query<KnowledgeUnitRow>(
        `SELECT id, organization_id, project_id, asset_id, version, kind, normalized_data,
                sensitivity, categories, evidence, confidence, source_locator, provenance,
                created_at, deleted_at
         FROM knowledge_units
         WHERE ${conditions.join(" AND ")}
         ORDER BY created_at ASC, id ASC`,
        values,
      );

      const units = unitResult.rows.map(mapKnowledgeUnitRow);
      if (units.length === 0) {
        return { units: [], edges: [] };
      }

      const unitIds = units.map((unit) => unit.id);
      const edgeResult = await connection.query<KnowledgeEdgeRow>(
        `SELECT id, organization_id, project_id, asset_id, version, source_unit_id,
                relation, target_unit_id, confidence, provenance, created_at, deleted_at
         FROM knowledge_edges
         WHERE organization_id = $1
           AND project_id = $2
           AND deleted_at IS NULL
           AND source_unit_id = ANY($3)
           AND target_unit_id = ANY($3)
         ORDER BY created_at ASC, id ASC`,
        [organizationId, projectId, unitIds],
      );

      return {
        units,
        edges: edgeResult.rows.map(mapKnowledgeEdgeRow),
      };
    });
  }

  async markAssetDeleted(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    deletedAt: Date,
  ): Promise<number> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      await connection.query(
        `UPDATE knowledge_edges
         SET deleted_at = $1
         WHERE organization_id = $2
           AND project_id = $3
           AND asset_id = $4
           AND deleted_at IS NULL`,
        [deletedAt, organizationId, projectId, assetId],
      );

      const unitResult = await connection.query(
        `UPDATE knowledge_units
         SET deleted_at = $1
         WHERE organization_id = $2
           AND project_id = $3
           AND asset_id = $4
           AND deleted_at IS NULL`,
        [deletedAt, organizationId, projectId, assetId],
      );

      return unitResult.rowCount ?? 0;
    });
  }
}

function mapKnowledgeUnitRow(row: KnowledgeUnitRow): KnowledgeUnitRecord {
  const deletedAt = row.deleted_at === null ? undefined : toDate(row.deleted_at);
  return {
    id: row.id,
    organizationId: row.organization_id,
    projectId: row.project_id,
    assetId: row.asset_id,
    version: row.version,
    kind: row.kind,
    normalizedData: parseJsonValue(row.normalized_data) as Readonly<Record<string, unknown>>,
    sensitivity: row.sensitivity,
    categories: [...row.categories],
    evidence: parseJsonValue(row.evidence) as readonly ClassificationEvidence[],
    confidence: row.confidence,
    sourceLocator: parseJsonValue(row.source_locator) as SourceLocator,
    provenance: parseJsonValue(row.provenance) as Provenance,
    createdAt: toDate(row.created_at),
    ...(deletedAt === undefined ? {} : { deletedAt }),
  };
}

function mapKnowledgeEdgeRow(row: KnowledgeEdgeRow): KnowledgeEdgeRecord {
  const deletedAt = row.deleted_at === null ? undefined : toDate(row.deleted_at);
  return {
    id: row.id,
    organizationId: row.organization_id,
    projectId: row.project_id,
    assetId: row.asset_id,
    version: row.version,
    sourceUnitId: row.source_unit_id,
    relation: row.relation,
    targetUnitId: row.target_unit_id,
    confidence: row.confidence,
    provenance: parseJsonValue(row.provenance) as Provenance,
    createdAt: toDate(row.created_at),
    ...(deletedAt === undefined ? {} : { deletedAt }),
  };
}

function parseJsonValue(raw: unknown): unknown {
  if (typeof raw === "string") {
    return JSON.parse(raw) as unknown;
  }
  return raw;
}

function toDate(value: Date | string): Date {
  return value instanceof Date ? new Date(value.getTime()) : new Date(value);
}

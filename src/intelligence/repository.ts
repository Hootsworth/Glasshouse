import {
  SENSITIVITY_RANK,
  type AssetKnowledgeResult,
  type KnowledgeEdgeRecord,
  type KnowledgeQueryFilter,
  type KnowledgeUnitRecord,
} from "./types.ts";

export interface KnowledgeRepository {
  replaceAssetVersionKnowledge(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    version: number,
    units: readonly KnowledgeUnitRecord[],
    edges: readonly KnowledgeEdgeRecord[],
    replacedAt: Date,
  ): Promise<void>;
  listAssetVersionKnowledge(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    version: number,
  ): Promise<AssetKnowledgeResult>;
  queryProjectKnowledge(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    filter?: KnowledgeQueryFilter,
  ): Promise<AssetKnowledgeResult>;
  markAssetDeleted(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    deletedAt: Date,
  ): Promise<number>;
}

/** Test/local in-memory knowledge repository; production must use PostgresKnowledgeRepository. */
export class InMemoryKnowledgeRepository implements KnowledgeRepository {
  private readonly units = new Map<string, KnowledgeUnitRecord>();
  private readonly edges = new Map<string, KnowledgeEdgeRecord>();

  async replaceAssetVersionKnowledge(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    version: number,
    units: readonly KnowledgeUnitRecord[],
    edges: readonly KnowledgeEdgeRecord[],
    replacedAt: Date,
  ): Promise<void> {
    for (const [key, edge] of this.edges.entries()) {
      if (
        edge.organizationId === organizationId &&
        edge.projectId === projectId &&
        edge.assetId === assetId &&
        edge.version === version &&
        !edge.deletedAt
      ) {
        this.edges.set(key, { ...edge, deletedAt: new Date(replacedAt.getTime()) });
      }
    }

    for (const [key, unit] of this.units.entries()) {
      if (
        unit.organizationId === organizationId &&
        unit.projectId === projectId &&
        unit.assetId === assetId &&
        unit.version === version &&
        !unit.deletedAt
      ) {
        this.units.set(key, { ...unit, deletedAt: new Date(replacedAt.getTime()) });
      }
    }

    for (const unit of units) {
      this.units.set(recordKey(organizationId, projectId, unit.id), cloneUnit(unit));
    }
    for (const edge of edges) {
      this.edges.set(recordKey(organizationId, projectId, edge.id), cloneEdge(edge));
    }
  }

  async listAssetVersionKnowledge(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    version: number,
  ): Promise<AssetKnowledgeResult> {
    return this.queryProjectKnowledge(_actorUserId, organizationId, projectId, {
      assetId,
      version,
    });
  }

  async queryProjectKnowledge(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    filter?: KnowledgeQueryFilter,
  ): Promise<AssetKnowledgeResult> {
    const matchedUnits: KnowledgeUnitRecord[] = [];
    const maxRank =
      filter?.maxSensitivity === undefined ? undefined : SENSITIVITY_RANK[filter.maxSensitivity];

    for (const unit of this.units.values()) {
      if (
        unit.organizationId !== organizationId ||
        unit.projectId !== projectId ||
        unit.deletedAt !== undefined
      ) {
        continue;
      }
      if (filter?.assetId !== undefined && unit.assetId !== filter.assetId) continue;
      if (filter?.version !== undefined && unit.version !== filter.version) continue;
      if (filter?.kind !== undefined && unit.kind !== filter.kind) continue;
      if (maxRank !== undefined && SENSITIVITY_RANK[unit.sensitivity] > maxRank) continue;
      if (filter?.category !== undefined && !unit.categories.includes(filter.category)) continue;
      matchedUnits.push(cloneUnit(unit));
    }

    matchedUnits.sort(
      (a, b) => a.createdAt.getTime() - b.createdAt.getTime() || a.id.localeCompare(b.id),
    );
    const unitIds = new Set(matchedUnits.map((u) => u.id));

    const matchedEdges: KnowledgeEdgeRecord[] = [];
    for (const edge of this.edges.values()) {
      if (
        edge.organizationId !== organizationId ||
        edge.projectId !== projectId ||
        edge.deletedAt !== undefined
      ) {
        continue;
      }
      if (unitIds.has(edge.sourceUnitId) && unitIds.has(edge.targetUnitId)) {
        matchedEdges.push(cloneEdge(edge));
      }
    }
    matchedEdges.sort(
      (a, b) => a.createdAt.getTime() - b.createdAt.getTime() || a.id.localeCompare(b.id),
    );

    return {
      units: matchedUnits,
      edges: matchedEdges,
    };
  }

  async markAssetDeleted(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    assetId: string,
    deletedAt: Date,
  ): Promise<number> {
    let deletedUnits = 0;
    for (const [key, edge] of this.edges.entries()) {
      if (
        edge.organizationId === organizationId &&
        edge.projectId === projectId &&
        edge.assetId === assetId &&
        !edge.deletedAt
      ) {
        this.edges.set(key, { ...edge, deletedAt: new Date(deletedAt.getTime()) });
      }
    }

    for (const [key, unit] of this.units.entries()) {
      if (
        unit.organizationId === organizationId &&
        unit.projectId === projectId &&
        unit.assetId === assetId &&
        !unit.deletedAt
      ) {
        this.units.set(key, { ...unit, deletedAt: new Date(deletedAt.getTime()) });
        deletedUnits += 1;
      }
    }
    return deletedUnits;
  }
}

function recordKey(organizationId: string, projectId: string, id: string): string {
  return JSON.stringify([organizationId, projectId, id]);
}

function cloneUnit(unit: KnowledgeUnitRecord): KnowledgeUnitRecord {
  return {
    ...unit,
    normalizedData: structuredClone(unit.normalizedData),
    categories: [...unit.categories],
    evidence: unit.evidence.map((e) => ({ ...e })),
    sourceLocator: structuredClone(unit.sourceLocator),
    provenance: structuredClone(unit.provenance),
    createdAt: new Date(unit.createdAt.getTime()),
    ...(unit.deletedAt === undefined ? {} : { deletedAt: new Date(unit.deletedAt.getTime()) }),
  };
}

function cloneEdge(edge: KnowledgeEdgeRecord): KnowledgeEdgeRecord {
  return {
    ...edge,
    provenance: structuredClone(edge.provenance),
    createdAt: new Date(edge.createdAt.getTime()),
    ...(edge.deletedAt === undefined ? {} : { deletedAt: new Date(edge.deletedAt.getTime()) }),
  };
}

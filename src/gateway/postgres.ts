import { withTenantTransaction, type SqlPool } from "../security/postgres.ts";
import type { ProviderConfigRepository } from "./repository.ts";
import type {
  ProviderConfigRecord,
  ProviderEvidenceRecord,
  ProviderModelMetadata,
  RetentionClaim,
  TrainingClaim,
} from "./types.ts";

interface ProviderConfigRow {
  readonly id: string;
  readonly organization_id: string;
  readonly provider: string;
  readonly region: string;
  readonly enabled: boolean;
  readonly model_allowlist: readonly string[];
  readonly secret_reference: string;
  readonly terms_evidence: unknown;
  readonly retention_claim: RetentionClaim;
  readonly training_claim: TrainingClaim;
  readonly zdr_evidence: unknown;
  readonly created_at: Date | string;
  readonly updated_at: Date | string;
}

/** PostgreSQL provider configuration repository scoped by organization RLS. */
export class PostgresProviderConfigRepository implements ProviderConfigRepository {
  private readonly pool: SqlPool;

  constructor(pool: SqlPool) {
    this.pool = pool;
  }

  async upsert(actorUserId: string, config: ProviderConfigRecord): Promise<void> {
    await withTenantTransaction(this.pool, config.organizationId, actorUserId, async (connection) => {
      await connection.query(
        `INSERT INTO provider_configs
          (id, organization_id, provider, region, enabled, model_allowlist, secret_reference,
           terms_evidence, retention_claim, training_claim, zdr_evidence, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11::jsonb,$12,$13)
         ON CONFLICT (organization_id, provider)
         DO UPDATE SET region = EXCLUDED.region,
                       enabled = EXCLUDED.enabled,
                       model_allowlist = EXCLUDED.model_allowlist,
                       secret_reference = EXCLUDED.secret_reference,
                       terms_evidence = EXCLUDED.terms_evidence,
                       retention_claim = EXCLUDED.retention_claim,
                       training_claim = EXCLUDED.training_claim,
                       zdr_evidence = EXCLUDED.zdr_evidence,
                       updated_at = EXCLUDED.updated_at`,
        [
          config.id,
          config.organizationId,
          config.providerId,
          config.region,
          config.enabled,
          config.modelAllowlist,
          config.secretReference,
          JSON.stringify({
            contractReference: config.evidence.contractReference,
            reviewedAt: config.evidence.reviewedAt,
            models: config.models,
          }),
          config.evidence.retentionClaim,
          config.evidence.trainingClaim,
          JSON.stringify({ zdrVerified: config.evidence.zdrVerified }),
          config.createdAt,
          config.updatedAt,
        ],
      );
    });
  }

  async listByOrganization(
    actorUserId: string,
    organizationId: string,
  ): Promise<readonly ProviderConfigRecord[]> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const result = await connection.query<ProviderConfigRow>(
        `SELECT id, organization_id, provider, region, enabled, model_allowlist, secret_reference,
                terms_evidence, retention_claim, training_claim, zdr_evidence, created_at, updated_at
         FROM provider_configs
         WHERE organization_id = $1
         ORDER BY provider ASC`,
        [organizationId],
      );
      return result.rows.map(mapProviderRow);
    });
  }

  async findByProvider(
    actorUserId: string,
    organizationId: string,
    providerId: string,
  ): Promise<ProviderConfigRecord | undefined> {
    return withTenantTransaction(this.pool, organizationId, actorUserId, async (connection) => {
      const result = await connection.query<ProviderConfigRow>(
        `SELECT id, organization_id, provider, region, enabled, model_allowlist, secret_reference,
                terms_evidence, retention_claim, training_claim, zdr_evidence, created_at, updated_at
         FROM provider_configs
         WHERE organization_id = $1 AND provider = $2`,
        [organizationId, providerId],
      );
      const row = result.rows[0];
      return row ? mapProviderRow(row) : undefined;
    });
  }
}

function mapProviderRow(row: ProviderConfigRow): ProviderConfigRecord {
  const terms = parseJsonObj(row.terms_evidence) as {
    readonly contractReference?: string;
    readonly reviewedAt?: string;
    readonly models?: readonly ProviderModelMetadata[];
  };
  const zdr = parseJsonObj(row.zdr_evidence) as { readonly zdrVerified?: boolean };
  const evidence: ProviderEvidenceRecord = {
    contractReference: terms.contractReference ?? "unrecorded",
    reviewedAt: terms.reviewedAt ?? "",
    retentionClaim: row.retention_claim,
    trainingClaim: row.training_claim,
    zdrVerified: zdr.zdrVerified === true,
  };
  return {
    id: row.id,
    organizationId: row.organization_id,
    providerId: row.provider,
    region: row.region,
    enabled: row.enabled,
    modelAllowlist: [...row.model_allowlist],
    models: Array.isArray(terms.models) ? terms.models : [],
    secretReference: row.secret_reference,
    evidence,
    createdAt: toDate(row.created_at),
    updatedAt: toDate(row.updated_at),
  };
}

function parseJsonObj(raw: unknown): Record<string, unknown> {
  if (typeof raw === "string") {
    return JSON.parse(raw) as Record<string, unknown>;
  }
  return (raw ?? {}) as Record<string, unknown>;
}

function toDate(value: Date | string): Date {
  return value instanceof Date ? new Date(value.getTime()) : new Date(value);
}

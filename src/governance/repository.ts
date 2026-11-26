import type { AuditEvent, InMemoryAuditSink } from "../security/audit.ts";
import type {
  AuditQueryFilter,
  AuditQueryResult,
  DeletionJobRecord,
  DeletionJobStatus,
  PolicyScopeType,
  StoredPolicyRecord,
} from "./types.ts";

export interface DeletionJobUpdate {
  readonly status: DeletionJobStatus;
  readonly purgedObjectCount: number;
  readonly pendingPurgeCount: number;
  readonly purgedKnowledgeUnits: number;
  readonly completedAt?: Date;
  readonly errorCode?: string;
}

export interface GovernanceRepository {
  upsertPolicy(actorUserId: string, record: StoredPolicyRecord): Promise<StoredPolicyRecord>;
  findPolicy(
    actorUserId: string,
    organizationId: string,
    scopeType: PolicyScopeType,
    scopeId: string,
    projectId?: string,
  ): Promise<StoredPolicyRecord | undefined>;
  listProjectPolicies(
    actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly StoredPolicyRecord[]>;
  createDeletionJob(actorUserId: string, job: DeletionJobRecord): Promise<void>;
  updateDeletionJob(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    jobId: string,
    update: DeletionJobUpdate,
  ): Promise<boolean>;
  listDeletionJobs(
    actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly DeletionJobRecord[]>;
  queryAuditEvents(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    filter?: AuditQueryFilter,
  ): Promise<AuditQueryResult>;
}

/** Test/local in-memory governance repository; production must use PostgresGovernanceRepository. */
export class InMemoryGovernanceRepository implements GovernanceRepository {
  private readonly policies = new Map<string, StoredPolicyRecord>();
  private readonly deletionJobs = new Map<string, DeletionJobRecord>();
  private readonly auditSink: InMemoryAuditSink | undefined;

  constructor(auditSink?: InMemoryAuditSink) {
    this.auditSink = auditSink;
  }

  async upsertPolicy(_actorUserId: string, record: StoredPolicyRecord): Promise<StoredPolicyRecord> {
    const key = policyKey(record.organizationId, record.scopeType, record.scopeId, record.projectId);
    const existing = this.policies.get(key);
    const saved: StoredPolicyRecord = {
      ...clonePolicyRecord(record),
      id: existing ? existing.id : record.id,
      createdAt: existing ? new Date(existing.createdAt.getTime()) : new Date(record.createdAt.getTime()),
    };
    this.policies.set(key, saved);
    return clonePolicyRecord(saved);
  }

  async findPolicy(
    _actorUserId: string,
    organizationId: string,
    scopeType: PolicyScopeType,
    scopeId: string,
    projectId?: string,
  ): Promise<StoredPolicyRecord | undefined> {
    const key = policyKey(organizationId, scopeType, scopeId, projectId);
    const found = this.policies.get(key);
    return found ? clonePolicyRecord(found) : undefined;
  }

  async listProjectPolicies(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly StoredPolicyRecord[]> {
    const results: StoredPolicyRecord[] = [];
    for (const record of this.policies.values()) {
      if (record.organizationId !== organizationId) continue;
      if (record.scopeType === "organization" || record.projectId === projectId) {
        results.push(clonePolicyRecord(record));
      }
    }
    return results.sort((a, b) => b.updatedAt.getTime() - a.updatedAt.getTime());
  }

  async createDeletionJob(_actorUserId: string, job: DeletionJobRecord): Promise<void> {
    this.deletionJobs.set(jobKey(job.organizationId, job.projectId, job.id), cloneDeletionJob(job));
  }

  async updateDeletionJob(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    jobId: string,
    update: DeletionJobUpdate,
  ): Promise<boolean> {
    const key = jobKey(organizationId, projectId, jobId);
    const existing = this.deletionJobs.get(key);
    if (!existing) return false;
    this.deletionJobs.set(key, {
      ...existing,
      status: update.status,
      purgedObjectCount: update.purgedObjectCount,
      pendingPurgeCount: update.pendingPurgeCount,
      purgedKnowledgeUnits: update.purgedKnowledgeUnits,
      ...(update.completedAt === undefined ? {} : { completedAt: new Date(update.completedAt.getTime()) }),
      ...(update.errorCode === undefined ? {} : { errorCode: update.errorCode }),
    });
    return true;
  }

  async listDeletionJobs(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly DeletionJobRecord[]> {
    const jobs: DeletionJobRecord[] = [];
    for (const job of this.deletionJobs.values()) {
      if (job.organizationId === organizationId && job.projectId === projectId) {
        jobs.push(cloneDeletionJob(job));
      }
    }
    return jobs.sort((a, b) => b.requestedAt.getTime() - a.requestedAt.getTime());
  }

  async queryAuditEvents(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    filter: AuditQueryFilter = {},
  ): Promise<AuditQueryResult> {
    const rawEvents = this.auditSink ? this.auditSink.events : [];
    const filtered = rawEvents
      .filter((event) => {
        if (event.organizationId !== organizationId || event.projectId !== projectId) return false;
        if (filter.action !== undefined && event.action !== filter.action) return false;
        if (filter.policyDecision !== undefined && event.policyDecision !== filter.policyDecision) {
          return false;
        }
        const occurredAtDate = new Date(event.occurredAt);
        if (filter.since !== undefined && occurredAtDate < filter.since) return false;
        if (filter.until !== undefined && occurredAtDate > filter.until) return false;
        return true;
      })
      .sort((a, b) => {
        const timeDiff = b.occurredAt.localeCompare(a.occurredAt);
        return timeDiff !== 0 ? timeDiff : b.requestId.localeCompare(a.requestId);
      });

    const limit = clampAuditLimit(filter.limit);
    const startIndex = decodeOffsetCursor(filter.cursor);
    const slice = filtered.slice(startIndex, startIndex + limit);
    const hasMore = startIndex + slice.length < filtered.length;
    const nextCursor = hasMore ? encodeOffsetCursor(startIndex + slice.length) : undefined;

    return {
      events: slice.map(cloneAuditEvent),
      ...(nextCursor === undefined ? {} : { nextCursor }),
    };
  }
}

function clampAuditLimit(limit: number | undefined): number {
  if (limit === undefined || !Number.isSafeInteger(limit) || limit < 1) return 50;
  return Math.min(limit, 200);
}

function encodeOffsetCursor(offset: number): string {
  return Buffer.from(JSON.stringify({ offset }), "utf8").toString("base64url");
}

function decodeOffsetCursor(cursor: string | undefined): number {
  if (!cursor) return 0;
  try {
    const parsed = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8")) as {
      offset?: unknown;
    };
    if (typeof parsed.offset === "number" && Number.isSafeInteger(parsed.offset) && parsed.offset >= 0) {
      return parsed.offset;
    }
    return 0;
  } catch {
    return 0;
  }
}

function policyKey(
  organizationId: string,
  scopeType: PolicyScopeType,
  scopeId: string,
  projectId?: string,
): string {
  return JSON.stringify([organizationId, scopeType, projectId ?? "", scopeId]);
}

function jobKey(organizationId: string, projectId: string, jobId: string): string {
  return JSON.stringify([organizationId, projectId, jobId]);
}

function clonePolicyRecord(record: StoredPolicyRecord): StoredPolicyRecord {
  return {
    ...record,
    policy: {
      ...record.policy,
      allowedCategories: [...record.policy.allowedCategories],
      prohibitedCategories: [...record.policy.prohibitedCategories],
      allowedProviders: [...record.policy.allowedProviders],
    },
    createdAt: new Date(record.createdAt.getTime()),
    updatedAt: new Date(record.updatedAt.getTime()),
  };
}

function cloneDeletionJob(job: DeletionJobRecord): DeletionJobRecord {
  return {
    ...job,
    requestedAt: new Date(job.requestedAt.getTime()),
    ...(job.completedAt === undefined ? {} : { completedAt: new Date(job.completedAt.getTime()) }),
  };
}

function cloneAuditEvent(event: AuditEvent): AuditEvent {
  return { ...event };
}

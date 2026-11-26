export interface AuditInput {
  readonly requestId: string;
  readonly organizationId: string;
  readonly projectId?: string;
  readonly actorId?: string;
  readonly action: string;
  readonly providerId?: string;
  readonly modelId?: string;
  readonly disclosureLevel?: string;
  readonly policyDecision?: "allow" | "deny" | "approval_required";
  readonly durationMs?: number;
  readonly tokenUsage?: number;
  readonly errorCategory?: string;
}

export type AuditEvent = Readonly<Required<Pick<AuditInput, "requestId" | "organizationId" | "action">> &
  Partial<Omit<AuditInput, "requestId" | "organizationId" | "action">> & { occurredAt: string }>;

export interface AuditSink {
  append(event: AuditEvent): Promise<void>;
}

/** Test/local sink only; production must persist to an append-only audit store. */
export class InMemoryAuditSink implements AuditSink {
  private readonly records: AuditEvent[] = [];

  get events(): readonly AuditEvent[] {
    return this.records;
  }

  async append(event: AuditEvent): Promise<void> {
    this.records.push(event);
  }
}

/** Build metadata-only audit records. Arbitrary caller fields are never copied. */
export function createAuditEvent(input: AuditInput, now: () => Date = () => new Date()): AuditEvent {
  return {
    requestId: input.requestId,
    organizationId: input.organizationId,
    action: input.action,
    occurredAt: now().toISOString(),
    ...(input.projectId === undefined ? {} : { projectId: input.projectId }),
    ...(input.actorId === undefined ? {} : { actorId: input.actorId }),
    ...(input.providerId === undefined ? {} : { providerId: input.providerId }),
    ...(input.modelId === undefined ? {} : { modelId: input.modelId }),
    ...(input.disclosureLevel === undefined ? {} : { disclosureLevel: input.disclosureLevel }),
    ...(input.policyDecision === undefined ? {} : { policyDecision: input.policyDecision }),
    ...(input.durationMs === undefined ? {} : { durationMs: input.durationMs }),
    ...(input.tokenUsage === undefined ? {} : { tokenUsage: input.tokenUsage }),
    ...(input.errorCategory === undefined ? {} : { errorCategory: input.errorCategory }),
  };
}

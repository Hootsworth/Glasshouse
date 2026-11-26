import { createHash } from "node:crypto";

export interface StoredHttpResponse {
  readonly statusCode: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

export interface IdempotencyRecord {
  readonly organizationId: string;
  readonly actorUserId: string;
  readonly method: string;
  readonly path: string;
  readonly idempotencyKey: string;
  readonly requestHash: string;
  readonly status: "in_progress" | "completed";
  readonly response?: StoredHttpResponse;
  readonly createdAt: Date;
  readonly expiresAt: Date;
}

export type BeginIdempotencyResult =
  | { readonly kind: "started" }
  | { readonly kind: "replay"; readonly response: StoredHttpResponse }
  | { readonly kind: "conflict" }
  | { readonly kind: "in_progress" };

export interface IdempotencyStore {
  beginRequest(input: {
    readonly organizationId: string;
    readonly actorUserId: string;
    readonly method: string;
    readonly path: string;
    readonly idempotencyKey: string;
    readonly requestHash: string;
    readonly now: Date;
    readonly ttlMs: number;
  }): Promise<BeginIdempotencyResult>;
  completeRequest(input: {
    readonly organizationId: string;
    readonly actorUserId: string;
    readonly method: string;
    readonly path: string;
    readonly idempotencyKey: string;
    readonly response: StoredHttpResponse;
  }): Promise<void>;
  abortRequest(input: {
    readonly organizationId: string;
    readonly actorUserId: string;
    readonly method: string;
    readonly path: string;
    readonly idempotencyKey: string;
  }): Promise<void>;
}

export class IdempotencyError extends Error {
  readonly code: "invalid_idempotency_key" | "payload_conflict" | "request_in_progress";

  constructor(
    code: "invalid_idempotency_key" | "payload_conflict" | "request_in_progress",
    message: string,
  ) {
    super(message);
    this.name = "IdempotencyError";
    this.code = code;
  }
}

export const DEFAULT_IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000;

export function assertValidIdempotencyKey(value: string): void {
  if (value.length < 8 || value.length > 128 || !/^[A-Za-z0-9_.:-]+$/.test(value)) {
    throw new IdempotencyError(
      "invalid_idempotency_key",
      "Idempotency-Key must be 8-128 URL-safe characters",
    );
  }
}

export function computeRequestFingerprint(method: string, path: string, rawBody: string): string {
  return createHash("sha256")
    .update(method.toUpperCase(), "utf8")
    .update("\n", "utf8")
    .update(path, "utf8")
    .update("\n", "utf8")
    .update(rawBody, "utf8")
    .digest("hex");
}

/** Test/local in-memory idempotency store; production must use PostgresIdempotencyStore. */
export class InMemoryIdempotencyStore implements IdempotencyStore {
  private readonly records = new Map<string, IdempotencyRecord>();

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
    this.pruneExpired(input.now);
    const key = compositeKey(input);
    const existing = this.records.get(key);
    if (existing) {
      if (existing.requestHash !== input.requestHash) {
        return { kind: "conflict" };
      }
      if (existing.status === "completed" && existing.response) {
        return { kind: "replay", response: existing.response };
      }
      return { kind: "in_progress" };
    }

    this.records.set(key, {
      organizationId: input.organizationId,
      actorUserId: input.actorUserId,
      method: input.method.toUpperCase(),
      path: input.path,
      idempotencyKey: input.idempotencyKey,
      requestHash: input.requestHash,
      status: "in_progress",
      createdAt: new Date(input.now.getTime()),
      expiresAt: new Date(input.now.getTime() + input.ttlMs),
    });
    return { kind: "started" };
  }

  async completeRequest(input: {
    readonly organizationId: string;
    readonly actorUserId: string;
    readonly method: string;
    readonly path: string;
    readonly idempotencyKey: string;
    readonly response: StoredHttpResponse;
  }): Promise<void> {
    const key = compositeKey(input);
    const existing = this.records.get(key);
    if (!existing) return;
    this.records.set(key, {
      ...existing,
      status: "completed",
      response: {
        statusCode: input.response.statusCode,
        headers: { ...input.response.headers },
        body: input.response.body,
      },
    });
  }

  async abortRequest(input: {
    readonly organizationId: string;
    readonly actorUserId: string;
    readonly method: string;
    readonly path: string;
    readonly idempotencyKey: string;
  }): Promise<void> {
    this.records.delete(compositeKey(input));
  }

  private pruneExpired(now: Date): void {
    for (const [key, record] of this.records.entries()) {
      if (record.expiresAt <= now) {
        this.records.delete(key);
      }
    }
  }
}

function compositeKey(input: {
  readonly organizationId: string;
  readonly actorUserId: string;
  readonly method: string;
  readonly path: string;
  readonly idempotencyKey: string;
}): string {
  return JSON.stringify([
    input.organizationId,
    input.actorUserId,
    input.method.toUpperCase(),
    input.path,
    input.idempotencyKey,
  ]);
}

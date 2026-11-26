import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { Principal } from "./types.ts";

const TOKEN_PREFIX = "gh_";

export interface ApiTokenRecord {
  readonly id: string;
  readonly tokenHash: Uint8Array;
  readonly organizationId: string;
  readonly userId: string;
  readonly scopes: readonly string[];
  readonly expiresAt: Date;
}

export interface ApiTokenRepository {
  insert(record: ApiTokenRecord): Promise<void>;
  findActiveByHash(hash: Uint8Array, now: Date): Promise<ApiTokenRecord | undefined>;
  revoke(id: string, organizationId: string, userId: string, now: Date): Promise<boolean>;
}

/** High-entropy opaque credentials; persist only SHA-256 hashes and return the secret once. */
export class ApiTokenService {
  private readonly repository: ApiTokenRepository;

  constructor(repository: ApiTokenRepository) {
    this.repository = repository;
  }

  async issue(principal: Principal, input: Pick<ApiTokenRecord, "scopes" | "expiresAt">, now = new Date()): Promise<string> {
    if (input.expiresAt <= now) throw new Error("API token expiry must be in the future");
    if (input.scopes.length === 0 || input.scopes.some((scope) => scope.trim().length === 0)) {
      throw new Error("At least one non-empty API scope is required");
    }
    const secret = `${TOKEN_PREFIX}${randomBytes(32).toString("base64url")}`;
    await this.repository.insert({
      ...input,
      id: randomUUID(),
      organizationId: principal.organizationId,
      userId: principal.userId,
      tokenHash: hashToken(secret),
    });
    return secret;
  }

  async authenticate(secret: string, now = new Date()): Promise<Omit<ApiTokenRecord, "tokenHash"> | undefined> {
    if (!/^gh_[A-Za-z0-9_-]{40,60}$/.test(secret)) return undefined;
    const record = await this.repository.findActiveByHash(hashToken(secret), now);
    if (!record || record.expiresAt <= now) return undefined;
    const { tokenHash: _tokenHash, ...authenticated } = record;
    return authenticated;
  }

  revoke(id: string, principal: Principal, now = new Date()): Promise<boolean> {
    return this.repository.revoke(id, principal.organizationId, principal.userId, now);
  }
}

export function hashToken(secret: string): Buffer {
  return createHash("sha256").update(secret, "utf8").digest();
}


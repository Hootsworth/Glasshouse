import { createPublicKey, randomBytes, randomUUID, verify, type JsonWebKey } from "node:crypto";
import { hashToken } from "./api-tokens.ts";

const SESSION_PREFIX = "ghs_";
const DEFAULT_SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const MAX_SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_ASSERTION_LENGTH = 16_384;

export interface VerifiedExternalIdentity {
  readonly issuer: string;
  readonly subject: string;
  readonly emailVerified?: boolean;
  readonly expiresAt: Date;
}

export interface ExternalIdentityVerifier {
  verifyAssertion(assertion: string, now?: Date): Promise<VerifiedExternalIdentity | undefined>;
}

/** Fail-closed default external identity verifier used until an OIDC IdP is configured. */
export class UnconfiguredExternalIdentityVerifier implements ExternalIdentityVerifier {
  async verifyAssertion(_assertion: string, _now?: Date): Promise<VerifiedExternalIdentity | undefined> {
    return undefined;
  }
}

export interface JwkKey {
  readonly kty: string;
  readonly kid?: string;
  readonly use?: string;
  readonly alg?: string;
  readonly n?: string;
  readonly e?: string;
  readonly crv?: string;
  readonly x?: string;
  readonly y?: string;
}

export interface OidcJwtIdentityVerifierOptions {
  readonly issuer: string;
  readonly audience: string;
  readonly jwksUri?: string;
  readonly getJwks?: () => Promise<readonly JwkKey[]>;
  readonly fetcher?: typeof fetch;
  readonly timeoutMs?: number;
  readonly clockSkewSeconds?: number;
}

/**
 * OIDC ID-token / JWT assertion verifier supporting RS256 and ES256 via JWKS.
 * Rejects unsigned ("none"), symmetric ("HS256"), expired, or cross-issuer/audience assertions.
 */
export class OidcJwtIdentityVerifier implements ExternalIdentityVerifier {
  private readonly issuer: string;
  private readonly audience: string;
  private readonly jwksUri: string | undefined;
  private readonly getJwks: (() => Promise<readonly JwkKey[]>) | undefined;
  private readonly fetcher: typeof fetch;
  private readonly timeoutMs: number;
  private readonly clockSkewMs: number;

  constructor(options: OidcJwtIdentityVerifierOptions) {
    assertHttpsUrl(options.issuer, "OIDC issuer");
    if (options.audience.trim().length === 0) {
      throw new Error("OIDC audience is required");
    }
    if (!options.jwksUri && !options.getJwks) {
      throw new Error("Either jwksUri or getJwks must be provided");
    }
    if (options.jwksUri !== undefined) {
      assertHttpsUrl(options.jwksUri, "OIDC JWKS URI");
    }
    const timeoutMs = options.timeoutMs ?? 5_000;
    if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 30_000) {
      throw new Error("OIDC timeoutMs must be between 100 and 30000");
    }
    const clockSkewSeconds = options.clockSkewSeconds ?? 60;
    if (!Number.isInteger(clockSkewSeconds) || clockSkewSeconds < 0 || clockSkewSeconds > 300) {
      throw new Error("OIDC clockSkewSeconds must be between 0 and 300");
    }

    this.issuer = options.issuer;
    this.audience = options.audience;
    this.jwksUri = options.jwksUri;
    this.getJwks = options.getJwks;
    this.fetcher = options.fetcher ?? fetch;
    this.timeoutMs = timeoutMs;
    this.clockSkewMs = clockSkewSeconds * 1000;
  }

  async verifyAssertion(assertion: string, now = new Date()): Promise<VerifiedExternalIdentity | undefined> {
    if (
      typeof assertion !== "string" ||
      assertion.length === 0 ||
      assertion.length > MAX_ASSERTION_LENGTH ||
      /\s/.test(assertion)
    ) {
      return undefined;
    }

    const parts = assertion.split(".");
    if (parts.length !== 3) return undefined;
    const [encodedHeader, encodedPayload, encodedSignature] = parts;
    if (!encodedHeader || !encodedPayload || !encodedSignature) return undefined;

    const header = decodeBase64UrlJson(encodedHeader);
    const payload = decodeBase64UrlJson(encodedPayload);
    const signature = decodeBase64UrlBytes(encodedSignature);
    if (!header || !payload || !signature) return undefined;

    const alg = header.alg;
    if (alg !== "RS256" && alg !== "ES256") return undefined;

    const kid = header.kid;
    if (kid !== undefined && (typeof kid !== "string" || kid.length === 0)) {
      return undefined;
    }

    let jwks: readonly JwkKey[];
    try {
      jwks = await this.loadJwks();
    } catch {
      return undefined;
    }

    const expectedKty = alg === "RS256" ? "RSA" : "EC";
    const signingInput = Buffer.from(`${encodedHeader}.${encodedPayload}`, "ascii");

    let signatureVerified = false;
    for (const jwk of jwks) {
      if (jwk.kty !== expectedKty) continue;
      if (jwk.use !== undefined && jwk.use !== "sig") continue;
      if (jwk.alg !== undefined && jwk.alg !== alg) continue;
      if (kid !== undefined && jwk.kid !== kid) continue;
      if (alg === "ES256" && jwk.crv !== "P-256") continue;

      if (verifyJwtSignature(alg, jwk, signingInput, signature)) {
        signatureVerified = true;
        break;
      }
    }
    if (!signatureVerified) return undefined;

    if (payload.iss !== this.issuer) return undefined;
    if (!matchesAudience(payload.aud, this.audience)) return undefined;
    if (typeof payload.sub !== "string" || payload.sub.trim().length === 0) return undefined;
    if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) return undefined;

    const expiresAtMs = payload.exp * 1000;
    if (expiresAtMs <= now.getTime() - this.clockSkewMs) return undefined;

    if (payload.nbf !== undefined) {
      if (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf)) return undefined;
      if (payload.nbf * 1000 > now.getTime() + this.clockSkewMs) return undefined;
    }
    if (payload.iat !== undefined && (typeof payload.iat !== "number" || !Number.isFinite(payload.iat))) {
      return undefined;
    }

    return {
      issuer: payload.iss,
      subject: payload.sub,
      ...(typeof payload.email_verified === "boolean" ? { emailVerified: payload.email_verified } : {}),
      expiresAt: new Date(expiresAtMs),
    };
  }

  private async loadJwks(): Promise<readonly JwkKey[]> {
    if (this.getJwks) {
      return this.getJwks();
    }
    const response = await this.fetcher(this.jwksUri!, {
      method: "GET",
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!response.ok) {
      throw new Error("JWKS request failed");
    }
    const parsed = (await response.json()) as { readonly keys?: unknown };
    if (!Array.isArray(parsed.keys)) {
      throw new Error("Invalid JWKS response");
    }
    return parsed.keys.filter(isJwkCandidate);
  }
}

export interface SessionRecord {
  readonly id: string;
  readonly tokenHash: Uint8Array;
  readonly organizationId: string;
  readonly userId: string;
  readonly createdAt: Date;
  readonly expiresAt: Date;
}

export type AuthenticatedSession = Omit<SessionRecord, "tokenHash">;

export interface IssuedSession {
  readonly id: string;
  readonly token: string;
  readonly expiresAt: Date;
}

export interface SessionRepository {
  insert(record: SessionRecord): Promise<void>;
  findActiveByHash(hash: Uint8Array, now: Date): Promise<SessionRecord | undefined>;
  revoke(id: string, organizationId: string, userId: string, now: Date): Promise<boolean>;
  revokeAllForUser(organizationId: string, userId: string, now: Date): Promise<number>;
}

/** Test/local in-memory session repository; production must use PostgresSessionRepository. */
export class InMemorySessionRepository implements SessionRepository {
  private readonly records = new Map<string, SessionRecord & { revokedAt?: Date }>();
  private readonly disabledUsers = new Set<string>();

  disableUser(userId: string): void {
    this.disabledUsers.add(userId);
  }

  enableUser(userId: string): void {
    this.disabledUsers.delete(userId);
  }

  async insert(record: SessionRecord): Promise<void> {
    this.records.set(record.id, {
      ...record,
      tokenHash: Uint8Array.from(record.tokenHash),
      createdAt: new Date(record.createdAt.getTime()),
      expiresAt: new Date(record.expiresAt.getTime()),
    });
  }

  async findActiveByHash(hash: Uint8Array, now: Date): Promise<SessionRecord | undefined> {
    const hashBuf = Buffer.from(hash);
    for (const record of this.records.values()) {
      if (
        !record.revokedAt &&
        !this.disabledUsers.has(record.userId) &&
        record.expiresAt > now &&
        Buffer.from(record.tokenHash).equals(hashBuf)
      ) {
        return {
          id: record.id,
          tokenHash: Uint8Array.from(record.tokenHash),
          organizationId: record.organizationId,
          userId: record.userId,
          createdAt: new Date(record.createdAt.getTime()),
          expiresAt: new Date(record.expiresAt.getTime()),
        };
      }
    }
    return undefined;
  }

  async revoke(id: string, organizationId: string, userId: string, now: Date): Promise<boolean> {
    const record = this.records.get(id);
    if (!record || record.revokedAt || record.organizationId !== organizationId || record.userId !== userId) {
      return false;
    }
    record.revokedAt = new Date(now.getTime());
    return true;
  }

  async revokeAllForUser(organizationId: string, userId: string, now: Date): Promise<number> {
    let count = 0;
    for (const record of this.records.values()) {
      if (!record.revokedAt && record.organizationId === organizationId && record.userId === userId) {
        record.revokedAt = new Date(now.getTime());
        count += 1;
      }
    }
    return count;
  }
}

export interface SessionServiceOptions {
  readonly repository: SessionRepository;
  readonly identityVerifier?: ExternalIdentityVerifier;
  readonly defaultTtlMs?: number;
  readonly maxTtlMs?: number;
}

/** Server-side opaque session management backed by SHA-256 token hashes. */
export class SessionService {
  private readonly repository: SessionRepository;
  private readonly identityVerifier: ExternalIdentityVerifier;
  private readonly defaultTtlMs: number;
  private readonly maxTtlMs: number;

  constructor(options: SessionServiceOptions) {
    const defaultTtlMs = options.defaultTtlMs ?? DEFAULT_SESSION_TTL_MS;
    const maxTtlMs = options.maxTtlMs ?? MAX_SESSION_TTL_MS;
    if (!Number.isSafeInteger(defaultTtlMs) || defaultTtlMs < 1_000) {
      throw new Error("Session defaultTtlMs must be at least 1000 ms");
    }
    if (!Number.isSafeInteger(maxTtlMs) || maxTtlMs < defaultTtlMs) {
      throw new Error("Session maxTtlMs must be >= defaultTtlMs");
    }

    this.repository = options.repository;
    this.identityVerifier = options.identityVerifier ?? new UnconfiguredExternalIdentityVerifier();
    this.defaultTtlMs = defaultTtlMs;
    this.maxTtlMs = maxTtlMs;
  }

  async issueForUser(
    input: { readonly organizationId: string; readonly userId: string; readonly ttlMs?: number },
    now = new Date(),
  ): Promise<IssuedSession> {
    if (input.organizationId.trim().length === 0 || input.userId.trim().length === 0) {
      throw new Error("Organization and user identifiers are required");
    }
    const ttlMs = input.ttlMs ?? this.defaultTtlMs;
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1_000 || ttlMs > this.maxTtlMs) {
      throw new Error("Requested session TTL is outside allowed bounds");
    }

    const id = randomUUID();
    const token = `${SESSION_PREFIX}${randomBytes(32).toString("base64url")}`;
    const expiresAt = new Date(now.getTime() + ttlMs);
    await this.repository.insert({
      id,
      tokenHash: hashToken(token),
      organizationId: input.organizationId,
      userId: input.userId,
      createdAt: now,
      expiresAt,
    });
    return { id, token, expiresAt };
  }

  async issueFromExternalAssertion(
    assertion: string,
    resolvePrincipal: (
      identity: VerifiedExternalIdentity,
    ) => Promise<{ readonly organizationId: string; readonly userId: string } | undefined>,
    options?: { readonly ttlMs?: number; readonly now?: Date },
  ): Promise<IssuedSession | undefined> {
    const now = options?.now ?? new Date();
    const identity = await this.identityVerifier.verifyAssertion(assertion, now);
    if (!identity) return undefined;

    const principal = await resolvePrincipal(identity);
    if (!principal) return undefined;

    return this.issueForUser(
      {
        organizationId: principal.organizationId,
        userId: principal.userId,
        ...(options?.ttlMs === undefined ? {} : { ttlMs: options.ttlMs }),
      },
      now,
    );
  }

  async authenticate(secret: string, now = new Date()): Promise<AuthenticatedSession | undefined> {
    if (!/^ghs_[A-Za-z0-9_-]{40,60}$/.test(secret)) return undefined;
    const record = await this.repository.findActiveByHash(hashToken(secret), now);
    if (!record || record.expiresAt <= now) return undefined;
    const { tokenHash: _tokenHash, ...authenticated } = record;
    return authenticated;
  }

  revoke(sessionId: string, organizationId: string, userId: string, now = new Date()): Promise<boolean> {
    return this.repository.revoke(sessionId, organizationId, userId, now);
  }

  revokeAllForUser(organizationId: string, userId: string, now = new Date()): Promise<number> {
    return this.repository.revokeAllForUser(organizationId, userId, now);
  }
}

function assertHttpsUrl(raw: string, label: string): void {
  if (raw.trim().length === 0 || /\s/.test(raw)) {
    throw new Error(`${label} must be a valid HTTPS URL`);
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`${label} must be a valid HTTPS URL`);
  }
  if (parsed.protocol !== "https:" || parsed.username.length > 0 || parsed.password.length > 0) {
    throw new Error(`${label} must use HTTPS without embedded credentials`);
  }
}

function decodeBase64UrlBytes(segment: string): Buffer | undefined {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) return undefined;
  try {
    return Buffer.from(segment, "base64url");
  } catch {
    return undefined;
  }
}

function decodeBase64UrlJson(segment: string): Record<string, unknown> | undefined {
  const bytes = decodeBase64UrlBytes(segment);
  if (!bytes) return undefined;
  try {
    const parsed = JSON.parse(bytes.toString("utf8")) as unknown;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return undefined;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

function isJwkCandidate(value: unknown): value is JwkKey {
  return (
    typeof value === "object" &&
    value !== null &&
    "kty" in value &&
    typeof (value as { readonly kty?: unknown }).kty === "string"
  );
}

function verifyJwtSignature(
  alg: "RS256" | "ES256",
  jwk: JwkKey,
  signingInput: Buffer,
  signature: Buffer,
): boolean {
  try {
    const keyObject = createPublicKey({
      key: toCryptoJwk(jwk),
      format: "jwk",
    });
    if (alg === "ES256") {
      return verify("sha256", signingInput, { key: keyObject, dsaEncoding: "ieee-p1363" }, signature);
    }
    return verify("sha256", signingInput, keyObject, signature);
  } catch {
    return false;
  }
}

function toCryptoJwk(jwk: JwkKey): JsonWebKey {
  return {
    kty: jwk.kty,
    ...(jwk.n === undefined ? {} : { n: jwk.n }),
    ...(jwk.e === undefined ? {} : { e: jwk.e }),
    ...(jwk.crv === undefined ? {} : { crv: jwk.crv }),
    ...(jwk.x === undefined ? {} : { x: jwk.x }),
    ...(jwk.y === undefined ? {} : { y: jwk.y }),
  };
}

function matchesAudience(audClaim: unknown, expectedAudience: string): boolean {
  if (typeof audClaim === "string") {
    return audClaim === expectedAudience;
  }
  if (Array.isArray(audClaim)) {
    return audClaim.some((item) => item === expectedAudience);
  }
  return false;
}

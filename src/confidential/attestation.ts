import { createPublicKey, timingSafeEqual, verify, type JsonWebKey } from "node:crypto";
import type { JwkKey } from "../security/sessions.ts";
import {
  SUPPORTED_CONFIDENTIAL_PLATFORMS,
  type AttestationEvidence,
  type AttestationVerificationResult,
  type ConfidentialHardwarePlatform,
  type KeyReleasePolicy,
} from "./types.ts";

export interface AttestationVerifierOptions {
  readonly trustedRootKeys: readonly JwkKey[];
  readonly clockSkewMs?: number;
  readonly now?: () => Date;
}

const SUPPORTED_PLATFORM_SET = new Set<string>(SUPPORTED_CONFIDENTIAL_PLATFORMS);

/** Canonical UTF-8 payload signed by an attestation authority/quote signer. */
export function canonicalizeAttestationPayload(
  evidence: Omit<AttestationEvidence, "signingKeyId" | "signatureAlgorithm" | "signature">,
): Buffer {
  const sortedMeasurements: Record<string, string> = {};
  for (const key of Object.keys(evidence.measurements).sort()) {
    const val = evidence.measurements[key];
    if (val !== undefined) {
      sortedMeasurements[key] = val.toLowerCase();
    }
  }
  return Buffer.from(
    JSON.stringify({
      formatVersion: evidence.formatVersion,
      platform: evidence.platform,
      nonce: evidence.nonce,
      issuedAt: evidence.issuedAt,
      expiresAt: evidence.expiresAt,
      debugDisabled: evidence.debugDisabled,
      workloadIdentity: evidence.workloadIdentity,
      keyId: evidence.keyId,
      measurements: sortedMeasurements,
    }),
    "utf8",
  );
}

/**
 * Cryptographic hardware attestation verifier for Intel TDX, AMD SEV-SNP, AWS Nitro Enclaves,
 * and NVIDIA Confidential Computing evidence. Any invalid, stale, debug-enabled, or unsupported
 * evidence fails closed.
 */
export class AttestationVerifier {
  private readonly trustedRootKeys: readonly JwkKey[];
  private readonly clockSkewMs: number;
  private readonly now: () => Date;

  constructor(options: AttestationVerifierOptions) {
    const clockSkewMs = options.clockSkewMs ?? 30_000;
    if (!Number.isSafeInteger(clockSkewMs) || clockSkewMs < 0 || clockSkewMs > 300_000) {
      throw new Error("Attestation clockSkewMs must be between 0 and 300000 ms");
    }

    this.trustedRootKeys = options.trustedRootKeys;
    this.clockSkewMs = clockSkewMs;
    this.now = options.now ?? (() => new Date());
  }

  verifyEvidence(
    rawEvidence: unknown,
    policy: KeyReleasePolicy,
    expectedNonce: string,
    requestedKeyId: string,
  ): AttestationVerificationResult {
    if (policy.deploymentMode === "external_api") {
      return { verified: false, decisionCode: "external_api_not_confidential" };
    }

    if (!isValidEvidenceShape(rawEvidence)) {
      return { verified: false, decisionCode: "invalid_evidence_format" };
    }

    if (
      !SUPPORTED_PLATFORM_SET.has(rawEvidence.platform) ||
      !policy.allowedPlatforms.includes(rawEvidence.platform as ConfidentialHardwarePlatform)
    ) {
      return { verified: false, decisionCode: "unsupported_platform" };
    }
    const platform = rawEvidence.platform as ConfidentialHardwarePlatform;

    if (!timingSafeEqualStrings(rawEvidence.nonce, expectedNonce)) {
      return { verified: false, decisionCode: "nonce_mismatch" };
    }

    const issuedMs = Date.parse(rawEvidence.issuedAt);
    const expiresMs = Date.parse(rawEvidence.expiresAt);
    if (Number.isNaN(issuedMs) || Number.isNaN(expiresMs) || expiresMs <= issuedMs) {
      return { verified: false, decisionCode: "invalid_evidence_format" };
    }

    const nowMs = this.now().getTime();
    if (expiresMs <= nowMs - this.clockSkewMs) {
      return { verified: false, decisionCode: "evidence_expired" };
    }
    if (
      issuedMs > nowMs + this.clockSkewMs ||
      nowMs - issuedMs > policy.maxEvidenceAgeMs
    ) {
      return { verified: false, decisionCode: "evidence_too_old" };
    }

    if (policy.requireDebugDisabled && !rawEvidence.debugDisabled) {
      return { verified: false, decisionCode: "debug_mode_enabled" };
    }

    if (!policy.allowedWorkloadIdentities.includes(rawEvidence.workloadIdentity)) {
      return { verified: false, decisionCode: "workload_not_authorized" };
    }

    if (
      rawEvidence.keyId !== requestedKeyId ||
      !policy.allowedKeyIds.includes(rawEvidence.keyId)
    ) {
      return { verified: false, decisionCode: "key_not_authorized" };
    }

    const expectedRegisters = Object.entries(policy.expectedMeasurements);
    if (expectedRegisters.length === 0) {
      return { verified: false, decisionCode: "measurement_mismatch" };
    }
    for (const [registerName, allowedDigests] of expectedRegisters) {
      const actualDigest = rawEvidence.measurements[registerName];
      if (
        typeof actualDigest !== "string" ||
        !allowedDigests.some((allowed) => allowed.toLowerCase() === actualDigest.toLowerCase())
      ) {
        return { verified: false, decisionCode: "measurement_mismatch" };
      }
    }

    const expectedKty = rawEvidence.signatureAlgorithm === "RS256" ? "RSA" : "EC";
    const matchingKeys = this.trustedRootKeys.filter((jwk) => {
      if (jwk.kid !== rawEvidence.signingKeyId) return false;
      if (jwk.kty !== expectedKty) return false;
      if (jwk.use !== undefined && jwk.use !== "sig") return false;
      if (jwk.alg !== undefined && jwk.alg !== rawEvidence.signatureAlgorithm) return false;
      if (rawEvidence.signatureAlgorithm === "ES256" && jwk.crv !== "P-256") return false;
      return true;
    });

    if (matchingKeys.length === 0) {
      return { verified: false, decisionCode: "untrusted_signing_key" };
    }

    const signatureBytes = decodeBase64Url(rawEvidence.signature);
    if (!signatureBytes || signatureBytes.byteLength === 0) {
      return { verified: false, decisionCode: "signature_invalid" };
    }

    const canonicalPayload = canonicalizeAttestationPayload(rawEvidence);
    let verifiedSignature = false;
    for (const jwk of matchingKeys) {
      if (verifyCanonicalSignature(rawEvidence.signatureAlgorithm, jwk, canonicalPayload, signatureBytes)) {
        verifiedSignature = true;
        break;
      }
    }
    if (!verifiedSignature) {
      return { verified: false, decisionCode: "signature_invalid" };
    }

    return {
      verified: true,
      decisionCode: "verified",
      platform,
      workloadIdentity: rawEvidence.workloadIdentity,
      keyId: rawEvidence.keyId,
    };
  }
}

function isValidEvidenceShape(raw: unknown): raw is AttestationEvidence {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return false;
  const obj = raw as Record<string, unknown>;
  if (obj.formatVersion !== "1") return false;
  if (
    !isNonEmptyString(obj.platform) ||
    !isNonEmptyString(obj.nonce) ||
    !isNonEmptyString(obj.issuedAt) ||
    !isNonEmptyString(obj.expiresAt) ||
    typeof obj.debugDisabled !== "boolean" ||
    !isNonEmptyString(obj.workloadIdentity) ||
    !isNonEmptyString(obj.keyId) ||
    !isNonEmptyString(obj.signingKeyId) ||
    !isNonEmptyString(obj.signature)
  ) {
    return false;
  }
  if (obj.signatureAlgorithm !== "RS256" && obj.signatureAlgorithm !== "ES256") {
    return false;
  }
  if (typeof obj.measurements !== "object" || obj.measurements === null || Array.isArray(obj.measurements)) {
    return false;
  }
  for (const val of Object.values(obj.measurements as Record<string, unknown>)) {
    if (!isNonEmptyString(val)) return false;
  }
  return true;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function timingSafeEqualStrings(left: string, right: string): boolean {
  const leftBuf = Buffer.from(left, "utf8");
  const rightBuf = Buffer.from(right, "utf8");
  if (leftBuf.byteLength !== rightBuf.byteLength) return false;
  return timingSafeEqual(leftBuf, rightBuf);
}

function decodeBase64Url(segment: string): Buffer | undefined {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) return undefined;
  try {
    return Buffer.from(segment, "base64url");
  } catch {
    return undefined;
  }
}

function verifyCanonicalSignature(
  alg: "RS256" | "ES256",
  jwk: JwkKey,
  payload: Buffer,
  signature: Buffer,
): boolean {
  try {
    const publicKey = createPublicKey({
      key: toCryptoJwk(jwk),
      format: "jwk",
    });
    if (alg === "ES256") {
      return verify("sha256", payload, { key: publicKey, dsaEncoding: "ieee-p1363" }, signature);
    }
    return verify("sha256", payload, publicKey, signature);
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

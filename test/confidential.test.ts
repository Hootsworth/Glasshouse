import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { test } from "node:test";
import { AttestationVerifier, canonicalizeAttestationPayload } from "../src/confidential/attestation.ts";
import { AttestedKeyEncryptionProvider } from "../src/confidential/key-release.ts";
import { AttestationError, type AttestationEvidence, type KeyReleasePolicy } from "../src/confidential/types.ts";
import { InMemoryAuditSink } from "../src/security/audit.ts";
import {
  EnvelopeCrypto,
  LocalAesKeyEncryptionProvider,
  type KeyEncryptionProvider,
  type WrappedKey,
} from "../src/security/envelope-crypto.ts";
import type { JwkKey } from "../src/security/sessions.ts";

function signEvidence(
  fields: Omit<AttestationEvidence, "signingKeyId" | "signatureAlgorithm" | "signature">,
  signingKeyId: string,
  alg: "RS256" | "ES256",
  privateKey: KeyObject,
): AttestationEvidence {
  const payload = canonicalizeAttestationPayload(fields);
  const sig =
    alg === "ES256"
      ? sign("sha256", payload, { key: privateKey, dsaEncoding: "ieee-p1363" })
      : sign("sha256", payload, privateKey);
  return {
    ...fields,
    signingKeyId,
    signatureAlgorithm: alg,
    signature: sig.toString("base64url"),
  };
}

test("AttestationVerifier and AttestedKeyEncryptionProvider verify valid TDX/SEV-SNP/Nitro/NVIDIA evidence and unlock EnvelopeCrypto", async () => {
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const ecJwk = { ...(ec.publicKey.export({ format: "jwk" }) as JwkKey), kid: "root-ec-1", use: "sig", alg: "ES256" };
  const rsaJwk = { ...(rsa.publicKey.export({ format: "jwk" }) as JwkKey), kid: "root-rsa-1", use: "sig", alg: "RS256" };

  const fixedNow = new Date("2026-11-25T20:00:00.000Z");
  const verifier = new AttestationVerifier({
    trustedRootKeys: [ecJwk, rsaJwk],
    now: () => fixedNow,
  });

  const policy: KeyReleasePolicy = {
    deploymentMode: "attested_confidential_compute",
    allowedPlatforms: ["intel_tdx", "amd_sev_snp", "aws_nitro_enclaves", "nvidia_cc"],
    expectedMeasurements: {
      mrtd: ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
    },
    allowedWorkloadIdentities: ["spiffe://glasshouse.prod/worker"],
    allowedKeyIds: ["tee-kek-v1"],
    requireDebugDisabled: true,
    maxEvidenceAgeMs: 60_000,
  };

  for (const [platform, alg, keyId, priv] of [
    ["intel_tdx", "ES256", "root-ec-1", ec.privateKey],
    ["amd_sev_snp", "RS256", "root-rsa-1", rsa.privateKey],
    ["aws_nitro_enclaves", "ES256", "root-ec-1", ec.privateKey],
    ["nvidia_cc", "RS256", "root-rsa-1", rsa.privateKey],
  ] as const) {
    const auditSink = new InMemoryAuditSink();
    const localInner = new LocalAesKeyEncryptionProvider(Buffer.alloc(32, 7), "tee-kek-v1");
    const attestedProvider = new AttestedKeyEncryptionProvider({
      inner: localInner,
      keyId: "tee-kek-v1",
      policy,
      verifier,
      getEvidence: async ({ nonce, keyId: requestedKeyId }) =>
        signEvidence(
          {
            formatVersion: "1",
            platform,
            nonce,
            issuedAt: "2026-11-25T19:59:45.000Z",
            expiresAt: "2026-11-25T20:05:00.000Z",
            debugDisabled: true,
            workloadIdentity: "spiffe://glasshouse.prod/worker",
            keyId: requestedKeyId,
            measurements: { mrtd: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
          },
          keyId,
          alg,
          priv,
        ),
      auditSink,
      organizationId: "org-1",
      actorId: "svc-tee",
      now: () => fixedNow,
    });

    assert.equal(attestedProvider.getDeploymentPosture().attested, true);
    const crypto = new EnvelopeCrypto(attestedProvider);
    const encrypted = await crypto.encrypt(Buffer.from("enclave secret", "utf8"), "org-1/project-1/a1/1");
    const decrypted = await crypto.decrypt(encrypted, "org-1/project-1/a1/1");
    assert.equal(decrypted.toString("utf8"), "enclave secret");
    assert.equal(auditSink.events.length, 2);
    assert.equal(auditSink.events[0]?.action, "confidential.key_release.attested");
    assert.equal(JSON.stringify(auditSink.events).includes("enclave secret"), false);
  }
});

test("AttestedKeyEncryptionProvider fails closed without touching inner KEK on invalid/unsupported attestation or external_api mode", async () => {
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const ecJwk = { ...(ec.publicKey.export({ format: "jwk" }) as JwkKey), kid: "root-ec-1", use: "sig", alg: "ES256" };
  const fixedNow = new Date("2026-11-25T20:00:00.000Z");
  const verifier = new AttestationVerifier({ trustedRootKeys: [ecJwk], now: () => fixedNow });

  let innerInvoked = false;
  const spyInner: KeyEncryptionProvider = {
    async wrapDataKey(): Promise<WrappedKey> {
      innerInvoked = true;
      throw new Error("should not run");
    },
    async unwrapDataKey(): Promise<Uint8Array> {
      innerInvoked = true;
      throw new Error("should not run");
    },
  };

  const basePolicy: KeyReleasePolicy = {
    deploymentMode: "attested_confidential_compute",
    allowedPlatforms: ["intel_tdx"],
    expectedMeasurements: { mrtd: ["1111"] },
    allowedWorkloadIdentities: ["spiffe://glasshouse.prod/worker"],
    allowedKeyIds: ["tee-kek-v1"],
    requireDebugDisabled: true,
    maxEvidenceAgeMs: 60_000,
  };

  const makeValidFields = (nonce: string, overrides: Partial<AttestationEvidence> = {}) => ({
    formatVersion: "1" as const,
    platform: overrides.platform ?? "intel_tdx",
    nonce: overrides.nonce ?? nonce,
    issuedAt: overrides.issuedAt ?? "2026-11-25T19:59:40.000Z",
    expiresAt: overrides.expiresAt ?? "2026-11-25T20:05:00.000Z",
    debugDisabled: overrides.debugDisabled ?? true,
    workloadIdentity: overrides.workloadIdentity ?? "spiffe://glasshouse.prod/worker",
    keyId: overrides.keyId ?? "tee-kek-v1",
    measurements: overrides.measurements ?? { mrtd: "1111" },
  });

  const failureCases: Array<{
    readonly expectedCode: string;
    readonly buildEvidence: (nonce: string) => AttestationEvidence;
  }> = [
    {
      expectedCode: "unsupported_platform",
      buildEvidence: (nonce) => signEvidence(makeValidFields(nonce, { platform: "simulated_enclave" }), "root-ec-1", "ES256", ec.privateKey),
    },
    {
      expectedCode: "nonce_mismatch",
      buildEvidence: () => signEvidence(makeValidFields("stale-replay-nonce"), "root-ec-1", "ES256", ec.privateKey),
    },
    {
      expectedCode: "evidence_expired",
      buildEvidence: (nonce) => signEvidence(makeValidFields(nonce, { issuedAt: "2026-11-25T19:50:00.000Z", expiresAt: "2026-11-25T19:55:00.000Z" }), "root-ec-1", "ES256", ec.privateKey),
    },
    {
      expectedCode: "evidence_too_old",
      buildEvidence: (nonce) => signEvidence(makeValidFields(nonce, { issuedAt: "2026-11-25T19:00:00.000Z", expiresAt: "2026-11-25T20:05:00.000Z" }), "root-ec-1", "ES256", ec.privateKey),
    },
    {
      expectedCode: "debug_mode_enabled",
      buildEvidence: (nonce) => signEvidence(makeValidFields(nonce, { debugDisabled: false }), "root-ec-1", "ES256", ec.privateKey),
    },
    {
      expectedCode: "measurement_mismatch",
      buildEvidence: (nonce) => signEvidence(makeValidFields(nonce, { measurements: { mrtd: "9999" } }), "root-ec-1", "ES256", ec.privateKey),
    },
    {
      expectedCode: "workload_not_authorized",
      buildEvidence: (nonce) => signEvidence(makeValidFields(nonce, { workloadIdentity: "spiffe://other/worker" }), "root-ec-1", "ES256", ec.privateKey),
    },
    {
      expectedCode: "key_not_authorized",
      buildEvidence: (nonce) => signEvidence(makeValidFields(nonce, { keyId: "other-key" }), "root-ec-1", "ES256", ec.privateKey),
    },
    {
      expectedCode: "untrusted_signing_key",
      buildEvidence: (nonce) => signEvidence(makeValidFields(nonce), "untrusted-kid", "ES256", ec.privateKey),
    },
    {
      expectedCode: "signature_invalid",
      buildEvidence: (nonce) => {
        const signed = signEvidence(makeValidFields(nonce), "root-ec-1", "ES256", ec.privateKey);
        return { ...signed, signature: `${signed.signature.slice(0, -4)}AAAA` };
      },
    },
  ];

  for (const item of failureCases) {
    const auditSink = new InMemoryAuditSink();
    const provider = new AttestedKeyEncryptionProvider({
      inner: spyInner,
      keyId: "tee-kek-v1",
      policy: basePolicy,
      verifier,
      getEvidence: async ({ nonce }) => item.buildEvidence(nonce),
      auditSink,
      organizationId: "org-1",
      actorId: "svc-tee",
      now: () => fixedNow,
    });
    await assert.rejects(
      provider.wrapDataKey(Buffer.alloc(32, 1), "ctx"),
      (err: unknown) => err instanceof AttestationError && err.code === item.expectedCode,
    );
    assert.equal(auditSink.events[0]?.errorCategory, item.expectedCode);
  }

  // Missing evidence / fetch error fails closed
  const unavailableProvider = new AttestedKeyEncryptionProvider({
    inner: spyInner,
    keyId: "tee-kek-v1",
    policy: basePolicy,
    verifier,
    getEvidence: async () => { throw new Error("attestation service down"); },
    auditSink: new InMemoryAuditSink(),
    organizationId: "org-1",
    actorId: "svc-tee",
  });
  await assert.rejects(
    unavailableProvider.wrapDataKey(Buffer.alloc(32, 1), "ctx"),
    (err: unknown) => err instanceof AttestationError && err.code === "evidence_unavailable",
  );

  // external_api mode explicitly fails closed for confidential key release
  const externalProvider = new AttestedKeyEncryptionProvider({
    inner: spyInner,
    keyId: "tee-kek-v1",
    policy: { ...basePolicy, deploymentMode: "external_api" },
    auditSink: new InMemoryAuditSink(),
    organizationId: "org-1",
    actorId: "svc-api",
  });
  assert.equal(externalProvider.getDeploymentPosture().attested, false);
  await assert.rejects(
    externalProvider.wrapDataKey(Buffer.alloc(32, 1), "ctx"),
    (err: unknown) => err instanceof AttestationError && err.code === "external_api_not_confidential",
  );

  assert.equal(innerInvoked, false);
});

test("local_trusted_process mode keeps local development available while explicitly reporting unattested posture", async () => {
  const auditSink = new InMemoryAuditSink();
  const localInner = new LocalAesKeyEncryptionProvider(Buffer.alloc(32, 2), "local-dev-only");
  const localProvider = new AttestedKeyEncryptionProvider({
    inner: localInner,
    keyId: "local-dev-only",
    policy: {
      deploymentMode: "local_trusted_process",
      allowedPlatforms: [],
      expectedMeasurements: {},
      allowedWorkloadIdentities: [],
      allowedKeyIds: ["local-dev-only"],
      requireDebugDisabled: true,
      maxEvidenceAgeMs: 60_000,
    },
    auditSink,
    organizationId: "org-1",
    actorId: "dev-user",
  });

  const posture = localProvider.getDeploymentPosture();
  assert.equal(posture.mode, "local_trusted_process");
  assert.equal(posture.attested, false);

  const crypto = new EnvelopeCrypto(localProvider);
  const encrypted = await crypto.encrypt(Buffer.from("local asset", "utf8"), "org-1/p1/a1/1");
  const decrypted = await crypto.decrypt(encrypted, "org-1/p1/a1/1");
  assert.equal(decrypted.toString("utf8"), "local asset");
  assert.equal(auditSink.events[0]?.action, "confidential.key_release.local_unattested");
});

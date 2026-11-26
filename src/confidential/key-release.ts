import { randomBytes, randomUUID } from "node:crypto";
import { createAuditEvent, type AuditSink } from "../security/audit.ts";
import type { KeyEncryptionProvider, WrappedKey } from "../security/envelope-crypto.ts";
import type { AttestationVerifier } from "./attestation.ts";
import {
  AttestationError,
  describeDeploymentMode,
  type AttestationEvidence,
  type DeploymentPosture,
  type KeyReleasePolicy,
} from "./types.ts";

export interface AttestedKeyProviderOptions {
  readonly inner: KeyEncryptionProvider;
  readonly keyId: string;
  readonly policy: KeyReleasePolicy;
  readonly verifier?: AttestationVerifier;
  readonly getEvidence?: (challenge: {
    readonly nonce: string;
    readonly keyId: string;
  }) => Promise<AttestationEvidence>;
  readonly auditSink: AuditSink;
  readonly organizationId: string;
  readonly actorId: string;
  readonly requestIdProvider?: () => string;
  readonly now?: () => Date;
}

/**
 * Key-encryption wrapper gating key wrap/unwrap behind hardware attestation in
 * `attested_confidential_compute` mode, allowing unattested local dev in
 * `local_trusted_process` mode, and failing closed in `external_api` mode.
 */
export class AttestedKeyEncryptionProvider implements KeyEncryptionProvider {
  private readonly inner: KeyEncryptionProvider;
  private readonly keyId: string;
  private readonly policy: KeyReleasePolicy;
  private readonly verifier: AttestationVerifier | undefined;
  private readonly getEvidence:
    | ((challenge: { readonly nonce: string; readonly keyId: string }) => Promise<AttestationEvidence>)
    | undefined;
  private readonly auditSink: AuditSink;
  private readonly organizationId: string;
  private readonly actorId: string;
  private readonly requestIdProvider: () => string;
  private readonly now: () => Date;

  constructor(options: AttestedKeyProviderOptions) {
    if (
      options.keyId.trim().length === 0 ||
      options.organizationId.trim().length === 0 ||
      options.actorId.trim().length === 0
    ) {
      throw new AttestationError("key_not_authorized", "Key, organization, and actor identifiers are required");
    }

    if (
      options.policy.deploymentMode === "attested_confidential_compute" &&
      (!options.verifier || !options.getEvidence)
    ) {
      throw new AttestationError(
        "evidence_unavailable",
        "Attestation verifier and evidence provider are required for confidential compute",
      );
    }

    this.inner = options.inner;
    this.keyId = options.keyId;
    this.policy = options.policy;
    this.verifier = options.verifier;
    this.getEvidence = options.getEvidence;
    this.auditSink = options.auditSink;
    this.organizationId = options.organizationId;
    this.actorId = options.actorId;
    this.requestIdProvider = options.requestIdProvider ?? (() => randomUUID());
    this.now = options.now ?? (() => new Date());
  }

  getDeploymentPosture(): DeploymentPosture {
    return describeDeploymentMode(
      this.policy.deploymentMode,
      this.policy.allowedPlatforms[0],
    );
  }

  async wrapDataKey(dataKey: Uint8Array, context: string): Promise<WrappedKey> {
    await this.authorizeKeyRelease();
    return this.inner.wrapDataKey(dataKey, context);
  }

  async unwrapDataKey(wrapped: WrappedKey, context: string): Promise<Uint8Array> {
    await this.authorizeKeyRelease();
    return this.inner.unwrapDataKey(wrapped, context);
  }

  private async authorizeKeyRelease(): Promise<void> {
    const requestId = this.requestIdProvider();

    if (this.policy.deploymentMode === "local_trusted_process") {
      await this.auditSink.append(
        createAuditEvent(
          {
            requestId,
            organizationId: this.organizationId,
            actorId: this.actorId,
            action: "confidential.key_release.local_unattested",
            policyDecision: "allow",
          },
          this.now,
        ),
      );
      return;
    }

    if (this.policy.deploymentMode === "external_api") {
      await this.auditSink.append(
        createAuditEvent(
          {
            requestId,
            organizationId: this.organizationId,
            actorId: this.actorId,
            action: "confidential.key_release.denied",
            policyDecision: "deny",
            errorCategory: "external_api_not_confidential",
          },
          this.now,
        ),
      );
      throw new AttestationError(
        "external_api_not_confidential",
        "External API mode cannot claim confidential compute key release",
      );
    }

    const nonce = randomBytes(32).toString("base64url");
    let evidence: AttestationEvidence;
    try {
      evidence = await this.getEvidence!({ nonce, keyId: this.keyId });
    } catch {
      await this.auditSink.append(
        createAuditEvent(
          {
            requestId,
            organizationId: this.organizationId,
            actorId: this.actorId,
            action: "confidential.key_release.denied",
            policyDecision: "deny",
            errorCategory: "evidence_unavailable",
          },
          this.now,
        ),
      );
      throw new AttestationError(
        "evidence_unavailable",
        "Confidential attestation evidence is unavailable",
      );
    }

    const verification = this.verifier!.verifyEvidence(
      evidence,
      this.policy,
      nonce,
      this.keyId,
    );
    if (!verification.verified) {
      await this.auditSink.append(
        createAuditEvent(
          {
            requestId,
            organizationId: this.organizationId,
            actorId: this.actorId,
            action: "confidential.key_release.denied",
            policyDecision: "deny",
            errorCategory: verification.decisionCode,
          },
          this.now,
        ),
      );
      throw new AttestationError(
        verification.decisionCode,
        "Attestation verification failed; key release denied",
      );
    }

    await this.auditSink.append(
      createAuditEvent(
        {
          requestId,
          organizationId: this.organizationId,
          actorId: this.actorId,
          action: "confidential.key_release.attested",
          policyDecision: "allow",
        },
        this.now,
      ),
    );
  }
}

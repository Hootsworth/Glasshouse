export type DeploymentMode =
  | "local_trusted_process"
  | "external_api"
  | "attested_confidential_compute";

export type ConfidentialHardwarePlatform =
  | "intel_tdx"
  | "amd_sev_snp"
  | "aws_nitro_enclaves"
  | "nvidia_cc";

export const SUPPORTED_CONFIDENTIAL_PLATFORMS = [
  "intel_tdx",
  "amd_sev_snp",
  "aws_nitro_enclaves",
  "nvidia_cc",
] as const satisfies readonly ConfidentialHardwarePlatform[];

export type AttestationDecisionCode =
  | "verified"
  | "local_dev_mode_unattested"
  | "unsupported_platform"
  | "invalid_evidence_format"
  | "signature_invalid"
  | "untrusted_signing_key"
  | "nonce_mismatch"
  | "evidence_expired"
  | "evidence_too_old"
  | "debug_mode_enabled"
  | "measurement_mismatch"
  | "workload_not_authorized"
  | "key_not_authorized"
  | "external_api_not_confidential"
  | "evidence_unavailable";

export interface AttestationEvidence {
  readonly formatVersion: "1";
  readonly platform: string;
  readonly nonce: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly debugDisabled: boolean;
  readonly workloadIdentity: string;
  readonly keyId: string;
  readonly measurements: Readonly<Record<string, string>>;
  readonly signingKeyId: string;
  readonly signatureAlgorithm: "RS256" | "ES256";
  readonly signature: string;
}

export interface KeyReleasePolicy {
  readonly deploymentMode: DeploymentMode;
  readonly allowedPlatforms: readonly ConfidentialHardwarePlatform[];
  readonly expectedMeasurements: Readonly<Record<string, readonly string[]>>;
  readonly allowedWorkloadIdentities: readonly string[];
  readonly allowedKeyIds: readonly string[];
  readonly requireDebugDisabled: boolean;
  readonly maxEvidenceAgeMs: number;
}

export interface AttestationVerificationResult {
  readonly verified: boolean;
  readonly decisionCode: AttestationDecisionCode;
  readonly platform?: ConfidentialHardwarePlatform;
  readonly workloadIdentity?: string;
  readonly keyId?: string;
}

export interface DeploymentPosture {
  readonly mode: DeploymentMode;
  readonly attested: boolean;
  readonly platform?: ConfidentialHardwarePlatform;
  readonly boundaryNotice: string;
}

export class AttestationError extends Error {
  readonly code: AttestationDecisionCode;

  constructor(code: AttestationDecisionCode, message: string) {
    super(message);
    this.name = "AttestationError";
    this.code = code;
  }
}

/** Describe the security posture of the active deployment mode without simulating enclaves locally. */
export function describeDeploymentMode(
  mode: DeploymentMode,
  platform?: ConfidentialHardwarePlatform,
): DeploymentPosture {
  switch (mode) {
    case "local_trusted_process":
      return {
        mode,
        attested: false,
        boundaryNotice:
          "Local development uses the ordinary trusted-process model; no hardware enclave or attestation claim is made.",
      };
    case "external_api":
      return {
        mode,
        attested: false,
        boundaryNotice:
          "External API mode sends transformed payloads to a conventional provider endpoint; a local TEE does not hide transmitted payloads from that provider.",
      };
    case "attested_confidential_compute":
      return {
        mode,
        attested: true,
        ...(platform === undefined ? {} : { platform }),
        boundaryNotice:
          "Attested confidential compute verifies hardware platform, debug state, measurements, nonce, and workload identity prior to key release.",
      };
  }
}

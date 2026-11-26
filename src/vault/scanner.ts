import type { MalwareScanVerdict, SupportedMediaType } from "./types.ts";

export interface MalwareScanInput {
  readonly organizationId: string;
  readonly projectId: string;
  readonly assetId: string;
  readonly version: number;
  readonly mediaType: SupportedMediaType;
  readonly checksumSha256: string;
  readonly bytes: Uint8Array;
}

export interface MalwareScanResult {
  readonly verdict: MalwareScanVerdict;
  readonly engine: string;
  readonly reasonCode?: string;
}

export interface MalwareScanner {
  scan(input: MalwareScanInput): Promise<MalwareScanResult>;
}

/**
 * Fail-closed default scanner. Keeps uploaded assets quarantined until an
 * external/sandboxed malware scanning engine is explicitly configured.
 */
export class UnconfiguredMalwareScanner implements MalwareScanner {
  async scan(_input: MalwareScanInput): Promise<MalwareScanResult> {
    return {
      verdict: "error",
      engine: "unconfigured",
      reasonCode: "scanner_not_configured",
    };
  }
}

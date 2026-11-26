import type { KmsWrappedKey, KeyEncryptionProvider, WrappedKey } from "./envelope-crypto.ts";

const KMS_API = "https://cloudkms.googleapis.com/v1";

export interface GcpKmsOptions {
  readonly cryptoKeyName: string;
  readonly getAccessToken: () => Promise<string>;
  readonly fetcher?: typeof fetch;
  readonly timeoutMs?: number;
}

interface EncryptResponse {
  readonly name?: unknown;
  readonly ciphertext?: unknown;
}

interface DecryptResponse {
  readonly plaintext?: unknown;
}

/**
 * Cloud KMS envelope-key adapter. The auth callback must return a short-lived
 * workload-identity token with cloudkms.cryptoKeyVersions.useToEncrypt/useToDecrypt.
 * API shape follows Google's [Encrypt](https://cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys/encrypt)
 * and [Decrypt](https://cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys/decrypt) REST methods.
 */
export class GcpCloudKmsProvider implements KeyEncryptionProvider {
  private readonly cryptoKeyName: string;
  private readonly getAccessToken: () => Promise<string>;
  private readonly fetcher: typeof fetch;
  private readonly timeoutMs: number;

  constructor(options: GcpKmsOptions) {
    if (!/^projects\/[A-Za-z0-9._:-]+\/locations\/[A-Za-z0-9-]+\/keyRings\/[A-Za-z0-9_-]+\/cryptoKeys\/[A-Za-z0-9_-]+$/.test(options.cryptoKeyName)) {
      throw new Error("Invalid Cloud KMS CryptoKey resource name");
    }
    if (!Number.isInteger(options.timeoutMs ?? 10_000) || (options.timeoutMs ?? 10_000) < 100 || (options.timeoutMs ?? 10_000) > 60_000) {
      throw new Error("Cloud KMS timeout must be between 100 and 60000 ms");
    }
    this.cryptoKeyName = options.cryptoKeyName;
    this.getAccessToken = options.getAccessToken;
    this.fetcher = options.fetcher ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 10_000;
  }

  async wrapDataKey(dataKey: Uint8Array, context: string): Promise<KmsWrappedKey> {
    if (dataKey.byteLength !== 32) throw new Error("Cloud KMS adapter accepts 256-bit data keys only");
    const token = await this.requireAccessToken();
    const response = await this.request<EncryptResponse>(`${this.cryptoKeyName}:encrypt`, token, {
      plaintext: Buffer.from(dataKey).toString("base64"),
      additionalAuthenticatedData: Buffer.from(context, "utf8").toString("base64"),
    });
    const expectedPrefix = `${this.cryptoKeyName}/cryptoKeyVersions/`;
    if (typeof response.name !== "string" || !response.name.startsWith(expectedPrefix) || !/^\d+$/.test(response.name.slice(expectedPrefix.length))) {
      throw new Error("Cloud KMS encrypted with an unexpected key resource");
    }
    if (typeof response.ciphertext !== "string" || !isBase64(response.ciphertext)) {
      throw new Error("Cloud KMS returned an invalid ciphertext");
    }
    return { provider: "gcp-cloud-kms", keyId: this.cryptoKeyName, ciphertext: response.ciphertext };
  }

  async unwrapDataKey(wrapped: WrappedKey, context: string): Promise<Uint8Array> {
    if (wrapped.provider !== "gcp-cloud-kms" || wrapped.keyId !== this.cryptoKeyName) {
      throw new Error("Wrapped key belongs to a different Cloud KMS key");
    }
    if (!isBase64(wrapped.ciphertext)) throw new Error("Invalid wrapped data key");
    const token = await this.requireAccessToken();
    const response = await this.request<DecryptResponse>(`${this.cryptoKeyName}:decrypt`, token, {
      ciphertext: wrapped.ciphertext,
      additionalAuthenticatedData: Buffer.from(context, "utf8").toString("base64"),
    });
    if (typeof response.plaintext !== "string" || !isBase64(response.plaintext)) {
      throw new Error("Cloud KMS returned an invalid plaintext key");
    }
    const dataKey = Buffer.from(response.plaintext, "base64");
    if (dataKey.byteLength !== 32) {
      dataKey.fill(0);
      throw new Error("Cloud KMS returned a data key with an invalid length");
    }
    return dataKey;
  }

  private async requireAccessToken(): Promise<string> {
    try {
      const token = await this.getAccessToken();
      if (token.trim().length < 20 || /\s/.test(token)) throw new Error("invalid token");
      return token;
    } catch {
      throw new Error("Cloud KMS credential is unavailable");
    }
  }

  private async request<T>(path: string, token: string, body: Record<string, string>): Promise<T> {
    let response: Response;
    try {
      response = await this.fetcher(`${KMS_API}/${path}`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch {
      // Never include request payloads, access tokens, or remote error bodies in exceptions.
      throw new Error("Cloud KMS request failed");
    }
    if (!response.ok) {
      throw new Error(`Cloud KMS request failed with status ${response.status}`);
    }
    try {
      return await response.json() as T;
    } catch {
      throw new Error("Cloud KMS returned an invalid response");
    }
  }
}

function isBase64(value: string): boolean {
  return value.length > 0 && value.length % 4 === 0 && /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value);
}

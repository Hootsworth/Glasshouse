import { createHash, createHmac } from "node:crypto";
import type { ObjectStore } from "./object-store.ts";
import { assertValidAssetObjectKey, ObjectStoreError } from "./types.ts";

export interface S3Credentials {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken?: string;
}

export type S3ServerSideEncryption =
  | { readonly mode: "AES256" }
  | { readonly mode: "aws:kms"; readonly kmsKeyId: string };

export interface S3ObjectStoreOptions {
  readonly endpoint: string;
  readonly bucket: string;
  readonly region: string;
  readonly getCredentials: () => Promise<S3Credentials>;
  readonly serverSideEncryption: S3ServerSideEncryption;
  readonly keyPrefix?: string;
  readonly fetcher?: typeof fetch;
  readonly timeoutMs?: number;
  readonly now?: () => Date;
}

const BUCKET_PATTERN = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const REGION_PATTERN = /^[a-z0-9-]{2,64}$/;
const KEY_PREFIX_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * S3-compatible encrypted object store adapter using AWS Signature Version 4
 * and mandatory server-side encryption headers on writes.
 */
export class S3ObjectStore implements ObjectStore {
  private readonly endpointOrigin: string;
  private readonly hostHeader: string;
  private readonly bucket: string;
  private readonly region: string;
  private readonly getCredentials: () => Promise<S3Credentials>;
  private readonly serverSideEncryption: S3ServerSideEncryption;
  private readonly keyPrefix: string | undefined;
  private readonly fetcher: typeof fetch;
  private readonly timeoutMs: number;
  private readonly now: () => Date;

  constructor(options: S3ObjectStoreOptions) {
    const parsedEndpoint = validateS3Endpoint(options.endpoint);
    if (!BUCKET_PATTERN.test(options.bucket) || options.bucket.includes("..")) {
      throw new ObjectStoreError("Invalid S3 bucket name");
    }
    if (!REGION_PATTERN.test(options.region)) {
      throw new ObjectStoreError("Invalid S3 region");
    }
    if (options.serverSideEncryption.mode === "aws:kms") {
      const kmsKeyId = options.serverSideEncryption.kmsKeyId;
      if (kmsKeyId.trim().length === 0 || /\s/.test(kmsKeyId)) {
        throw new ObjectStoreError("Invalid S3 KMS key identifier");
      }
    } else if (options.serverSideEncryption.mode !== "AES256") {
      throw new ObjectStoreError("Unsupported S3 server-side encryption mode");
    }

    if (options.keyPrefix !== undefined && !KEY_PREFIX_PATTERN.test(options.keyPrefix)) {
      throw new ObjectStoreError("Invalid S3 keyPrefix");
    }
    const timeoutMs = options.timeoutMs ?? 15_000;
    if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 60_000) {
      throw new ObjectStoreError("S3 timeoutMs must be between 100 and 60000");
    }

    this.endpointOrigin = parsedEndpoint.origin;
    this.hostHeader = parsedEndpoint.host;
    this.bucket = options.bucket;
    this.region = options.region;
    this.getCredentials = options.getCredentials;
    this.serverSideEncryption = options.serverSideEncryption;
    this.keyPrefix = options.keyPrefix;
    this.fetcher = options.fetcher ?? fetch;
    this.timeoutMs = timeoutMs;
    this.now = options.now ?? (() => new Date());
  }

  async put(objectKey: string, ciphertext: Uint8Array): Promise<void> {
    assertValidAssetObjectKey(objectKey);
    const extraHeaders: Record<string, string> = {
      "content-type": "application/octet-stream",
      "if-none-match": "*",
      "x-amz-server-side-encryption": this.serverSideEncryption.mode,
      ...(this.serverSideEncryption.mode === "aws:kms"
        ? { "x-amz-server-side-encryption-aws-kms-key-id": this.serverSideEncryption.kmsKeyId }
        : {}),
    };

    const response = await this.signedFetch("PUT", objectKey, Buffer.from(ciphertext), extraHeaders);
    if (response.status === 409 || response.status === 412) {
      throw new ObjectStoreError("Object already exists");
    }
    if (!response.ok) {
      throw new ObjectStoreError(`S3 object write failed with status ${response.status}`);
    }
  }

  async get(objectKey: string): Promise<Buffer | undefined> {
    assertValidAssetObjectKey(objectKey);
    const response = await this.signedFetch("GET", objectKey, undefined, {});
    if (response.status === 404) {
      return undefined;
    }
    if (!response.ok) {
      throw new ObjectStoreError(`S3 object read failed with status ${response.status}`);
    }
    try {
      return Buffer.from(await response.arrayBuffer());
    } catch {
      throw new ObjectStoreError("Failed to read S3 object payload");
    }
  }

  async has(objectKey: string): Promise<boolean> {
    assertValidAssetObjectKey(objectKey);
    const response = await this.signedFetch("HEAD", objectKey, undefined, {});
    if (response.status === 404) {
      return false;
    }
    if (!response.ok) {
      throw new ObjectStoreError(`S3 object lookup failed with status ${response.status}`);
    }
    return true;
  }

  async delete(objectKey: string): Promise<boolean> {
    assertValidAssetObjectKey(objectKey);
    const response = await this.signedFetch("DELETE", objectKey, undefined, {});
    if (response.status === 404) {
      return false;
    }
    if (!response.ok) {
      throw new ObjectStoreError(`S3 object delete failed with status ${response.status}`);
    }
    return true;
  }

  private async signedFetch(
    method: "PUT" | "GET" | "HEAD" | "DELETE",
    objectKey: string,
    body: Buffer | undefined,
    extraHeaders: Readonly<Record<string, string>>,
  ): Promise<Response> {
    const credentials = await this.requireCredentials();
    const fullKey = this.keyPrefix ? `${this.keyPrefix}/${objectKey}` : objectKey;
    const canonicalUri = `/${this.bucket}/${encodeS3Path(fullKey)}`;
    const url = `${this.endpointOrigin}${canonicalUri}`;

    const timestamp = this.now();
    const amzDate = formatAmzDate(timestamp);
    const dateStamp = amzDate.slice(0, 8);
    const payloadHash = sha256Hex(body ?? Buffer.alloc(0));

    const headerEntries: Record<string, string> = {
      host: this.hostHeader,
      "x-amz-content-sha256": payloadHash,
      "x-amz-date": amzDate,
      ...(credentials.sessionToken !== undefined
        ? { "x-amz-security-token": credentials.sessionToken }
        : {}),
    };

    for (const [key, value] of Object.entries(extraHeaders)) {
      headerEntries[key.toLowerCase()] = value;
    }

    const sortedHeaderNames = Object.keys(headerEntries).sort();
    const canonicalHeaders = sortedHeaderNames
      .map((name) => `${name}:${normalizeHeaderValue(headerEntries[name] ?? "")}\n`)
      .join("");
    const signedHeaders = sortedHeaderNames.join(";");

    const canonicalRequest = [
      method,
      canonicalUri,
      "",
      canonicalHeaders + signedHeaders,
      payloadHash,
    ].join("\n");

    const credentialScope = `${dateStamp}/${this.region}/s3/aws4_request`;
    const stringToSign = [
      "AWS4-HMAC-SHA256",
      amzDate,
      credentialScope,
      sha256Hex(canonicalRequest),
    ].join("\n");

    const signingKey = deriveSigV4SigningKey(credentials.secretAccessKey, dateStamp, this.region, "s3");
    const signature = hmacSha256(signingKey, stringToSign).toString("hex");
    const authorization =
      `AWS4-HMAC-SHA256 Credential=${credentials.accessKeyId}/${credentialScope}, ` +
      `SignedHeaders=${signedHeaders}, Signature=${signature}`;

    const outboundHeaders: Record<string, string> = {};
    for (const name of sortedHeaderNames) {
      if (name === "host") continue;
      outboundHeaders[name] = headerEntries[name] ?? "";
    }
    outboundHeaders.authorization = authorization;

    try {
      return await this.fetcher(url, {
        method,
        headers: outboundHeaders,
        ...(body === undefined ? {} : { body: new Uint8Array(body) }),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch {
      // Never include credentials, signatures, or request payloads in thrown errors.
      throw new ObjectStoreError("S3 object store request failed");
    }
  }

  private async requireCredentials(): Promise<S3Credentials> {
    try {
      const creds = await this.getCredentials();
      const accessKeyId = creds.accessKeyId.trim();
      const secretAccessKey = creds.secretAccessKey;
      const sessionToken = creds.sessionToken?.trim();
      if (accessKeyId.length === 0 || secretAccessKey.length === 0 || /\s/.test(accessKeyId)) {
        throw new Error("invalid credentials");
      }
      if (creds.sessionToken !== undefined && (!sessionToken || sessionToken.length === 0)) {
        throw new Error("invalid session token");
      }
      return {
        accessKeyId,
        secretAccessKey,
        ...(sessionToken === undefined ? {} : { sessionToken }),
      };
    } catch {
      throw new ObjectStoreError("S3 object store credentials are unavailable");
    }
  }
}

function validateS3Endpoint(endpoint: string): URL {
  if (endpoint.trim().length === 0 || /\s/.test(endpoint)) {
    throw new ObjectStoreError("Invalid S3 endpoint URL");
  }
  let parsed: URL;
  try {
    parsed = new URL(endpoint);
  } catch {
    throw new ObjectStoreError("Invalid S3 endpoint URL");
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.username.length > 0 ||
    parsed.password.length > 0 ||
    parsed.search.length > 0 ||
    parsed.hash.length > 0 ||
    (parsed.pathname !== "/" && parsed.pathname !== "")
  ) {
    throw new ObjectStoreError("S3 endpoint must be an HTTPS origin URL");
  }
  return parsed;
}

function encodeS3Path(key: string): string {
  return key
    .split("/")
    .map((segment) => encodeRfc3986(segment))
    .join("/");
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function normalizeHeaderValue(value: string): string {
  return value.trim().replace(/\s+/g, " ");
}

function formatAmzDate(date: Date): string {
  return date.toISOString().replace(/[:-]|\.\d{3}/g, "");
}

function sha256Hex(input: string | Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}

function hmacSha256(key: string | Uint8Array, data: string): Buffer {
  return createHmac("sha256", key).update(data, "utf8").digest();
}

function deriveSigV4SigningKey(
  secretAccessKey: string,
  dateStamp: string,
  region: string,
  service: string,
): Buffer {
  const kDate = hmacSha256(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  return hmacSha256(kService, "aws4_request");
}

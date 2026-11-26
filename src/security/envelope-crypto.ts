import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;

export interface LocalWrappedKey {
  readonly provider: "local-aes-gcm";
  readonly keyId: string;
  readonly nonce: string;
  readonly ciphertext: string;
  readonly tag: string;
}

export interface KmsWrappedKey {
  readonly provider: "gcp-cloud-kms";
  /** CryptoKey resource name; ciphertext embeds the CryptoKeyVersion used. */
  readonly keyId: string;
  readonly ciphertext: string;
}

export type WrappedKey = LocalWrappedKey | KmsWrappedKey;

export interface KeyEncryptionProvider {
  wrapDataKey(dataKey: Uint8Array, context: string): Promise<WrappedKey>;
  unwrapDataKey(wrapped: WrappedKey, context: string): Promise<Uint8Array>;
}

export interface EncryptedAsset {
  readonly algorithm: "AES-256-GCM";
  readonly nonce: string;
  readonly ciphertext: string;
  readonly tag: string;
  readonly wrappedDataKey: WrappedKey;
}

/** Local-development KEK adapter. Production should use a managed KMS adapter. */
export class LocalAesKeyEncryptionProvider implements KeyEncryptionProvider {
  private readonly keys = new Map<string, Uint8Array>();
  private activeKeyId: string;

  constructor(keyEncryptionKey: Uint8Array, keyId = "local-dev-only") {
    if (keyEncryptionKey.byteLength !== KEY_BYTES) throw new Error("Key encryption key must be 32 bytes");
    this.keys.set(keyId, Uint8Array.from(keyEncryptionKey));
    this.activeKeyId = keyId;
  }

  /** Keep prior keys available for decrypting old wrapped keys until rewrap completes. */
  rotate(keyEncryptionKey: Uint8Array, keyId: string): void {
    if (keyEncryptionKey.byteLength !== KEY_BYTES) throw new Error("Key encryption key must be 32 bytes");
    if (this.keys.has(keyId)) throw new Error("Key identifier already exists");
    this.keys.set(keyId, Uint8Array.from(keyEncryptionKey));
    this.activeKeyId = keyId;
  }

  retire(keyId: string): void {
    if (keyId === this.activeKeyId) throw new Error("Cannot retire the active key");
    const key = this.keys.get(keyId);
    if (!key) return;
    key.fill(0);
    this.keys.delete(keyId);
  }

  async wrapDataKey(dataKey: Uint8Array, context: string): Promise<LocalWrappedKey> {
    const keyId = this.activeKeyId;
    const key = this.keys.get(keyId)!;
    const nonce = randomBytes(NONCE_BYTES);
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(Buffer.from(context, "utf8"));
    const ciphertext = Buffer.concat([cipher.update(dataKey), cipher.final()]);
    return {
      provider: "local-aes-gcm",
      keyId,
      nonce: nonce.toString("base64url"),
      ciphertext: ciphertext.toString("base64url"),
      tag: cipher.getAuthTag().toString("base64url"),
    };
  }

  async unwrapDataKey(wrapped: WrappedKey, context: string): Promise<Uint8Array> {
    if (wrapped.provider !== "local-aes-gcm") throw new Error("Wrapped key belongs to a different provider");
    const key = this.keys.get(wrapped.keyId);
    if (!key) throw new Error("Unknown key identifier");
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(wrapped.nonce, "base64url"));
    decipher.setAAD(Buffer.from(context, "utf8"));
    decipher.setAuthTag(Buffer.from(wrapped.tag, "base64url"));
    return Buffer.concat([
      decipher.update(Buffer.from(wrapped.ciphertext, "base64url")),
      decipher.final(),
    ]);
  }
}

/** Encrypt one asset version with a fresh data key and context-bound authentication. */
export class EnvelopeCrypto {
  private readonly keyProvider: KeyEncryptionProvider;

  constructor(keyProvider: KeyEncryptionProvider) {
    this.keyProvider = keyProvider;
  }

  async encrypt(plaintext: Uint8Array, context: string): Promise<EncryptedAsset> {
    const dataKey = randomBytes(KEY_BYTES);
    const nonce = randomBytes(NONCE_BYTES);
    try {
      const cipher = createCipheriv("aes-256-gcm", dataKey, nonce);
      cipher.setAAD(Buffer.from(context, "utf8"));
      const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const wrappedDataKey = await this.keyProvider.wrapDataKey(dataKey, context);
      return {
        algorithm: "AES-256-GCM",
        nonce: nonce.toString("base64url"),
        ciphertext: ciphertext.toString("base64url"),
        tag: cipher.getAuthTag().toString("base64url"),
        wrappedDataKey,
      };
    } finally {
      dataKey.fill(0);
    }
  }

  async decrypt(encrypted: EncryptedAsset, context: string): Promise<Buffer> {
    if (encrypted.algorithm !== "AES-256-GCM") throw new Error("Unsupported encryption algorithm");
    const dataKey = await this.keyProvider.unwrapDataKey(encrypted.wrappedDataKey, context);
    try {
      const decipher = createDecipheriv("aes-256-gcm", dataKey, Buffer.from(encrypted.nonce, "base64url"));
      decipher.setAAD(Buffer.from(context, "utf8"));
      decipher.setAuthTag(Buffer.from(encrypted.tag, "base64url"));
      return Buffer.concat([
        decipher.update(Buffer.from(encrypted.ciphertext, "base64url")),
        decipher.final(),
      ]);
    } finally {
      dataKey.fill(0);
    }
  }

  /** Rotate a wrapped data key without decrypting/re-encrypting the asset ciphertext. */
  async rewrap(encrypted: EncryptedAsset, context: string, destination: KeyEncryptionProvider): Promise<EncryptedAsset> {
    const dataKey = await this.keyProvider.unwrapDataKey(encrypted.wrappedDataKey, context);
    try {
      const wrappedDataKey = await destination.wrapDataKey(dataKey, context);
      return { ...encrypted, wrappedDataKey };
    } finally {
      dataKey.fill(0);
    }
  }
}

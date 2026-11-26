import { createHash } from "node:crypto";
import {
  AssetValidationError,
  type AssetClassification,
  type SupportedMediaType,
} from "./types.ts";

export const SUPPORTED_MEDIA_TYPES = [
  "text/plain",
  "text/markdown",
  "text/csv",
  "application/json",
  "application/pdf",
] as const satisfies readonly SupportedMediaType[];

export const ALLOWED_CLASSIFICATIONS = [
  "public",
  "internal",
  "confidential",
  "restricted",
] as const satisfies readonly AssetClassification[];

export const DEFAULT_MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
export const HARD_MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
export const MAX_JSON_NESTING_DEPTH = 64;
export const MAX_RETENTION_DAYS = 36_500;

export interface UploadValidationConfig {
  readonly maxBytes?: number;
  readonly allowedMediaTypes?: readonly SupportedMediaType[];
}

export interface ValidatedUpload {
  readonly mediaType: SupportedMediaType;
  readonly classification: AssetClassification;
  readonly byteLength: number;
  readonly checksumSha256: string;
}

const SUPPORTED_MEDIA_TYPE_SET = new Set<string>(SUPPORTED_MEDIA_TYPES);
const CLASSIFICATION_SET = new Set<string>(ALLOWED_CLASSIFICATIONS);

const EXECUTABLE_PREFIXES: readonly (readonly number[])[] = [
  [0x7f, 0x45, 0x4c, 0x46], // ELF
  [0xfe, 0xed, 0xfa, 0xce], // Mach-O 32 BE
  [0xfe, 0xed, 0xfa, 0xcf], // Mach-O 64 BE
  [0xce, 0xfa, 0xed, 0xfe], // Mach-O 32 LE
  [0xcf, 0xfa, 0xed, 0xfe], // Mach-O 64 LE
  [0xca, 0xfe, 0xba, 0xbe], // Mach-O universal / Java class
  [0xbe, 0xba, 0xfe, 0xca], // Mach-O universal reverse
  [0x00, 0x61, 0x73, 0x6d], // WebAssembly
  [0x50, 0x4b, 0x03, 0x04], // ZIP / JAR / OOXML
  [0x50, 0x4b, 0x05, 0x06], // ZIP empty archive
  [0x50, 0x4b, 0x07, 0x08], // ZIP spanned archive
  [0x1f, 0x8b], // GZIP
  [0x23, 0x21], // Shebang script (#!)
];

const DISGUISED_TEXT_PREFIXES = [
  "%pdf-",
  "<!doctype html",
  "<html",
  "<svg",
  "<script",
  "<?xml",
] as const;

/** Validate upload metadata, bounds, binary signatures, and content structure fail-closed. */
export function validateUpload(
  input: {
    readonly mediaType: string;
    readonly classification: string;
    readonly bytes: Uint8Array;
    readonly retentionDays?: number;
  },
  config?: UploadValidationConfig,
): ValidatedUpload {
  const maxBytes = config?.maxBytes ?? DEFAULT_MAX_UPLOAD_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > HARD_MAX_UPLOAD_BYTES) {
    throw new Error("Invalid upload maxBytes configuration");
  }

  const configuredTypes = config?.allowedMediaTypes ?? SUPPORTED_MEDIA_TYPES;
  for (const configured of configuredTypes) {
    if (!SUPPORTED_MEDIA_TYPE_SET.has(configured)) {
      throw new Error("Unsupported media type in upload validation configuration");
    }
  }
  const allowedMediaTypes = new Set<string>(configuredTypes);

  if (!CLASSIFICATION_SET.has(input.classification)) {
    throw new AssetValidationError("invalid_classification", "Unsupported asset classification");
  }
  const classification = input.classification as AssetClassification;

  if (input.retentionDays !== undefined) {
    if (
      !Number.isSafeInteger(input.retentionDays) ||
      input.retentionDays < 1 ||
      input.retentionDays > MAX_RETENTION_DAYS
    ) {
      throw new AssetValidationError("invalid_retention", "Retention days must be a valid positive integer");
    }
  }

  const normalizedMediaType = input.mediaType.trim().toLowerCase();
  if (!allowedMediaTypes.has(normalizedMediaType)) {
    throw new AssetValidationError("unsupported_media_type", "Unsupported media type");
  }
  const mediaType = normalizedMediaType as SupportedMediaType;

  const { bytes } = input;
  if (bytes.byteLength < 1) {
    throw new AssetValidationError("empty_upload", "Uploaded asset cannot be empty");
  }
  if (bytes.byteLength > maxBytes) {
    throw new AssetValidationError("upload_too_large", "Uploaded asset exceeds maximum allowed size");
  }

  assertNoExecutableSignature(bytes);
  validateContentByMediaType(mediaType, bytes);

  const checksumSha256 = createHash("sha256").update(bytes).digest("hex");
  return {
    mediaType,
    classification,
    byteLength: bytes.byteLength,
    checksumSha256,
  };
}

function assertNoExecutableSignature(bytes: Uint8Array): void {
  for (const prefix of EXECUTABLE_PREFIXES) {
    if (hasPrefixBytes(bytes, prefix)) {
      throw new AssetValidationError(
        "disallowed_executable_content",
        "Executable, script, or archive content is not permitted",
      );
    }
  }

  // Windows MZ / PE binary check.
  if (hasPrefixBytes(bytes, [0x4d, 0x5a])) {
    const headerScanEnd = Math.min(bytes.byteLength, 64);
    for (let i = 0; i < headerScanEnd; i += 1) {
      if (bytes[i] === 0x00) {
        throw new AssetValidationError(
          "disallowed_executable_content",
          "Executable binary content is not permitted",
        );
      }
    }
    if (bytes.byteLength >= 64) {
      const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      const peOffset = view.getUint32(60, true);
      if (
        peOffset <= bytes.byteLength - 4 &&
        bytes[peOffset] === 0x50 &&
        bytes[peOffset + 1] === 0x45 &&
        bytes[peOffset + 2] === 0x00 &&
        bytes[peOffset + 3] === 0x00
      ) {
        throw new AssetValidationError(
          "disallowed_executable_content",
          "Executable binary content is not permitted",
        );
      }
    }
  }
}

function validateContentByMediaType(mediaType: SupportedMediaType, bytes: Uint8Array): void {
  switch (mediaType) {
    case "application/pdf":
      validatePdfBytes(bytes);
      return;
    case "application/json":
      validateJsonBytes(bytes);
      return;
    case "text/plain":
    case "text/markdown":
    case "text/csv":
      validatePlainTextBytes(bytes);
      return;
  }
}

function validatePdfBytes(bytes: Uint8Array): void {
  const headerSlice = bytes.subarray(0, Math.min(bytes.byteLength, 16));
  const header = Buffer.from(headerSlice).toString("latin1");
  if (!/^%PDF-[12]\.[0-7][\r\n]/.test(header)) {
    throw new AssetValidationError("invalid_content_format", "Invalid PDF header");
  }
  const trailerStart = Math.max(0, bytes.byteLength - 1024);
  const trailer = Buffer.from(bytes.subarray(trailerStart)).toString("latin1");
  if (!trailer.includes("%%EOF")) {
    throw new AssetValidationError("invalid_content_format", "Invalid PDF trailer");
  }
}

function validateJsonBytes(bytes: Uint8Array): void {
  const text = decodeStrictUtf8(bytes, "JSON upload must be valid UTF-8");
  if (text.includes("\0")) {
    throw new AssetValidationError("invalid_content_format", "JSON upload contains invalid control characters");
  }

  let inString = false;
  let escaped = false;
  let depth = 0;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === undefined) break;
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === "\"") {
        inString = false;
      }
      continue;
    }

    if (ch === "\"") {
      inString = true;
    } else if (ch === "{" || ch === "[") {
      depth += 1;
      if (depth > MAX_JSON_NESTING_DEPTH) {
        throw new AssetValidationError("invalid_content_format", "JSON nesting depth exceeds allowed maximum");
      }
    } else if (ch === "}" || ch === "]") {
      depth -= 1;
      if (depth < 0) {
        throw new AssetValidationError("invalid_content_format", "Malformed JSON structure");
      }
    }
  }

  try {
    JSON.parse(text);
  } catch {
    throw new AssetValidationError("invalid_content_format", "Malformed JSON payload");
  }
}

function validatePlainTextBytes(bytes: Uint8Array): void {
  const text = decodeStrictUtf8(bytes, "Text upload must be valid UTF-8");

  for (let i = 0; i < bytes.byteLength; i += 1) {
    const b = bytes[i];
    if (b === undefined) break;
    if (
      b === 0x7f ||
      (b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d)
    ) {
      throw new AssetValidationError("invalid_content_format", "Text upload contains disallowed control bytes");
    }
  }

  const withoutBom = text.startsWith("\uFEFF") ? text.slice(1) : text;
  const normalizedPrefix = withoutBom.trimStart().slice(0, 32).toLowerCase();
  for (const forbidden of DISGUISED_TEXT_PREFIXES) {
    if (normalizedPrefix.startsWith(forbidden)) {
      throw new AssetValidationError(
        "invalid_content_format",
        "Active markup or mismatched document content is not allowed as plain text",
      );
    }
  }
}

function decodeStrictUtf8(bytes: Uint8Array, message: string): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new AssetValidationError("invalid_content_format", message);
  }
}

function hasPrefixBytes(bytes: Uint8Array, prefix: readonly number[]): boolean {
  if (bytes.byteLength < prefix.length) return false;
  for (let i = 0; i < prefix.length; i += 1) {
    if (bytes[i] !== prefix[i]) return false;
  }
  return true;
}

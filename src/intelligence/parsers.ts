import { inflateSync } from "node:zlib";
import { assertSafeIdentifier, assertValidVersion, type SupportedMediaType } from "../vault/types.ts";
import { MAX_JSON_NESTING_DEPTH } from "../vault/validation.ts";
import { ParserError, type ParsedDocument, type ParsedUnit, type SourceLocator } from "./types.ts";

export interface ParserLimits {
  readonly maxInputBytes?: number;
  readonly maxUnits?: number;
  readonly maxUnitTextChars?: number;
  readonly maxJsonDepth?: number;
  readonly maxCsvColumns?: number;
  readonly maxCsvRows?: number;
  readonly maxPdfObjects?: number;
  readonly maxPdfDecompressedBytes?: number;
}

export interface ResolvedParserLimits {
  readonly maxInputBytes: number;
  readonly maxUnits: number;
  readonly maxUnitTextChars: number;
  readonly maxJsonDepth: number;
  readonly maxCsvColumns: number;
  readonly maxCsvRows: number;
  readonly maxPdfObjects: number;
  readonly maxPdfDecompressedBytes: number;
}

export const DEFAULT_PARSER_LIMITS: ResolvedParserLimits = {
  maxInputBytes: 10 * 1024 * 1024,
  maxUnits: 2_000,
  maxUnitTextChars: 8_000,
  maxJsonDepth: MAX_JSON_NESTING_DEPTH,
  maxCsvColumns: 100,
  maxCsvRows: 1_000,
  maxPdfObjects: 2_000,
  maxPdfDecompressedBytes: 2 * 1024 * 1024,
};

export interface ParseContext {
  readonly assetId: string;
  readonly version: number;
  readonly mediaType: SupportedMediaType;
  readonly limits: ResolvedParserLimits;
}

export interface FormatParser {
  readonly id: string;
  readonly version: string;
  readonly mediaType: SupportedMediaType;
  parse(bytes: Uint8Array, context: ParseContext): ParsedDocument;
}

const UNSAFE_PDF_ACTION_PATTERN =
  /\/(?:JavaScript|JS|Launch|OpenAction|AA|SubmitForm|ImportData|RichMedia|XFA)(?![A-Za-z0-9_])/;
const PDF_ENCRYPT_PATTERN = /\/Encrypt(?![A-Za-z0-9_])/;
const PDF_UNSUPPORTED_FILTER_PATTERN =
  /\/(?:JBIG2Decode|LZWDecode|ASCII85Decode|ASCIIHexDecode|RunLengthDecode|CCITTFaxDecode|Crypt)(?![A-Za-z0-9_])/;
const FORBIDDEN_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/**
 * Bounded, zero-execution parser for UTF-8 plain text (`text/plain`).
 * Splits non-empty paragraphs with line and UTF-8 byte-offset source locators.
 */
export class PlainTextParser implements FormatParser {
  readonly id = "glasshouse-text-parser";
  readonly version = "1.0.0";
  readonly mediaType = "text/plain" as const;

  parse(bytes: Uint8Array, context: ParseContext): ParsedDocument {
    const text = decodeSafeUtf8Text(bytes);
    const units: ParsedUnit[] = [];
    const lineInfos = splitLinesWithOffsets(text);

    let paragraphLines: string[] = [];
    let paragraphStartLine = 0;
    let paragraphEndLine = 0;
    let paragraphStartByte = 0;
    let paragraphEndByte = 0;

    const flushParagraph = (): void => {
      if (paragraphLines.length === 0) return;
      const joined = paragraphLines.join("\n").trim();
      if (joined.length > 0) {
        const chunks = splitTextByChars(joined, context.limits.maxUnitTextChars);
        for (const chunk of chunks) {
          assertUnitBudget(units.length + 1, context.limits.maxUnits);
          const tempId = `unit-${units.length + 1}`;
          units.push({
            tempId,
            kind: "passage",
            text: chunk,
            normalizedData: { text: chunk },
            sourceLocator: {
              assetId: context.assetId,
              version: context.version,
              mediaType: context.mediaType,
              startByte: paragraphStartByte,
              endByte: paragraphEndByte,
              startLine: paragraphStartLine,
              endLine: paragraphEndLine,
            },
          });
        }
      }
      paragraphLines = [];
    };

    for (const lineInfo of lineInfos) {
      if (lineInfo.text.trim().length === 0) {
        flushParagraph();
        continue;
      }
      if (paragraphLines.length === 0) {
        paragraphStartLine = lineInfo.lineNumber;
        paragraphStartByte = lineInfo.startByte;
      }
      paragraphEndLine = lineInfo.lineNumber;
      paragraphEndByte = lineInfo.endByte;
      paragraphLines.push(lineInfo.text);
    }
    flushParagraph();

    if (units.length === 0) {
      throw new ParserError("empty_content", "Text document contains no non-empty content");
    }

    return {
      parserId: this.id,
      parserVersion: this.version,
      units,
    };
  }
}

/**
 * Bounded, zero-execution parser for Markdown (`text/markdown`).
 * Preserves heading hierarchy (`sectionPath`) and fenced code blocks without interpreting HTML or links.
 */
export class MarkdownParser implements FormatParser {
  readonly id = "glasshouse-markdown-parser";
  readonly version = "1.0.0";
  readonly mediaType = "text/markdown" as const;

  parse(bytes: Uint8Array, context: ParseContext): ParsedDocument {
    const text = decodeSafeUtf8Text(bytes);
    const lines = splitLinesWithOffsets(text);
    const units: ParsedUnit[] = [];

    const headingStack: Array<{ readonly level: number; readonly title: string; readonly tempId: string }> = [];
    let paragraphLines: string[] = [];
    let paragraphStartLine = 0;
    let paragraphEndLine = 0;
    let paragraphStartByte = 0;
    let paragraphEndByte = 0;

    let inFence = false;
    let fenceMarker = "";
    let fenceLang = "";
    let fenceLines: string[] = [];
    let fenceStartLine = 0;
    let fenceStartByte = 0;

    const currentParentId = (): string | undefined => headingStack.at(-1)?.tempId;
    const currentSectionPath = (): readonly string[] | undefined =>
      headingStack.length === 0 ? undefined : headingStack.map((item) => item.title);

    const flushParagraph = (): void => {
      if (paragraphLines.length === 0) return;
      const joined = paragraphLines.join("\n").trim();
      if (joined.length > 0) {
        const parentTempId = currentParentId();
        const sectionPath = currentSectionPath();
        const chunks = splitTextByChars(joined, context.limits.maxUnitTextChars);
        for (const chunk of chunks) {
          assertUnitBudget(units.length + 1, context.limits.maxUnits);
          const tempId = `unit-${units.length + 1}`;
          const locator: SourceLocator = {
            assetId: context.assetId,
            version: context.version,
            mediaType: context.mediaType,
            startByte: paragraphStartByte,
            endByte: paragraphEndByte,
            startLine: paragraphStartLine,
            endLine: paragraphEndLine,
            ...(sectionPath === undefined ? {} : { sectionPath }),
          };
          units.push({
            tempId,
            kind: "passage",
            text: chunk,
            normalizedData: { text: chunk },
            sourceLocator: locator,
            ...(parentTempId === undefined ? {} : { parentTempId }),
          });
        }
      }
      paragraphLines = [];
    };

    for (const lineInfo of lines) {
      const trimmed = lineInfo.text.trim();

      if (inFence) {
        if (trimmed.startsWith(fenceMarker) && trimmed.slice(fenceMarker.length).trim().length === 0) {
          const codeText = fenceLines.join("\n");
          const boundedCode = codeText.slice(0, context.limits.maxUnitTextChars);
          if (boundedCode.length > 0) {
            assertUnitBudget(units.length + 1, context.limits.maxUnits);
            const tempId = `unit-${units.length + 1}`;
            const parentTempId = currentParentId();
            const sectionPath = currentSectionPath();
            units.push({
              tempId,
              kind: "code_block",
              text: boundedCode,
              normalizedData: {
                ...(fenceLang.length > 0 ? { language: fenceLang } : {}),
                code: boundedCode,
              },
              sourceLocator: {
                assetId: context.assetId,
                version: context.version,
                mediaType: context.mediaType,
                startByte: fenceStartByte,
                endByte: lineInfo.endByte,
                startLine: fenceStartLine,
                endLine: lineInfo.lineNumber,
                ...(sectionPath === undefined ? {} : { sectionPath }),
              },
              ...(parentTempId === undefined ? {} : { parentTempId }),
            });
          }
          inFence = false;
          fenceMarker = "";
          fenceLang = "";
          fenceLines = [];
        } else {
          fenceLines.push(lineInfo.text);
        }
        continue;
      }

      const fenceMatch = /^(`{3,}|~{3,})(.*)$/.exec(trimmed);
      if (fenceMatch) {
        flushParagraph();
        inFence = true;
        fenceMarker = (fenceMatch[1] ?? "```").slice(0, 3);
        fenceLang = (fenceMatch[2] ?? "").trim().slice(0, 32);
        fenceLines = [];
        fenceStartLine = lineInfo.lineNumber;
        fenceStartByte = lineInfo.startByte;
        continue;
      }

      const headingMatch = /^(#{1,6})\s+(.+?)\s*#*$/.exec(trimmed);
      if (headingMatch) {
        flushParagraph();
        const level = (headingMatch[1] ?? "#").length;
        const title = (headingMatch[2] ?? "").trim().slice(0, context.limits.maxUnitTextChars);
        if (title.length > 0) {
          while (headingStack.length > 0 && (headingStack.at(-1)?.level ?? 0) >= level) {
            headingStack.pop();
          }
          const parentTempId = currentParentId();
          const sectionPath = [...headingStack.map((item) => item.title), title];
          assertUnitBudget(units.length + 1, context.limits.maxUnits);
          const tempId = `unit-${units.length + 1}`;
          units.push({
            tempId,
            kind: "section",
            text: title,
            normalizedData: { headingLevel: level, title },
            sourceLocator: {
              assetId: context.assetId,
              version: context.version,
              mediaType: context.mediaType,
              startByte: lineInfo.startByte,
              endByte: lineInfo.endByte,
              startLine: lineInfo.lineNumber,
              endLine: lineInfo.lineNumber,
              sectionPath,
            },
            ...(parentTempId === undefined ? {} : { parentTempId }),
          });
          headingStack.push({ level, title, tempId });
        }
        continue;
      }

      if (trimmed.length === 0) {
        flushParagraph();
        continue;
      }

      if (paragraphLines.length === 0) {
        paragraphStartLine = lineInfo.lineNumber;
        paragraphStartByte = lineInfo.startByte;
      }
      paragraphEndLine = lineInfo.lineNumber;
      paragraphEndByte = lineInfo.endByte;
      paragraphLines.push(lineInfo.text);
    }

    if (inFence) {
      throw new ParserError("malformed_content", "Unclosed Markdown fenced code block");
    }
    flushParagraph();

    if (units.length === 0) {
      throw new ParserError("empty_content", "Markdown document contains no extractable content");
    }

    return {
      parserId: this.id,
      parserVersion: this.version,
      units,
    };
  }
}

/**
 * RFC 4180 CSV parser (`text/csv`) enforcing header uniqueness, column-count consistency,
 * and bounded row/column counts.
 */
export class CsvParser implements FormatParser {
  readonly id = "glasshouse-csv-parser";
  readonly version = "1.0.0";
  readonly mediaType = "text/csv" as const;

  parse(bytes: Uint8Array, context: ParseContext): ParsedDocument {
    const text = decodeSafeUtf8Text(bytes);
    const rows = parseCsvRows(text, context.limits.maxCsvColumns, context.limits.maxCsvRows + 1);
    if (rows.length < 2) {
      throw new ParserError("empty_content", "CSV document requires a header row and at least one data row");
    }

    const headerRow = rows[0];
    if (!headerRow || headerRow.values.length === 0) {
      throw new ParserError("malformed_content", "CSV header row is missing");
    }
    if (headerRow.values.length > context.limits.maxCsvColumns) {
      throw new ParserError("limit_exceeded", "CSV column count exceeds allowed maximum");
    }

    const headers: string[] = [];
    const seenHeaders = new Set<string>();
    for (const rawHeader of headerRow.values) {
      const normalized = rawHeader.trim();
      if (normalized.length === 0 || seenHeaders.has(normalized)) {
        throw new ParserError("malformed_content", "CSV headers must be non-empty and unique");
      }
      seenHeaders.add(normalized);
      headers.push(normalized);
    }

    const dataRows = rows.slice(1);
    if (dataRows.length > context.limits.maxCsvRows) {
      throw new ParserError("limit_exceeded", "CSV row count exceeds allowed maximum");
    }

    const units: ParsedUnit[] = [];
    for (let index = 0; index < dataRows.length; index += 1) {
      const row = dataRows[index];
      if (!row) continue;
      if (row.values.length !== headers.length) {
        throw new ParserError("malformed_content", "CSV row column count does not match header");
      }

      const fields: Record<string, string> = {};
      const lines: string[] = [];
      for (let col = 0; col < headers.length; col += 1) {
        const headerName = headers[col];
        const cellValue = row.values[col] ?? "";
        if (headerName !== undefined) {
          fields[headerName] = cellValue;
          lines.push(`${headerName}: ${cellValue}`);
        }
      }

      const joinedText = lines.join("\n").slice(0, context.limits.maxUnitTextChars);
      assertUnitBudget(units.length + 1, context.limits.maxUnits);
      units.push({
        tempId: `unit-${units.length + 1}`,
        kind: "record",
        text: joinedText,
        normalizedData: { headers, fields },
        sourceLocator: {
          assetId: context.assetId,
          version: context.version,
          mediaType: context.mediaType,
          startLine: row.startLine,
          endLine: row.endLine,
          rowIndex: index + 1,
          columnNames: headers,
        },
      });
    }

    return {
      parserId: this.id,
      parserVersion: this.version,
      units,
    };
  }
}

/**
 * Bounded JSON parser (`application/json`) enforcing nesting limits, rejecting prototype-pollution keys,
 * and building RFC 6901 JSON Pointer source locators.
 */
export class JsonParser implements FormatParser {
  readonly id = "glasshouse-json-parser";
  readonly version = "1.0.0";
  readonly mediaType = "application/json" as const;

  parse(bytes: Uint8Array, context: ParseContext): ParsedDocument {
    const text = decodeStrictUtf8(bytes, "JSON input must be valid UTF-8");
    if (text.includes("\0")) {
      throw new ParserError("malformed_content", "JSON input contains NUL byte");
    }
    assertJsonDepth(text, context.limits.maxJsonDepth);

    let parsed: unknown;
    try {
      parsed = JSON.parse(text) as unknown;
    } catch {
      throw new ParserError("malformed_content", "Malformed JSON document");
    }

    assertSafeJsonTree(parsed);

    const units: ParsedUnit[] = [];
    const visit = (value: unknown, pointer: string, parentTempId: string | undefined): void => {
      assertUnitBudget(units.length + 1, context.limits.maxUnits);
      const tempId = `unit-${units.length + 1}`;

      if (Array.isArray(value)) {
        const summaryText = `array(${value.length}) at ${pointer || "/"}`.slice(0, context.limits.maxUnitTextChars);
        units.push({
          tempId,
          kind: "record",
          text: summaryText,
          normalizedData: { jsonPointer: pointer || "/", itemCount: value.length },
          sourceLocator: {
            assetId: context.assetId,
            version: context.version,
            mediaType: context.mediaType,
            jsonPointer: pointer || "/",
          },
          ...(parentTempId === undefined ? {} : { parentTempId }),
        });
        for (let i = 0; i < value.length; i += 1) {
          visit(value[i], `${pointer}/${i}`, tempId);
        }
        return;
      }

      if (typeof value === "object" && value !== null) {
        const obj = value as Record<string, unknown>;
        const keys = Object.keys(obj);
        const references = extractJsonReferences(obj);
        const primitivePairs: string[] = [];
        const recordFields: Record<string, unknown> = {};

        for (const key of keys) {
          const propVal = obj[key];
          if (
            typeof propVal === "string" ||
            typeof propVal === "number" ||
            typeof propVal === "boolean" ||
            propVal === null
          ) {
            recordFields[key] = propVal;
            primitivePairs.push(`${key}: ${String(propVal)}`);
          }
        }

        const recordText = (
          primitivePairs.length > 0 ? primitivePairs.join("\n") : `object(${keys.join(", ")})`
        ).slice(0, context.limits.maxUnitTextChars);

        units.push({
          tempId,
          kind: "record",
          text: recordText,
          normalizedData: { jsonPointer: pointer || "/", keys, fields: recordFields },
          sourceLocator: {
            assetId: context.assetId,
            version: context.version,
            mediaType: context.mediaType,
            jsonPointer: pointer || "/",
          },
          ...(parentTempId === undefined ? {} : { parentTempId }),
          ...(references.length === 0 ? {} : { references }),
        });

        for (const key of keys) {
          visit(obj[key], `${pointer}/${escapeJsonPointerSegment(key)}`, tempId);
        }
        return;
      }

      const keyName = pointer.split("/").at(-1) ?? "root";
      const valText = `${keyName}: ${String(value)}`.slice(0, context.limits.maxUnitTextChars);
      units.push({
        tempId,
        kind: "attribute",
        text: valText,
        normalizedData: { jsonPointer: pointer || "/", key: keyName, value },
        sourceLocator: {
          assetId: context.assetId,
          version: context.version,
          mediaType: context.mediaType,
          jsonPointer: pointer || "/",
        },
        ...(parentTempId === undefined ? {} : { parentTempId }),
      });
    };

    visit(parsed, "", undefined);
    if (units.length === 0) {
      throw new ParserError("empty_content", "JSON document produced no knowledge units");
    }

    return {
      parserId: this.id,
      parserVersion: this.version,
      units,
    };
  }
}

/**
 * Bounded, non-executing PDF text extractor (`application/pdf`).
 * Rejects active PDF actions (/JavaScript, /JS, /OpenAction, /Launch, /AA, /XFA, etc.),
 * encrypted PDFs, risky decompression filters, and FlateDecode decompression bombs.
 */
export class SafePdfParser implements FormatParser {
  readonly id = "glasshouse-pdf-parser";
  readonly version = "1.0.0";
  readonly mediaType = "application/pdf" as const;

  parse(bytes: Uint8Array, context: ParseContext): ParsedDocument {
    const headerSlice = bytes.subarray(0, Math.min(bytes.byteLength, 16));
    const header = Buffer.from(headerSlice).toString("latin1");
    if (!/^%PDF-[12]\.[0-7][\r\n]/.test(header)) {
      throw new ParserError("malformed_content", "Invalid PDF header");
    }

    const trailerStart = Math.max(0, bytes.byteLength - 1024);
    const trailer = Buffer.from(bytes.subarray(trailerStart)).toString("latin1");
    if (!trailer.includes("%%EOF")) {
      throw new ParserError("malformed_content", "Invalid PDF trailer");
    }

    const rawLatin1 = Buffer.from(bytes).toString("latin1");
    if (UNSAFE_PDF_ACTION_PATTERN.test(rawLatin1)) {
      throw new ParserError("unsafe_content", "Active or executable PDF actions are not permitted");
    }
    if (PDF_ENCRYPT_PATTERN.test(rawLatin1)) {
      throw new ParserError("unsupported_feature", "Encrypted PDFs are not supported");
    }

    const streamBlocks = extractPdfStreams(rawLatin1, bytes, context.limits.maxPdfObjects);
    let remainingDecompressedBudget = context.limits.maxPdfDecompressedBytes;
    const units: ParsedUnit[] = [];
    let pageCounter = 0;

    for (const block of streamBlocks) {
      if (/\/Subtype\s*\/Image(?![A-Za-z0-9_])/.test(block.dictionary)) {
        continue;
      }

      if (PDF_UNSUPPORTED_FILTER_PATTERN.test(block.dictionary)) {
        throw new ParserError("unsupported_feature", "Unsupported PDF stream filter");
      }

      const filterList = extractPdfFilters(block.dictionary);
      if (filterList.length > 1) {
        throw new ParserError("unsupported_feature", "Chained PDF stream filters are not supported");
      }

      let streamContentLatin1: string;
      const singleFilter = filterList[0];

      if (singleFilter === "FlateDecode") {
        if (remainingDecompressedBudget <= 0) {
          throw new ParserError("limit_exceeded", "PDF decompressed byte budget exceeded");
        }
        let inflated: Buffer;
        try {
          inflated = inflateSync(block.streamBytes, {
            maxOutputLength: remainingDecompressedBudget,
          });
        } catch (error) {
          if (isNodeErrorCode(error, "ERR_BUFFER_TOO_LARGE")) {
            throw new ParserError("limit_exceeded", "PDF decompressed content exceeds safety limit");
          }
          throw new ParserError("malformed_content", "Malformed FlateDecode PDF stream");
        }
        remainingDecompressedBudget -= inflated.byteLength;
        streamContentLatin1 = inflated.toString("latin1");
        inflated.fill(0);
      } else if (singleFilter === undefined) {
        if (block.streamBytes.byteLength > remainingDecompressedBudget) {
          throw new ParserError("limit_exceeded", "PDF stream content exceeds safety limit");
        }
        remainingDecompressedBudget -= block.streamBytes.byteLength;
        streamContentLatin1 = Buffer.from(block.streamBytes).toString("latin1");
      } else {
        throw new ParserError("unsupported_feature", "Unsupported PDF stream filter");
      }

      const extracted = extractPdfTextOperators(streamContentLatin1).trim();
      if (extracted.length === 0) continue;

      pageCounter += 1;
      const chunks = splitTextByChars(extracted, context.limits.maxUnitTextChars);
      for (const chunk of chunks) {
        assertUnitBudget(units.length + 1, context.limits.maxUnits);
        units.push({
          tempId: `unit-${units.length + 1}`,
          kind: "passage",
          text: chunk,
          normalizedData: { pageNumber: pageCounter, text: chunk },
          sourceLocator: {
            assetId: context.assetId,
            version: context.version,
            mediaType: context.mediaType,
            startByte: block.startByte,
            endByte: block.endByte,
            pageNumber: pageCounter,
          },
        });
      }
    }

    if (units.length === 0) {
      throw new ParserError("empty_content", "PDF document contains no extractable text");
    }

    return {
      parserId: this.id,
      parserVersion: this.version,
      units,
    };
  }
}

/** Registry mapping allowlisted media types to bounded format parsers. */
export class ParserRegistry {
  private readonly parsers = new Map<SupportedMediaType, FormatParser>();

  register(parser: FormatParser): void {
    this.parsers.set(parser.mediaType, parser);
  }

  get(mediaType: SupportedMediaType): FormatParser | undefined {
    return this.parsers.get(mediaType);
  }

  parse(
    bytes: Uint8Array,
    input: { readonly assetId: string; readonly version: number; readonly mediaType: string },
    limits?: Partial<ParserLimits>,
  ): ParsedDocument {
    assertSafeIdentifier(input.assetId, "assetId");
    assertValidVersion(input.version);

    const normalizedMediaType = input.mediaType.trim().toLowerCase() as SupportedMediaType;
    const parser = this.parsers.get(normalizedMediaType);
    if (!parser) {
      throw new ParserError("unsupported_media_type", "No parser registered for media type");
    }

    const resolvedLimits = resolveParserLimits(limits);
    if (bytes.byteLength < 1) {
      throw new ParserError("empty_content", "Input asset payload is empty");
    }
    if (bytes.byteLength > resolvedLimits.maxInputBytes) {
      throw new ParserError("limit_exceeded", "Input asset exceeds parser size limit");
    }

    return parser.parse(bytes, {
      assetId: input.assetId,
      version: input.version,
      mediaType: normalizedMediaType,
      limits: resolvedLimits,
    });
  }
}

export function createDefaultParserRegistry(): ParserRegistry {
  const registry = new ParserRegistry();
  registry.register(new PlainTextParser());
  registry.register(new MarkdownParser());
  registry.register(new CsvParser());
  registry.register(new JsonParser());
  registry.register(new SafePdfParser());
  return registry;
}

function resolveParserLimits(overrides?: Partial<ParserLimits>): ResolvedParserLimits {
  const merged: ResolvedParserLimits = {
    maxInputBytes: overrides?.maxInputBytes ?? DEFAULT_PARSER_LIMITS.maxInputBytes,
    maxUnits: overrides?.maxUnits ?? DEFAULT_PARSER_LIMITS.maxUnits,
    maxUnitTextChars: overrides?.maxUnitTextChars ?? DEFAULT_PARSER_LIMITS.maxUnitTextChars,
    maxJsonDepth: overrides?.maxJsonDepth ?? DEFAULT_PARSER_LIMITS.maxJsonDepth,
    maxCsvColumns: overrides?.maxCsvColumns ?? DEFAULT_PARSER_LIMITS.maxCsvColumns,
    maxCsvRows: overrides?.maxCsvRows ?? DEFAULT_PARSER_LIMITS.maxCsvRows,
    maxPdfObjects: overrides?.maxPdfObjects ?? DEFAULT_PARSER_LIMITS.maxPdfObjects,
    maxPdfDecompressedBytes: overrides?.maxPdfDecompressedBytes ?? DEFAULT_PARSER_LIMITS.maxPdfDecompressedBytes,
  };
  for (const val of Object.values(merged)) {
    if (!Number.isSafeInteger(val) || val < 1) {
      throw new Error("Parser limit configuration must use positive safe integers");
    }
  }
  return merged;
}

function decodeStrictUtf8(bytes: Uint8Array, message: string): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new ParserError("malformed_content", message);
  }
}

function decodeSafeUtf8Text(bytes: Uint8Array): string {
  const text = decodeStrictUtf8(bytes, "Document must be valid UTF-8");
  for (let i = 0; i < bytes.byteLength; i += 1) {
    const byte = bytes[i];
    if (byte === undefined) break;
    if (byte === 0x7f || (byte < 0x20 && byte !== 0x09 && byte !== 0x0a && byte !== 0x0d)) {
      throw new ParserError("malformed_content", "Document contains disallowed control bytes");
    }
  }
  return text.startsWith("\uFEFF") ? text.slice(1) : text;
}

interface LineWithOffsets {
  readonly lineNumber: number;
  readonly startByte: number;
  readonly endByte: number;
  readonly text: string;
}

function splitLinesWithOffsets(text: string): LineWithOffsets[] {
  const results: LineWithOffsets[] = [];
  let lineStart = 0;
  let byteOffset = 0;
  let lineNumber = 1;

  for (let i = 0; i <= text.length; i += 1) {
    const atEnd = i === text.length;
    const ch = text[i];
    if (!atEnd && ch !== "\n") continue;

    const rawLine = text.slice(lineStart, i);
    const cleanLine = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    const lineBytes = Buffer.byteLength(rawLine, "utf8");
    const endByte = byteOffset + lineBytes;
    results.push({
      lineNumber,
      startByte: byteOffset,
      endByte,
      text: cleanLine,
    });
    byteOffset = endByte + (atEnd ? 0 : 1);
    lineStart = i + 1;
    lineNumber += 1;
  }
  return results;
}

function splitTextByChars(text: string, maxChars: number): string[] {
  if (text.length <= maxChars) return [text];
  const chunks: string[] = [];
  for (let offset = 0; offset < text.length; offset += maxChars) {
    chunks.push(text.slice(offset, offset + maxChars));
  }
  return chunks;
}

function assertUnitBudget(nextCount: number, maxUnits: number): void {
  if (nextCount > maxUnits) {
    throw new ParserError("limit_exceeded", "Extracted unit count exceeds parser limit");
  }
}

interface CsvParsedRow {
  readonly values: readonly string[];
  readonly startLine: number;
  readonly endLine: number;
}

function parseCsvRows(text: string, maxColumns: number, maxTotalRows: number): CsvParsedRow[] {
  const rows: CsvParsedRow[] = [];
  let currentRow: string[] = [];
  let field = "";
  let inQuotes = false;
  let lineNumber = 1;
  let rowStartLine = 1;

  const pushField = (): void => {
    if (currentRow.length >= maxColumns) {
      throw new ParserError("limit_exceeded", "CSV column count exceeds allowed maximum");
    }
    currentRow.push(field);
    field = "";
  };

  const pushRow = (endLine: number): void => {
    if (rows.length >= maxTotalRows) {
      throw new ParserError("limit_exceeded", "CSV row count exceeds allowed maximum");
    }
    rows.push({ values: currentRow, startLine: rowStartLine, endLine });
    currentRow = [];
  };

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === undefined) break;

    if (inQuotes) {
      if (ch === "\"") {
        if (text[i + 1] === "\"") {
          field += "\"";
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        if (ch === "\n") lineNumber += 1;
        field += ch;
      }
      continue;
    }

    if (ch === "\"") {
      if (field.length !== 0) {
        throw new ParserError("malformed_content", "Unexpected quote inside unquoted CSV field");
      }
      inQuotes = true;
    } else if (ch === ",") {
      pushField();
    } else if (ch === "\r") {
      pushField();
      pushRow(lineNumber);
      if (text[i + 1] === "\n") i += 1;
      lineNumber += 1;
      rowStartLine = lineNumber;
    } else if (ch === "\n") {
      pushField();
      pushRow(lineNumber);
      lineNumber += 1;
      rowStartLine = lineNumber;
    } else {
      field += ch;
    }
  }

  if (inQuotes) {
    throw new ParserError("malformed_content", "Unclosed quoted field in CSV document");
  }

  if (field.length > 0 || currentRow.length > 0) {
    pushField();
    pushRow(lineNumber);
  }

  return rows;
}

function assertJsonDepth(text: string, maxDepth: number): void {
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
      if (depth > maxDepth) {
        throw new ParserError("limit_exceeded", "JSON nesting depth exceeds parser limit");
      }
    } else if (ch === "}" || ch === "]") {
      depth -= 1;
      if (depth < 0) {
        throw new ParserError("malformed_content", "Malformed JSON structure");
      }
    }
  }
}

function assertSafeJsonTree(root: unknown): void {
  const stack: unknown[] = [root];
  while (stack.length > 0) {
    const current = stack.pop();
    if (Array.isArray(current)) {
      for (const item of current) {
        if (typeof item === "object" && item !== null) {
          stack.push(item);
        }
      }
      continue;
    }
    if (typeof current === "object" && current !== null) {
      for (const key of Object.getOwnPropertyNames(current)) {
        if (FORBIDDEN_JSON_KEYS.has(key)) {
          throw new ParserError("unsafe_content", "Disallowed JSON property key");
        }
        const value = (current as Record<string, unknown>)[key];
        if (typeof value === "object" && value !== null) {
          stack.push(value);
        }
      }
    }
  }
}

function extractJsonReferences(obj: Record<string, unknown>): string[] {
  const refs: string[] = [];
  for (const field of ["references", "dependsOn", "depends_on"]) {
    const raw = obj[field];
    if (typeof raw === "string" && raw.trim().length > 0) {
      refs.push(raw.trim());
    } else if (Array.isArray(raw)) {
      for (const item of raw) {
        if (typeof item === "string" && item.trim().length > 0) {
          refs.push(item.trim());
        }
      }
    }
  }
  return refs;
}

function escapeJsonPointerSegment(segment: string): string {
  return segment.replace(/~/g, "~0").replace(/\//g, "~1");
}

interface PdfStreamBlock {
  readonly dictionary: string;
  readonly streamBytes: Uint8Array;
  readonly startByte: number;
  readonly endByte: number;
}

function extractPdfStreams(rawLatin1: string, bytes: Uint8Array, maxObjects: number): PdfStreamBlock[] {
  const blocks: PdfStreamBlock[] = [];
  const streamRegex = /(?:^|[\r\n\s>\]])stream(?:\r\n|\n|\r)/g;
  let match: RegExpExecArray | null;

  while ((match = streamRegex.exec(rawLatin1)) !== null) {
    if (blocks.length >= maxObjects) {
      throw new ParserError("limit_exceeded", "PDF object stream count exceeds safety limit");
    }

    const keywordIdx = match[0].indexOf("stream");
    const streamKeywordPos = match.index + keywordIdx;
    const dataStart = match.index + match[0].length;
    const endIdx = rawLatin1.indexOf("endstream", dataStart);
    if (endIdx < 0) {
      throw new ParserError("malformed_content", "Unterminated PDF stream object");
    }

    let dataEnd = endIdx;
    if (dataEnd > dataStart && rawLatin1[dataEnd - 1] === "\n") dataEnd -= 1;
    if (dataEnd > dataStart && rawLatin1[dataEnd - 1] === "\r") dataEnd -= 1;

    const dictWindowStart = Math.max(0, streamKeywordPos - 2048);
    const dictSlice = rawLatin1.slice(dictWindowStart, streamKeywordPos);
    const dictOpen = dictSlice.lastIndexOf("<<");
    const dictClose = dictSlice.lastIndexOf(">>");
    const dictionary =
      dictOpen >= 0 && dictClose > dictOpen ? dictSlice.slice(dictOpen, dictClose + 2) : "";

    blocks.push({
      dictionary,
      streamBytes: bytes.subarray(dataStart, dataEnd),
      startByte: dataStart,
      endByte: dataEnd,
    });
    streamRegex.lastIndex = endIdx + "endstream".length;
  }

  return blocks;
}

function extractPdfFilters(dictionary: string): string[] {
  const arrayMatch = /\/Filter\s*\[([^\]]*)\]/.exec(dictionary);
  if (arrayMatch) {
    const names = [...(arrayMatch[1] ?? "").matchAll(/\/([A-Za-z0-9_]+)/g)]
      .map((m) => m[1])
      .filter((name): name is string => name !== undefined);
    return names;
  }
  const singleMatch = /\/Filter\s*\/([A-Za-z0-9_]+)/.exec(dictionary);
  if (singleMatch && singleMatch[1]) {
    return [singleMatch[1]];
  }
  return [];
}

function extractPdfTextOperators(streamLatin1: string): string {
  const fragments: string[] = [];
  const btRegex = /\bBT\b([\s\S]*?)\bET\b/g;
  let btMatch: RegExpExecArray | null;

  while ((btMatch = btRegex.exec(streamLatin1)) !== null) {
    const block = btMatch[1] ?? "";
    const parts: string[] = [];
    let i = 0;

    while (i < block.length) {
      const ch = block[i];
      if (ch === "(") {
        const parsed = readPdfLiteralString(block, i);
        i = parsed.nextIndex;
        const after = block.slice(i).trimStart();
        if (/^(?:Tj|'|")(?![A-Za-z0-9_])/.test(after) && parsed.value.length > 0) {
          parts.push(parsed.value);
        }
        continue;
      }

      if (ch === "[") {
        const closeBracket = findPdfArrayEnd(block, i);
        const arrayBody = block.slice(i + 1, closeBracket);
        const after = block.slice(closeBracket + 1).trimStart();
        if (/^TJ(?![A-Za-z0-9_])/.test(after)) {
          parts.push(extractPdfArrayStrings(arrayBody));
        }
        i = closeBracket + 1;
        continue;
      }

      if (ch === "<" && block[i + 1] !== "<") {
        const closeHex = block.indexOf(">", i + 1);
        if (closeHex > i) {
          const hexContent = block.slice(i + 1, closeHex);
          const after = block.slice(closeHex + 1).trimStart();
          if (/^Tj(?![A-Za-z0-9_])/.test(after)) {
            parts.push(decodePdfHexString(hexContent));
          }
          i = closeHex + 1;
          continue;
        }
      }

      i += 1;
    }

    const joined = parts.join(" ").replace(/\s+/g, " ").trim();
    if (joined.length > 0) {
      fragments.push(joined);
    }
  }

  return fragments.join("\n");
}

function readPdfLiteralString(source: string, openParenIndex: number): { value: string; nextIndex: number } {
  let out = "";
  let depth = 1;
  let i = openParenIndex + 1;

  while (i < source.length && depth > 0) {
    const ch = source[i];
    if (ch === undefined) break;

    if (ch === "\\") {
      const next = source[i + 1];
      if (next === undefined) break;
      if (next === "n") {
        out += "\n";
        i += 2;
      } else if (next === "r") {
        out += "\r";
        i += 2;
      } else if (next === "t") {
        out += "\t";
        i += 2;
      } else if (next === "b") {
        out += "\b";
        i += 2;
      } else if (next === "f") {
        out += "\f";
        i += 2;
      } else if (next === "(" || next === ")" || next === "\\") {
        out += next;
        i += 2;
      } else if (next === "\r" && source[i + 2] === "\n") {
        i += 3;
      } else if (next === "\n" || next === "\r") {
        i += 2;
      } else if (/[0-7]/.test(next)) {
        const octalMatch = /^[0-7]{1,3}/.exec(source.slice(i + 1));
        if (octalMatch) {
          out += String.fromCharCode(Number.parseInt(octalMatch[0], 8));
          i += 1 + octalMatch[0].length;
        } else {
          i += 2;
        }
      } else {
        out += next;
        i += 2;
      }
      continue;
    }

    if (ch === "(") {
      depth += 1;
      out += ch;
    } else if (ch === ")") {
      depth -= 1;
      if (depth > 0) out += ch;
    } else {
      out += ch;
    }
    i += 1;
  }

  return { value: out, nextIndex: i };
}

function findPdfArrayEnd(source: string, openBracketIndex: number): number {
  let i = openBracketIndex + 1;
  while (i < source.length) {
    const ch = source[i];
    if (ch === "(") {
      i = readPdfLiteralString(source, i).nextIndex;
      continue;
    }
    if (ch === "]") {
      return i;
    }
    i += 1;
  }
  return source.length;
}

function extractPdfArrayStrings(arrayBody: string): string {
  const pieces: string[] = [];
  let i = 0;
  while (i < arrayBody.length) {
    const ch = arrayBody[i];
    if (ch === "(") {
      const parsed = readPdfLiteralString(arrayBody, i);
      pieces.push(parsed.value);
      i = parsed.nextIndex;
      continue;
    }
    if (ch === "<") {
      const closeHex = arrayBody.indexOf(">", i + 1);
      if (closeHex > i) {
        pieces.push(decodePdfHexString(arrayBody.slice(i + 1, closeHex)));
        i = closeHex + 1;
        continue;
      }
    }
    i += 1;
  }
  return pieces.join("");
}

function decodePdfHexString(hex: string): string {
  const cleaned = hex.replace(/\s+/g, "");
  if (!/^[0-9A-Fa-f]*$/.test(cleaned) || cleaned.length === 0) return "";
  const padded = cleaned.length % 2 === 1 ? `${cleaned}0` : cleaned;
  return Buffer.from(padded, "hex").toString("latin1");
}

function isNodeErrorCode(error: unknown, code: string): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { readonly code?: unknown }).code === code
  );
}

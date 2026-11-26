import type { AssetClassification, SupportedMediaType } from "../vault/types.ts";

export type SensitivityLevel = AssetClassification;

export const SENSITIVITY_RANK: Readonly<Record<SensitivityLevel, number>> = {
  public: 0,
  internal: 1,
  confidential: 2,
  restricted: 3,
};

export type KnowledgeUnitKind =
  | "section"
  | "passage"
  | "code_block"
  | "record"
  | "attribute"
  | "entity"
  | "event"
  | "constraint";

export type KnowledgeRelation =
  | "contains"
  | "references"
  | "depends_on"
  | "mentions"
  | "precedes";

export type ParserErrorCode =
  | "unsupported_media_type"
  | "empty_content"
  | "malformed_content"
  | "unsafe_content"
  | "limit_exceeded"
  | "unsupported_feature";

export type ClassificationErrorCode = "invalid_rule" | "classifier_failed";

export interface SourceLocator {
  readonly assetId: string;
  readonly version: number;
  readonly mediaType: SupportedMediaType;
  readonly startByte?: number;
  readonly endByte?: number;
  readonly startLine?: number;
  readonly endLine?: number;
  readonly sectionPath?: readonly string[];
  readonly jsonPointer?: string;
  readonly rowIndex?: number;
  readonly columnNames?: readonly string[];
  readonly pageNumber?: number;
}

export interface Provenance {
  readonly parserId: string;
  readonly parserVersion: string;
  readonly extractedAt: string;
  readonly sourceChecksumSha256: string;
  readonly ruleIds?: readonly string[];
}

/** Content-free classification signal metadata. Matched source values are never stored here. */
export interface ClassificationEvidence {
  readonly ruleId: string;
  readonly category: string;
  readonly sensitivity: SensitivityLevel;
  readonly confidence: number;
  readonly matchCount: number;
}

export interface ParsedUnit {
  readonly tempId: string;
  readonly kind: KnowledgeUnitKind;
  readonly text: string;
  readonly normalizedData: Readonly<Record<string, unknown>>;
  readonly sourceLocator: SourceLocator;
  readonly parentTempId?: string;
  readonly references?: readonly string[];
}

export interface ParsedDocument {
  readonly parserId: string;
  readonly parserVersion: string;
  readonly units: readonly ParsedUnit[];
}

export interface KnowledgeUnitRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId: string;
  readonly assetId: string;
  readonly version: number;
  readonly kind: KnowledgeUnitKind;
  readonly normalizedData: Readonly<Record<string, unknown>>;
  readonly sensitivity: SensitivityLevel;
  readonly categories: readonly string[];
  readonly evidence: readonly ClassificationEvidence[];
  readonly confidence: number;
  readonly sourceLocator: SourceLocator;
  readonly provenance: Provenance;
  readonly createdAt: Date;
  readonly deletedAt?: Date;
}

export interface KnowledgeEdgeRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId: string;
  readonly assetId: string;
  readonly version: number;
  readonly sourceUnitId: string;
  readonly relation: KnowledgeRelation;
  readonly targetUnitId: string;
  readonly confidence: number;
  readonly provenance: Provenance;
  readonly createdAt: Date;
  readonly deletedAt?: Date;
}

export interface KnowledgeQueryFilter {
  readonly assetId?: string;
  readonly version?: number;
  readonly kind?: KnowledgeUnitKind;
  readonly maxSensitivity?: SensitivityLevel;
  readonly category?: string;
}

/** Content-free summary returned after asset version ingestion. */
export interface IngestionSummary {
  readonly assetId: string;
  readonly version: number;
  readonly parserId: string;
  readonly parserVersion: string;
  readonly unitCount: number;
  readonly edgeCount: number;
  readonly highestSensitivity: SensitivityLevel;
  readonly categories: readonly string[];
  readonly ingestedAt: Date;
}

export interface AssetKnowledgeResult {
  readonly units: readonly KnowledgeUnitRecord[];
  readonly edges: readonly KnowledgeEdgeRecord[];
}

export class ParserError extends Error {
  readonly code: ParserErrorCode;

  constructor(code: ParserErrorCode, message: string) {
    super(message);
    this.name = "ParserError";
    this.code = code;
  }
}

export class ClassificationError extends Error {
  readonly code: ClassificationErrorCode;

  constructor(code: ClassificationErrorCode, message: string) {
    super(message);
    this.name = "ClassificationError";
    this.code = code;
  }
}

/** Return the more sensitive of two sensitivity levels (conservative inheritance). */
export function maxSensitivity(left: SensitivityLevel, right: SensitivityLevel): SensitivityLevel {
  return SENSITIVITY_RANK[left] >= SENSITIVITY_RANK[right] ? left : right;
}

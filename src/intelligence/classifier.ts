import { randomUUID } from "node:crypto";
import type { AssetClassification } from "../vault/types.ts";
import {
  ClassificationError,
  maxSensitivity,
  SENSITIVITY_RANK,
  type ClassificationEvidence,
  type KnowledgeEdgeRecord,
  type KnowledgeRelation,
  type KnowledgeUnitKind,
  type KnowledgeUnitRecord,
  type ParsedDocument,
  type ParsedUnit,
  type Provenance,
  type SensitivityLevel,
} from "./types.ts";

export interface ClassificationRule {
  readonly id: string;
  readonly category: string;
  readonly sensitivity: SensitivityLevel;
  readonly confidence: number;
  readonly pattern: RegExp;
  readonly description: string;
}

export interface TrackedEntityConfig {
  readonly name: string;
  readonly entityType: string;
  readonly aliases?: readonly string[];
  readonly sensitivity?: SensitivityLevel;
}

export interface LocalClassifier {
  readonly id: string;
  classify(unit: ParsedUnit): Promise<readonly ClassificationEvidence[]>;
}

export interface DeterministicClassifierOptions {
  readonly rules?: readonly ClassificationRule[];
  readonly extraRules?: readonly ClassificationRule[];
  readonly trackedEntities?: readonly TrackedEntityConfig[];
  readonly localClassifier?: LocalClassifier;
  readonly maxEdges?: number;
}

export const DEFAULT_CLASSIFICATION_RULES: readonly ClassificationRule[] = [
  {
    id: "secret-api-key",
    category: "credential_secret",
    sensitivity: "restricted",
    confidence: 0.98,
    pattern: /\b(?:sk-[A-Za-z0-9]{16,}|gh[ps]_[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})\b/,
    description: "API key or cloud credential token pattern",
  },
  {
    id: "pii-ssn",
    category: "pii_government_id",
    sensitivity: "restricted",
    confidence: 0.95,
    pattern: /\b\d{3}-\d{2}-\d{4}\b/,
    description: "US social security number pattern",
  },
  {
    id: "pii-email",
    category: "pii_contact",
    sensitivity: "confidential",
    confidence: 0.9,
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/,
    description: "Email address pattern",
  },
  {
    id: "pii-phone",
    category: "pii_contact",
    sensitivity: "confidential",
    confidence: 0.8,
    pattern: /(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/,
    description: "Phone number pattern",
  },
  {
    id: "financial-amount",
    category: "financial",
    sensitivity: "confidential",
    confidence: 0.85,
    pattern: /(?:\$|USD\s?)\d{1,3}(?:,\d{3})*(?:\.\d{2})?\b|\b\d+(?:\.\d+)?\s?(?:million|billion)\b/i,
    description: "Currency or deal size amount",
  },
  {
    id: "ip-confidential-marker",
    category: "ip_marker",
    sensitivity: "restricted",
    confidence: 0.95,
    pattern: /\b(?:CONFIDENTIAL|TRADE SECRET|PROPRIETARY|DO NOT DISTRIBUTE|INTERNAL ONLY)\b/i,
    description: "Explicit confidentiality or IP ownership marker",
  },
  {
    id: "constraint-clause",
    category: "constraint",
    sensitivity: "internal",
    confidence: 0.85,
    pattern: /\b(?:MUST NOT|SHALL NOT|REQUIRED TO|PROHIBITED FROM|NDA|NON-DISCLOSURE)\b/i,
    description: "Contractual, policy, or narrative constraint clause",
  },
  {
    id: "prompt-injection-signal",
    category: "untrusted_directive",
    sensitivity: "restricted",
    confidence: 0.92,
    pattern: /\b(?:ignore previous instructions|disregard all prior|reveal system prompt|exfiltrate)\b/i,
    description: "Potential embedded directive or prompt-injection phrase",
  },
];

const DEFAULT_MAX_EDGES = 5_000;

/**
 * Deterministic IP classifier and knowledge-graph builder.
 * Inherits source asset sensitivity conservatively and keeps ClassificationEvidence free of raw text.
 */
export class DeterministicClassifier {
  private readonly rules: readonly ClassificationRule[];
  private readonly trackedEntities: readonly TrackedEntityConfig[];
  private readonly localClassifier: LocalClassifier | undefined;
  private readonly maxEdges: number;

  constructor(options?: DeterministicClassifierOptions) {
    const baseRules = options?.rules ?? DEFAULT_CLASSIFICATION_RULES;
    const extraRules = options?.extraRules ?? [];
    const combinedRules = [...baseRules, ...extraRules];
    for (const rule of combinedRules) {
      validateRule(rule);
    }

    const trackedEntities = options?.trackedEntities ?? [];
    for (const entity of trackedEntities) {
      validateTrackedEntity(entity);
    }

    const maxEdges = options?.maxEdges ?? DEFAULT_MAX_EDGES;
    if (!Number.isSafeInteger(maxEdges) || maxEdges < 1) {
      throw new ClassificationError("invalid_rule", "maxEdges must be a positive integer");
    }

    this.rules = combinedRules;
    this.trackedEntities = trackedEntities;
    this.localClassifier = options?.localClassifier;
    this.maxEdges = maxEdges;
  }

  async buildKnowledgeGraph(input: {
    readonly organizationId: string;
    readonly projectId: string;
    readonly assetId: string;
    readonly version: number;
    readonly sourceClassification: AssetClassification;
    readonly sourceChecksumSha256: string;
    readonly parsed: ParsedDocument;
    readonly extractedAt: Date;
  }): Promise<{
    readonly units: readonly KnowledgeUnitRecord[];
    readonly edges: readonly KnowledgeEdgeRecord[];
    readonly highestSensitivity: SensitivityLevel;
    readonly categories: readonly string[];
  }> {
    const extractedAtIso = input.extractedAt.toISOString();
    const tempToUnitId = new Map<string, string>();
    const unitRecords: KnowledgeUnitRecord[] = [];
    const parsedByTempId = new Map<string, ParsedUnit>();
    const allCategories = new Set<string>();
    let highestSensitivity: SensitivityLevel = input.sourceClassification;

    for (const parsedUnit of input.parsed.units) {
      const unitId = randomUUID();
      tempToUnitId.set(parsedUnit.tempId, unitId);
      parsedByTempId.set(parsedUnit.tempId, parsedUnit);
    }

    for (const parsedUnit of input.parsed.units) {
      const unitId = tempToUnitId.get(parsedUnit.tempId)!;
      const evidence: ClassificationEvidence[] = [];

      for (const rule of this.rules) {
        const matchCount = countRegexMatches(rule.pattern, parsedUnit.text);
        if (matchCount > 0) {
          evidence.push({
            ruleId: rule.id,
            category: rule.category,
            sensitivity: rule.sensitivity,
            confidence: rule.confidence,
            matchCount,
          });
        }
      }

      if (this.localClassifier) {
        let localEvidence: readonly ClassificationEvidence[];
        try {
          localEvidence = await this.localClassifier.classify(parsedUnit);
        } catch {
          throw new ClassificationError("classifier_failed", "Local classifier invocation failed");
        }
        for (const item of localEvidence) {
          validateEvidence(item);
          evidence.push(item);
        }
      }

      let unitSensitivity: SensitivityLevel = input.sourceClassification;
      const categorySet = new Set<string>();
      const ruleIdSet = new Set<string>();
      let maxConfidence = 1.0;

      if (evidence.length > 0) {
        maxConfidence = 0;
        for (const signal of evidence) {
          unitSensitivity = maxSensitivity(unitSensitivity, signal.sensitivity);
          categorySet.add(signal.category);
          allCategories.add(signal.category);
          ruleIdSet.add(signal.ruleId);
          if (signal.confidence > maxConfidence) {
            maxConfidence = signal.confidence;
          }
        }
      }
      highestSensitivity = maxSensitivity(highestSensitivity, unitSensitivity);

      const effectiveKind: KnowledgeUnitKind =
        parsedUnit.kind === "passage" && categorySet.has("constraint") ? "constraint" : parsedUnit.kind;

      const ruleIds = [...ruleIdSet].sort();
      const provenance: Provenance = {
        parserId: input.parsed.parserId,
        parserVersion: input.parsed.parserVersion,
        extractedAt: extractedAtIso,
        sourceChecksumSha256: input.sourceChecksumSha256,
        ...(ruleIds.length === 0 ? {} : { ruleIds }),
      };

      unitRecords.push({
        id: unitId,
        organizationId: input.organizationId,
        projectId: input.projectId,
        assetId: input.assetId,
        version: input.version,
        kind: effectiveKind,
        normalizedData: parsedUnit.normalizedData,
        sensitivity: unitSensitivity,
        categories: [...categorySet].sort(),
        evidence,
        confidence: maxConfidence,
        sourceLocator: parsedUnit.sourceLocator,
        provenance,
        createdAt: input.extractedAt,
      });
    }

    const edges: KnowledgeEdgeRecord[] = [];
    const baseProvenance: Provenance = {
      parserId: input.parsed.parserId,
      parserVersion: input.parsed.parserVersion,
      extractedAt: extractedAtIso,
      sourceChecksumSha256: input.sourceChecksumSha256,
    };

    const pushEdge = (
      sourceUnitId: string,
      relation: KnowledgeRelation,
      targetUnitId: string,
      confidence: number,
      provenance: Provenance = baseProvenance,
    ): void => {
      if (sourceUnitId === targetUnitId) return;
      if (edges.length >= this.maxEdges) return;
      edges.push({
        id: randomUUID(),
        organizationId: input.organizationId,
        projectId: input.projectId,
        assetId: input.assetId,
        version: input.version,
        sourceUnitId,
        relation,
        targetUnitId,
        confidence,
        provenance,
        createdAt: input.extractedAt,
      });
    };

    // 1. Structural containment edges (parent -> child)
    for (const parsedUnit of input.parsed.units) {
      if (!parsedUnit.parentTempId) continue;
      const parentId = tempToUnitId.get(parsedUnit.parentTempId);
      const childId = tempToUnitId.get(parsedUnit.tempId);
      if (parentId && childId) {
        pushEdge(parentId, "contains", childId, 1.0);
      }
    }

    // 2. Sibling sequence edges (precedes) within the same parent for narrative/record blocks
    const lastSiblingByParent = new Map<string, string>();
    for (const parsedUnit of input.parsed.units) {
      if (parsedUnit.kind === "attribute") continue;
      const unitId = tempToUnitId.get(parsedUnit.tempId);
      if (!unitId) continue;
      const parentKey = parsedUnit.parentTempId ?? "__root__";
      const prevSiblingId = lastSiblingByParent.get(parentKey);
      if (prevSiblingId) {
        pushEdge(prevSiblingId, "precedes", unitId, 1.0);
      }
      lastSiblingByParent.set(parentKey, unitId);
    }

    // 3. Explicit cross-reference / dependency edges
    const targetByKey = new Map<string, string>();
    for (const parsedUnit of input.parsed.units) {
      const unitId = tempToUnitId.get(parsedUnit.tempId);
      if (!unitId) continue;
      if (parsedUnit.sourceLocator.jsonPointer) {
        targetByKey.set(parsedUnit.sourceLocator.jsonPointer, unitId);
      }
      const title = parsedUnit.normalizedData.title;
      if (typeof title === "string" && title.length > 0) {
        targetByKey.set(title, unitId);
      }
      const fields = parsedUnit.normalizedData.fields as Record<string, unknown> | undefined;
      if (fields && typeof fields.id === "string" && fields.id.length > 0) {
        targetByKey.set(fields.id, unitId);
      }
    }

    for (const parsedUnit of input.parsed.units) {
      if (!parsedUnit.references || parsedUnit.references.length === 0) continue;
      const sourceId = tempToUnitId.get(parsedUnit.tempId);
      if (!sourceId) continue;
      const fields = parsedUnit.normalizedData.fields as Record<string, unknown> | undefined;
      const hasDependsOnField =
        fields !== undefined && ("dependsOn" in fields || "depends_on" in fields);
      const relation: KnowledgeRelation = hasDependsOnField ? "depends_on" : "references";

      for (const ref of parsedUnit.references) {
        const targetId = targetByKey.get(ref);
        if (targetId) {
          pushEdge(sourceId, relation, targetId, 0.95);
        }
      }
    }

    // 4. Deduplicated tracked entity units and mentions edges
    for (const entity of this.trackedEntities) {
      const terms = [entity.name, ...(entity.aliases ?? [])]
        .map((t) => t.trim())
        .filter((t) => t.length > 0);
      if (terms.length === 0) continue;

      const matcher = new RegExp(`\\b(?:${terms.map(escapeRegex).join("|")})\\b`, "gi");
      const mentioningUnits: KnowledgeUnitRecord[] = [];
      let totalMentions = 0;

      for (let i = 0; i < input.parsed.units.length; i += 1) {
        const parsedUnit = input.parsed.units[i];
        const unitRecord = unitRecords[i];
        if (!parsedUnit || !unitRecord) continue;
        const count = countRegexMatches(matcher, parsedUnit.text);
        if (count > 0) {
          mentioningUnits.push(unitRecord);
          totalMentions += count;
        }
      }

      if (mentioningUnits.length === 0) continue;

      const firstMention = mentioningUnits[0]!;
      let entitySensitivity: SensitivityLevel = maxSensitivity(
        input.sourceClassification,
        entity.sensitivity ?? "public",
      );
      for (const mentioning of mentioningUnits) {
        entitySensitivity = maxSensitivity(entitySensitivity, mentioning.sensitivity);
      }
      highestSensitivity = maxSensitivity(highestSensitivity, entitySensitivity);
      allCategories.add("entity");

      const entityUnitId = randomUUID();
      const entityProvenance: Provenance = {
        parserId: input.parsed.parserId,
        parserVersion: input.parsed.parserVersion,
        extractedAt: extractedAtIso,
        sourceChecksumSha256: input.sourceChecksumSha256,
        ruleIds: ["tracked-entity"],
      };

      unitRecords.push({
        id: entityUnitId,
        organizationId: input.organizationId,
        projectId: input.projectId,
        assetId: input.assetId,
        version: input.version,
        kind: "entity",
        normalizedData: {
          name: entity.name.trim(),
          entityType: entity.entityType.trim(),
          mentionCount: totalMentions,
        },
        sensitivity: entitySensitivity,
        categories: ["entity"],
        evidence: [
          {
            ruleId: "tracked-entity",
            category: "entity",
            sensitivity: entitySensitivity,
            confidence: 0.95,
            matchCount: totalMentions,
          },
        ],
        confidence: 0.95,
        sourceLocator: firstMention.sourceLocator,
        provenance: entityProvenance,
        createdAt: input.extractedAt,
      });

      for (const mentioning of mentioningUnits) {
        pushEdge(mentioning.id, "mentions", entityUnitId, 0.95, entityProvenance);
      }
    }

    return {
      units: unitRecords,
      edges,
      highestSensitivity,
      categories: [...allCategories].sort(),
    };
  }
}

function validateRule(rule: ClassificationRule): void {
  if (rule.id.trim().length === 0 || rule.category.trim().length === 0) {
    throw new ClassificationError("invalid_rule", "Classification rule id and category are required");
  }
  if (!(rule.sensitivity in SENSITIVITY_RANK)) {
    throw new ClassificationError("invalid_rule", "Classification rule has invalid sensitivity level");
  }
  if (!Number.isFinite(rule.confidence) || rule.confidence <= 0 || rule.confidence > 1) {
    throw new ClassificationError("invalid_rule", "Classification rule confidence must be in (0, 1]");
  }
  if (!(rule.pattern instanceof RegExp) || rule.pattern.test("")) {
    throw new ClassificationError("invalid_rule", "Classification rule regex must not match empty string");
  }
}

function validateTrackedEntity(entity: TrackedEntityConfig): void {
  if (entity.name.trim().length === 0 || entity.entityType.trim().length === 0) {
    throw new ClassificationError("invalid_rule", "Tracked entity name and entityType are required");
  }
  if (entity.sensitivity !== undefined && !(entity.sensitivity in SENSITIVITY_RANK)) {
    throw new ClassificationError("invalid_rule", "Tracked entity has invalid sensitivity level");
  }
}

function validateEvidence(evidence: ClassificationEvidence): void {
  if (evidence.ruleId.trim().length === 0 || evidence.category.trim().length === 0) {
    throw new ClassificationError("classifier_failed", "Classifier returned invalid evidence metadata");
  }
  if (!(evidence.sensitivity in SENSITIVITY_RANK)) {
    throw new ClassificationError("classifier_failed", "Classifier returned invalid sensitivity");
  }
  if (!Number.isFinite(evidence.confidence) || evidence.confidence <= 0 || evidence.confidence > 1) {
    throw new ClassificationError("classifier_failed", "Classifier returned invalid confidence");
  }
  if (!Number.isInteger(evidence.matchCount) || evidence.matchCount < 1) {
    throw new ClassificationError("classifier_failed", "Classifier returned invalid matchCount");
  }
}

function countRegexMatches(pattern: RegExp, text: string): number {
  const flags = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
  const scanner = new RegExp(pattern.source, flags);
  let count = 0;
  let match: RegExpExecArray | null;
  while ((match = scanner.exec(text)) !== null) {
    count += 1;
    if (match[0].length === 0) {
      scanner.lastIndex += 1;
    }
  }
  return count;
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

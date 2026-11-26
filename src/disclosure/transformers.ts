import type { KnowledgeEdgeRecord, KnowledgeUnitRecord } from "../intelligence/types.ts";
import { isDisclosureAllowed } from "../security/policy.ts";
import type { DisclosureLevel, EffectivePolicy } from "../security/types.ts";
import {
  DisclosureError,
  type PseudonymEntry,
  type TaskOperation,
  type TransformationType,
} from "./types.ts";

export interface TransformationContext {
  readonly operation: TaskOperation;
  readonly instruction: string;
  readonly units: readonly KnowledgeUnitRecord[];
  readonly edges: readonly KnowledgeEdgeRecord[];
}

export interface TransformationOutput {
  readonly payload: string;
  readonly transformationTypes: readonly TransformationType[];
  readonly mappings: readonly PseudonymEntry[];
  readonly protectedLiterals: readonly string[];
}

export interface DisclosureTransformer {
  readonly disclosureLevel: DisclosureLevel;
  transform(context: TransformationContext): TransformationOutput;
}

export interface OutboundValidationInput {
  readonly payload: string;
  readonly plannedDisclosure: DisclosureLevel;
  readonly effectivePolicy: EffectivePolicy;
  readonly protectedLiterals: readonly string[];
  readonly maxPayloadChars?: number;
}

export interface OutboundValidationResult {
  readonly passed: boolean;
  readonly codes: readonly string[];
}

const DEFAULT_MAX_PAYLOAD_CHARS = 120_000;
const RAW_SECRET_PATTERN =
  /\b(?:sk-[A-Za-z0-9]{16,}|gh[ps]_[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})\b/g;
const RAW_PEM_PATTERN = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g;
const RAW_SSN_PATTERN = /\b\d{3}-\d{2}-\d{4}\b/g;
const EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const PHONE_PATTERN = /(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/g;
const AMOUNT_PATTERN =
  /(?:\$|USD\s?)\d{1,3}(?:,\d{3})*(?:\.\d{2})?\b|\b\d+(?:\.\d+)?\s?(?:million|billion)\b/gi;

/** Structural skeleton only: counts, kinds, locators, and graph shape with zero raw text or entity names. */
export class StructuralTransformer implements DisclosureTransformer {
  readonly disclosureLevel = "structural" as const;

  transform(context: TransformationContext): TransformationOutput {
    const protectedLiterals = collectProtectedLiterals(context.units);
    const sensitivityCounts: Record<string, number> = {};
    const kindCounts: Record<string, number> = {};
    const relationCounts: Record<string, number> = {};

    for (const unit of context.units) {
      sensitivityCounts[unit.sensitivity] = (sensitivityCounts[unit.sensitivity] ?? 0) + 1;
      kindCounts[unit.kind] = (kindCounts[unit.kind] ?? 0) + 1;
    }
    for (const edge of context.edges) {
      relationCounts[edge.relation] = (relationCounts[edge.relation] ?? 0) + 1;
    }

    const structure = {
      operation: context.operation,
      instruction: context.instruction.trim(),
      unitCount: context.units.length,
      edgeCount: context.edges.length,
      kindCounts,
      sensitivityCounts,
      relationCounts,
      locators: context.units.map((unit, index) => ({
        index,
        kind: unit.kind,
        sensitivity: unit.sensitivity,
        mediaType: unit.sourceLocator.mediaType,
        ...(unit.sourceLocator.sectionPath === undefined
          ? {}
          : { sectionDepth: unit.sourceLocator.sectionPath.length }),
        ...(unit.sourceLocator.jsonPointer === undefined
          ? {}
          : { jsonPointer: unit.sourceLocator.jsonPointer }),
        ...(unit.sourceLocator.rowIndex === undefined
          ? {}
          : { rowIndex: unit.sourceLocator.rowIndex }),
        ...(unit.sourceLocator.pageNumber === undefined
          ? {}
          : { pageNumber: unit.sourceLocator.pageNumber }),
      })),
    };

    return {
      payload: JSON.stringify(structure, null, 2),
      transformationTypes: ["structural_skeleton"],
      mappings: [],
      protectedLiterals,
    };
  }
}

/** Abstracted metadata summaries without verbatim text, entity names, or secret values. */
export class AbstractedTransformer implements DisclosureTransformer {
  readonly disclosureLevel = "abstracted" as const;

  transform(context: TransformationContext): TransformationOutput {
    const protectedLiterals = collectProtectedLiterals(context.units);
    const lines: string[] = [
      `Operation: ${context.operation}`,
      `Task: ${context.instruction.trim()}`,
      `Authorized units: ${context.units.length}, Graph edges: ${context.edges.length}`,
    ];

    for (let i = 0; i < context.units.length; i += 1) {
      const unit = context.units[i];
      if (!unit) continue;
      const textLen = extractUnitText(unit).length;
      const sizeBucket =
        textLen < 100 ? "<100" : textLen < 500 ? "100-500" : textLen < 2000 ? "500-2000" : ">2000";
      const cats = unit.categories.length > 0 ? unit.categories.join(",") : "none";
      const locatorLabel = formatLocator(unit);
      lines.push(
        `- [Unit ${i + 1}] kind=${unit.kind} sensitivity=${unit.sensitivity} categories=${cats} chars=${sizeBucket} locator=${locatorLabel}`,
      );
    }

    return {
      payload: lines.join("\n"),
      transformationTypes: ["abstracted_summary"],
      mappings: [],
      protectedLiterals,
    };
  }
}

/**
 * Deterministic heuristic pseudonymizer replacing tracked entities, emails, phones, and amounts
 * with task-scoped placeholders while redacting raw credentials, SSNs, and untrusted directives.
 */
export class PseudonymizedTransformer implements DisclosureTransformer {
  readonly disclosureLevel = "pseudonymized" as const;

  transform(context: TransformationContext): TransformationOutput {
    const mappings: PseudonymEntry[] = [];
    const protectedLiterals = new Set<string>(collectProtectedLiterals(context.units));
    const placeholderByKey = new Map<string, string>();
    const categoryCounters = new Map<string, number>();

    const assignPlaceholder = (category: string, prefix: string, originalValue: string): string => {
      const lookupKey = `${category}:${originalValue.toLowerCase()}`;
      const existing = placeholderByKey.get(lookupKey);
      if (existing) return existing;
      const nextNum = (categoryCounters.get(category) ?? 0) + 1;
      categoryCounters.set(category, nextNum);
      const placeholder = `[${prefix}_${nextNum}]`;
      placeholderByKey.set(lookupKey, placeholder);
      mappings.push({ placeholder, originalValue, category });
      protectedLiterals.add(originalValue);
      return placeholder;
    };

    // Pre-register tracked entity names (longest first for clean substring replacement)
    const entityNames: string[] = [];
    for (const unit of context.units) {
      if (unit.kind === "entity" && typeof unit.normalizedData.name === "string") {
        const name = unit.normalizedData.name.trim();
        if (name.length > 0) {
          entityNames.push(name);
          assignPlaceholder("entity", "ENTITY", name);
        }
      }
    }
    entityNames.sort((a, b) => b.length - a.length);

    const lines: string[] = [
      `Operation: ${context.operation}`,
      `Task: ${context.instruction.trim()}`,
    ];

    for (let i = 0; i < context.units.length; i += 1) {
      const unit = context.units[i];
      if (!unit) continue;

      if (unit.categories.includes("untrusted_directive")) {
        lines.push(`[Unit ${i + 1} ${unit.kind}] [WITHHELD_UNTRUSTED_DIRECTIVE]`);
        continue;
      }

      if (unit.kind === "entity" && typeof unit.normalizedData.name === "string") {
        const placeholder = assignPlaceholder("entity", "ENTITY", unit.normalizedData.name.trim());
        const entityType =
          typeof unit.normalizedData.entityType === "string"
            ? unit.normalizedData.entityType
            : "entity";
        lines.push(`[Unit ${i + 1} entity] ${placeholder} (type=${entityType})`);
        continue;
      }

      let sanitized = redactHighRiskPatterns(extractUnitText(unit), protectedLiterals);

      for (const name of entityNames) {
        const placeholder = assignPlaceholder("entity", "ENTITY", name);
        const matcher = new RegExp(`\\b${escapeRegex(name)}\\b`, "gi");
        sanitized = sanitized.replace(matcher, placeholder);
      }

      sanitized = sanitized.replace(EMAIL_PATTERN, (match) =>
        assignPlaceholder("email", "EMAIL", match),
      );
      sanitized = sanitized.replace(PHONE_PATTERN, (match) =>
        assignPlaceholder("phone", "PHONE", match),
      );
      sanitized = sanitized.replace(AMOUNT_PATTERN, (match) =>
        assignPlaceholder("amount", "AMOUNT", match),
      );

      lines.push(`[Unit ${i + 1} ${unit.kind}] ${sanitized}`);
    }

    return {
      payload: lines.join("\n"),
      transformationTypes: ["pseudonymization"],
      mappings,
      protectedLiterals: [...protectedLiterals],
    };
  }
}

/** Selective transformer retaining authorized prose while redacting raw credentials, SSNs, and directives. */
export class SelectiveTransformer implements DisclosureTransformer {
  readonly disclosureLevel = "selective" as const;

  transform(context: TransformationContext): TransformationOutput {
    const protectedLiterals = new Set<string>();
    const lines: string[] = [
      `Operation: ${context.operation}`,
      `Task: ${context.instruction.trim()}`,
    ];

    for (let i = 0; i < context.units.length; i += 1) {
      const unit = context.units[i];
      if (!unit) continue;
      if (unit.categories.includes("untrusted_directive")) {
        lines.push(`[Unit ${i + 1} ${unit.kind}] [WITHHELD_UNTRUSTED_DIRECTIVE]`);
        continue;
      }
      const redacted = redactHighRiskPatterns(extractUnitText(unit), protectedLiterals);
      lines.push(`[Unit ${i + 1} ${unit.kind}] ${redacted}`);
    }

    return {
      payload: lines.join("\n"),
      transformationTypes: ["selective_redaction"],
      mappings: [],
      protectedLiterals: [...protectedLiterals],
    };
  }
}

/** Original-content transformer used only when policy and explicit human approval permit original disclosure. */
export class OriginalTransformer implements DisclosureTransformer {
  readonly disclosureLevel = "original" as const;

  transform(context: TransformationContext): TransformationOutput {
    const lines: string[] = [
      `Operation: ${context.operation}`,
      `Task: ${context.instruction.trim()}`,
    ];
    for (let i = 0; i < context.units.length; i += 1) {
      const unit = context.units[i];
      if (!unit) continue;
      lines.push(`[Unit ${i + 1} ${unit.kind}] ${extractUnitText(unit)}`);
    }
    return {
      payload: lines.join("\n"),
      transformationTypes: ["original_passthrough"],
      mappings: [],
      protectedLiterals: [],
    };
  }
}

/** Registry mapping each DisclosureLevel to its heuristic transformer. */
export class TransformerRegistry {
  private readonly transformers = new Map<DisclosureLevel, DisclosureTransformer>();

  register(transformer: DisclosureTransformer): void {
    this.transformers.set(transformer.disclosureLevel, transformer);
  }

  transform(level: DisclosureLevel, context: TransformationContext): TransformationOutput {
    const transformer = this.transformers.get(level);
    if (!transformer) {
      throw new DisclosureError("invalid_input", "No transformer registered for disclosure level");
    }
    return transformer.transform(context);
  }
}

export function createDefaultTransformerRegistry(): TransformerRegistry {
  const registry = new TransformerRegistry();
  registry.register(new StructuralTransformer());
  registry.register(new AbstractedTransformer());
  registry.register(new PseudonymizedTransformer());
  registry.register(new SelectiveTransformer());
  registry.register(new OriginalTransformer());
  return registry;
}

/** Deterministic outbound validation executed before routing any transformed payload to a provider. */
export function validateOutboundPayload(input: OutboundValidationInput): OutboundValidationResult {
  const codes: string[] = [];
  const maxChars = input.maxPayloadChars ?? DEFAULT_MAX_PAYLOAD_CHARS;

  if (input.payload.trim().length === 0) {
    codes.push("empty_payload");
  }
  if (input.payload.length > maxChars) {
    codes.push("payload_too_large");
  }
  if (!isDisclosureAllowed(input.plannedDisclosure, input.effectivePolicy)) {
    codes.push("disclosure_ceiling_exceeded");
  }
  if (input.effectivePolicy.allowedProviders.length === 0) {
    codes.push("no_allowed_provider");
  }

  for (const literal of input.protectedLiterals) {
    if (literal.length >= 3 && input.payload.includes(literal)) {
      codes.push("protected_literal_leak");
      break;
    }
  }

  if (input.plannedDisclosure !== "original") {
    if (
      hasMatch(RAW_SECRET_PATTERN, input.payload) ||
      hasMatch(RAW_PEM_PATTERN, input.payload) ||
      hasMatch(RAW_SSN_PATTERN, input.payload)
    ) {
      codes.push("raw_sensitive_pattern");
    }
  }

  return {
    passed: codes.length === 0,
    codes,
  };
}

function collectProtectedLiterals(units: readonly KnowledgeUnitRecord[]): string[] {
  const literals = new Set<string>();
  for (const unit of units) {
    if (unit.kind === "entity" && typeof unit.normalizedData.name === "string") {
      const name = unit.normalizedData.name.trim();
      if (name.length >= 3) literals.add(name);
    }
    const text = extractUnitText(unit);
    collectMatches(RAW_SECRET_PATTERN, text, literals);
    collectMatches(RAW_PEM_PATTERN, text, literals);
    collectMatches(RAW_SSN_PATTERN, text, literals);
    collectMatches(EMAIL_PATTERN, text, literals);
  }
  return [...literals];
}

function redactHighRiskPatterns(text: string, protectedLiterals: Set<string>): string {
  let out = text.replace(RAW_SECRET_PATTERN, (match) => {
    protectedLiterals.add(match);
    return "[REDACTED_SECRET]";
  });
  out = out.replace(RAW_PEM_PATTERN, (match) => {
    protectedLiterals.add(match);
    return "[REDACTED_KEY_MATERIAL]";
  });
  out = out.replace(RAW_SSN_PATTERN, (match) => {
    protectedLiterals.add(match);
    return "[REDACTED_GOV_ID]";
  });
  return out;
}

function extractUnitText(unit: KnowledgeUnitRecord): string {
  const data = unit.normalizedData;
  if (typeof data.text === "string") return data.text;
  if (typeof data.code === "string") return data.code;
  if (typeof data.title === "string") return data.title;
  if (typeof data.name === "string") return data.name;
  return JSON.stringify(data);
}

function formatLocator(unit: KnowledgeUnitRecord): string {
  const loc = unit.sourceLocator;
  if (loc.sectionPath && loc.sectionPath.length > 0) return loc.sectionPath.join("/");
  if (loc.jsonPointer !== undefined) return loc.jsonPointer;
  if (loc.rowIndex !== undefined) return `row:${loc.rowIndex}`;
  if (loc.pageNumber !== undefined) return `page:${loc.pageNumber}`;
  if (loc.startLine !== undefined) return `line:${loc.startLine}`;
  return loc.mediaType;
}

function collectMatches(pattern: RegExp, text: string, target: Set<string>): void {
  const scanner = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`);
  let match: RegExpExecArray | null;
  while ((match = scanner.exec(text)) !== null) {
    if (match[0].length >= 3) {
      target.add(match[0]);
    }
    if (match[0].length === 0) scanner.lastIndex += 1;
  }
}

function hasMatch(pattern: RegExp, text: string): boolean {
  const scanner = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`);
  return scanner.test(text);
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

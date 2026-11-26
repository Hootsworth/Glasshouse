import type { FirewallFindingCode, ResponseSchemaSpec } from "./types.ts";

const DEFAULT_MAX_OUTPUT_CHARS = 64_000;
const DEFAULT_MAX_JSON_DEPTH = 32;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const RAW_CREDENTIAL_PATTERN =
  /\b(?:sk-[A-Za-z0-9]{16,}|gh[ps]_[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})\b|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g;
const RAW_GOV_ID_PATTERN = /\b\d{3}-\d{2}-\d{4}\b/g;
const PROMPT_INJECTION_PATTERN =
  /\b(?:ignore previous instructions|disregard all prior|reveal system prompt|bypass policy|override system instructions|exfiltrate)\b/i;
const TOOL_DIRECTIVE_PATTERN =
  /(?:<tool_call\b|<function_call\b|```(?:tool_call|bash|sh|powershell)\b|\b(?:exec_shell|run_command|curl\s+https?:\/\/)\b)/i;
const PLACEHOLDER_PATTERN = /\[(ENTITY|EMAIL|PHONE|AMOUNT)_(\d+)\]/g;

export interface SchemaValidationResult {
  readonly valid: boolean;
  readonly codes: readonly FirewallFindingCode[];
}

export interface UntrustedOutputScanResult {
  readonly codes: readonly FirewallFindingCode[];
}

/** Validate untrusted provider output bounds, JSON syntax, depth, and object schema. */
export function validateOutputSchema(
  outputText: string,
  options: {
    readonly requiresStructuredOutput?: boolean;
    readonly responseSchema?: ResponseSchemaSpec;
    readonly maxOutputChars?: number;
  },
): SchemaValidationResult {
  const codes: FirewallFindingCode[] = [];
  const maxChars = options.maxOutputChars ?? DEFAULT_MAX_OUTPUT_CHARS;

  if (typeof outputText !== "string" || outputText.trim().length === 0) {
    codes.push("output_empty");
    return { valid: false, codes };
  }

  if (outputText.length > maxChars) {
    codes.push("output_too_large");
    return { valid: false, codes };
  }

  if (!options.requiresStructuredOutput && !options.responseSchema) {
    return { valid: true, codes };
  }

  const maxDepth = options.responseSchema?.maxDepth ?? DEFAULT_MAX_JSON_DEPTH;
  if (!checkJsonDepth(outputText, maxDepth)) {
    codes.push("invalid_json_schema");
    return { valid: false, codes };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(outputText) as unknown;
  } catch {
    codes.push("invalid_json_schema");
    return { valid: false, codes };
  }

  if (hasPrototypePollutionKey(parsed)) {
    codes.push("prototype_pollution_key");
    return { valid: false, codes };
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    codes.push("invalid_json_schema");
    return { valid: false, codes };
  }

  if (options.responseSchema) {
    const obj = parsed as Record<string, unknown>;
    if (options.responseSchema.requiredKeys) {
      for (const reqKey of options.responseSchema.requiredKeys) {
        if (!Object.prototype.hasOwnProperty.call(obj, reqKey)) {
          codes.push("invalid_json_schema");
          return { valid: false, codes };
        }
      }
    }
    if (options.responseSchema.allowedKeys) {
      const allowed = new Set(options.responseSchema.allowedKeys);
      for (const key of Object.keys(obj)) {
        if (!allowed.has(key)) {
          codes.push("invalid_json_schema");
          return { valid: false, codes };
        }
      }
    }
  }

  return { valid: true, codes };
}

/** Scan untrusted provider output for credentials, SSNs, protected values, prompt injections, and tool directives. */
export function scanUntrustedOutput(
  outputText: string,
  protectedValues: readonly string[],
): UntrustedOutputScanResult {
  const codes: FirewallFindingCode[] = [];

  if (hasGlobalMatch(RAW_CREDENTIAL_PATTERN, outputText)) {
    codes.push("raw_credential_detected");
  }
  if (hasGlobalMatch(RAW_GOV_ID_PATTERN, outputText)) {
    codes.push("raw_gov_id_detected");
  }
  for (const protectedVal of protectedValues) {
    if (protectedVal.trim().length >= 3 && outputText.includes(protectedVal)) {
      codes.push("protected_value_detected");
      break;
    }
  }
  if (PROMPT_INJECTION_PATTERN.test(outputText)) {
    codes.push("prompt_injection_directive");
  }
  if (TOOL_DIRECTIVE_PATTERN.test(outputText)) {
    codes.push("unapproved_tool_directive");
  }

  return { codes };
}

/** Deterministically redact raw credentials, SSNs, and explicit protected values from provider output. */
export function redactSensitiveOutput(
  outputText: string,
  protectedValues: readonly string[],
): string {
  let redacted = outputText
    .replace(new RegExp(RAW_CREDENTIAL_PATTERN.source, "g"), "[FIREWALL_REDACTED]")
    .replace(new RegExp(RAW_GOV_ID_PATTERN.source, "g"), "[FIREWALL_REDACTED]");

  const sortedValues = [...protectedValues]
    .map((val) => val.trim())
    .filter((val) => val.length >= 3)
    .sort((a, b) => b.length - a.length);

  for (const val of sortedValues) {
    redacted = redacted.split(val).join("[FIREWALL_REDACTED]");
  }
  return redacted;
}

/** Extract unique restoration placeholders (e.g. [ENTITY_1]) in order of appearance. */
export function extractPlaceholders(text: string): string[] {
  const found: string[] = [];
  const seen = new Set<string>();
  const scanner = new RegExp(PLACEHOLDER_PATTERN.source, "g");
  let match: RegExpExecArray | null;
  while ((match = scanner.exec(text)) !== null) {
    const token = match[0];
    if (!seen.has(token)) {
      seen.add(token);
      found.push(token);
    }
  }
  return found;
}

function checkJsonDepth(text: string, maxDepth: number): boolean {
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
      if (depth > maxDepth) return false;
    } else if (ch === "}" || ch === "]") {
      depth -= 1;
      if (depth < 0) return false;
    }
  }
  return true;
}

function hasPrototypePollutionKey(root: unknown): boolean {
  const stack: unknown[] = [root];
  while (stack.length > 0) {
    const current = stack.pop();
    if (Array.isArray(current)) {
      for (const item of current) {
        if (typeof item === "object" && item !== null) stack.push(item);
      }
      continue;
    }
    if (typeof current === "object" && current !== null) {
      for (const key of Object.getOwnPropertyNames(current)) {
        if (FORBIDDEN_KEYS.has(key)) return true;
        const val = (current as Record<string, unknown>)[key];
        if (typeof val === "object" && val !== null) stack.push(val);
      }
    }
  }
  return false;
}

function hasGlobalMatch(pattern: RegExp, text: string): boolean {
  return new RegExp(pattern.source, pattern.flags).test(text);
}

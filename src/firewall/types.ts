import type { HumanApprovalRecord } from "../disclosure/types.ts";

export type OutputFirewallAction =
  | "allow"
  | "redact"
  | "block"
  | "quarantine"
  | "approval_required";

export type FirewallFindingCode =
  | "output_empty"
  | "output_too_large"
  | "invalid_json_schema"
  | "prototype_pollution_key"
  | "raw_credential_detected"
  | "raw_gov_id_detected"
  | "protected_value_detected"
  | "prompt_injection_directive"
  | "unapproved_tool_directive"
  | "unknown_restoration_placeholder"
  | "restoration_mapping_unavailable"
  | "post_restore_protected_value_leak";

export interface ResponseSchemaSpec {
  readonly type: "object";
  readonly requiredKeys?: readonly string[];
  readonly allowedKeys?: readonly string[];
  readonly maxDepth?: number;
}

export interface OutputFirewallPolicy {
  readonly onProtectedValue: "block" | "redact" | "quarantine" | "approval_required";
  readonly onPromptInjection: "block" | "quarantine" | "approval_required";
  readonly onToolDirective: "block" | "quarantine";
  readonly onSchemaViolation: "block" | "quarantine";
  readonly allowPlaceholderRestoration: boolean;
  readonly allowedRestoreCategories?: readonly string[];
  readonly deleteMappingsAfterRestore?: boolean;
  readonly maxOutputChars?: number;
}

export const DEFAULT_OUTPUT_FIREWALL_POLICY: OutputFirewallPolicy = {
  onProtectedValue: "block",
  onPromptInjection: "block",
  onToolDirective: "block",
  onSchemaViolation: "block",
  allowPlaceholderRestoration: false,
  deleteMappingsAfterRestore: true,
  maxOutputChars: 64_000,
};

export interface InspectOutputInput {
  readonly taskId: string;
  readonly rawOutputText: string;
  readonly requiresStructuredOutput?: boolean;
  readonly responseSchema?: ResponseSchemaSpec;
  readonly protectedValues?: readonly string[];
  readonly finalProtectedValues?: readonly string[];
  readonly policy?: Partial<OutputFirewallPolicy>;
  readonly humanApproval?: HumanApprovalRecord;
}

export interface OutputFirewallResult {
  readonly action: OutputFirewallAction;
  readonly safeOutputText?: string;
  readonly restoredPlaceholderCount: number;
  readonly findingCodes: readonly FirewallFindingCode[];
  readonly schemaValid: boolean;
  readonly finalCheckPassed: boolean;
  readonly mappingsDeleted: boolean;
}

import type { TemporaryMappingVault } from "../disclosure/mapping-vault.ts";
import type { PseudonymEntry } from "../disclosure/types.ts";
import { createAuditEvent, type AuditInput, type AuditSink } from "../security/audit.ts";
import { requireCurrentProjectRole, type MembershipRepository } from "../security/authorization.ts";
import { AuthorizationError, type Role } from "../security/types.ts";
import { assertSafeIdentifier, type AssetActorContext } from "../vault/types.ts";
import {
  extractPlaceholders,
  redactSensitiveOutput,
  scanUntrustedOutput,
  validateOutputSchema,
} from "./inspector.ts";
import {
  DEFAULT_OUTPUT_FIREWALL_POLICY,
  type FirewallFindingCode,
  type InspectOutputInput,
  type OutputFirewallPolicy,
  type OutputFirewallResult,
} from "./types.ts";

export interface OutputFirewallServiceOptions {
  readonly memberships: MembershipRepository;
  readonly mappingVault: TemporaryMappingVault;
  readonly auditSink: AuditSink;
  readonly defaultPolicy?: Partial<OutputFirewallPolicy>;
  readonly now?: () => Date;
}

const NEVER_RESTORE_CATEGORIES = new Set(["credential_secret", "pii_government_id"]);

/**
 * Phase 5 Output Firewall & Authorized Reconstruction Service.
 * Treats all provider output as untrusted, enforces schema/directive/protected-value policies,
 * restores only project- and task-authorized placeholders, and runs a final post-restore check.
 */
export class OutputFirewallService {
  private readonly memberships: MembershipRepository;
  private readonly mappingVault: TemporaryMappingVault;
  private readonly auditSink: AuditSink;
  private readonly defaultPolicy: Partial<OutputFirewallPolicy> | undefined;
  private readonly now: () => Date;

  constructor(options: OutputFirewallServiceOptions) {
    this.memberships = options.memberships;
    this.mappingVault = options.mappingVault;
    this.auditSink = options.auditSink;
    this.defaultPolicy = options.defaultPolicy;
    this.now = options.now ?? (() => new Date());
  }

  async inspectAndReconstruct(
    context: AssetActorContext,
    input: InspectOutputInput,
  ): Promise<OutputFirewallResult> {
    await this.authorize(context, "analyst", "firewall.inspect");
    assertSafeIdentifier(input.taskId, "taskId");

    const policy: OutputFirewallPolicy = {
      ...DEFAULT_OUTPUT_FIREWALL_POLICY,
      ...this.defaultPolicy,
      ...input.policy,
    };

    const schemaResult = validateOutputSchema(input.rawOutputText, {
      ...(input.requiresStructuredOutput === undefined
        ? {}
        : { requiresStructuredOutput: input.requiresStructuredOutput }),
      ...(input.responseSchema === undefined ? {} : { responseSchema: input.responseSchema }),
      ...(policy.maxOutputChars === undefined ? {} : { maxOutputChars: policy.maxOutputChars }),
    });

    if (!schemaResult.valid) {
      await this.emitAudit(context, "firewall.inspect", {
        policyDecision: "deny",
        errorCategory: schemaResult.codes[0] ?? "invalid_json_schema",
      });
      return {
        action: policy.onSchemaViolation,
        restoredPlaceholderCount: 0,
        findingCodes: schemaResult.codes,
        schemaValid: false,
        finalCheckPassed: false,
        mappingsDeleted: false,
      };
    }

    const protectedValues = input.protectedValues ?? [];
    const scanResult = scanUntrustedOutput(input.rawOutputText, protectedValues);
    const findingCodes: FirewallFindingCode[] = [...scanResult.codes];
    let workingText = input.rawOutputText;
    let wasRedacted = false;

    if (findingCodes.includes("unapproved_tool_directive")) {
      await this.emitAudit(context, "firewall.inspect", {
        policyDecision: "deny",
        errorCategory: "unapproved_tool_directive",
      });
      return {
        action: policy.onToolDirective,
        restoredPlaceholderCount: 0,
        findingCodes,
        schemaValid: true,
        finalCheckPassed: false,
        mappingsDeleted: false,
      };
    }

    const hasValidApproval =
      input.humanApproval !== undefined && input.humanApproval.approvedBy.trim().length > 0;

    if (findingCodes.includes("prompt_injection_directive")) {
      if (policy.onPromptInjection === "approval_required" && hasValidApproval) {
        // Explicit human approval supplied for this response.
      } else {
        await this.emitAudit(context, "firewall.inspect", {
          policyDecision:
            policy.onPromptInjection === "approval_required" ? "approval_required" : "deny",
          errorCategory: "prompt_injection_directive",
        });
        return {
          action: policy.onPromptInjection,
          restoredPlaceholderCount: 0,
          findingCodes,
          schemaValid: true,
          finalCheckPassed: false,
          mappingsDeleted: false,
        };
      }
    }

    const hasProtectedFinding =
      findingCodes.includes("raw_credential_detected") ||
      findingCodes.includes("raw_gov_id_detected") ||
      findingCodes.includes("protected_value_detected");

    if (hasProtectedFinding) {
      if (policy.onProtectedValue === "redact") {
        workingText = redactSensitiveOutput(workingText, protectedValues);
        wasRedacted = true;
      } else if (policy.onProtectedValue === "approval_required" && hasValidApproval) {
        // Explicit human approval supplied.
      } else {
        await this.emitAudit(context, "firewall.inspect", {
          policyDecision:
            policy.onProtectedValue === "approval_required" ? "approval_required" : "deny",
          errorCategory:
            findingCodes.find(
              (c) =>
                c === "raw_credential_detected" ||
                c === "raw_gov_id_detected" ||
                c === "protected_value_detected",
            ) ?? "protected_value_detected",
        });
        return {
          action: policy.onProtectedValue,
          restoredPlaceholderCount: 0,
          findingCodes,
          schemaValid: true,
          finalCheckPassed: false,
          mappingsDeleted: false,
        };
      }
    }

    // Authorized local placeholder restoration bound to (organizationId, projectId, taskId).
    const placeholders = extractPlaceholders(workingText);
    const restoredOriginalValues = new Set<string>();
    let restoredPlaceholderCount = 0;
    let mappingsDeleted = false;

    if (placeholders.length > 0 && policy.allowPlaceholderRestoration) {
      let entries: readonly PseudonymEntry[];
      try {
        entries = await this.mappingVault.loadMappings(
          context.actorUserId,
          context.organizationId,
          context.projectId,
          input.taskId,
        );
      } catch {
        findingCodes.push("restoration_mapping_unavailable");
        await this.emitAudit(context, "firewall.inspect", {
          policyDecision: "deny",
          errorCategory: "restoration_mapping_unavailable",
        });
        return {
          action: "block",
          restoredPlaceholderCount: 0,
          findingCodes,
          schemaValid: true,
          finalCheckPassed: false,
          mappingsDeleted: false,
        };
      }

      const byPlaceholder = new Map<string, PseudonymEntry>();
      for (const entry of entries) {
        byPlaceholder.set(entry.placeholder, entry);
      }

      const allowedCategories = policy.allowedRestoreCategories
        ? new Set(policy.allowedRestoreCategories)
        : undefined;

      for (const placeholder of placeholders) {
        const entry = byPlaceholder.get(placeholder);
        if (!entry) {
          findingCodes.push("unknown_restoration_placeholder");
          await this.emitAudit(context, "firewall.inspect", {
            policyDecision: "deny",
            errorCategory: "unknown_restoration_placeholder",
          });
          return {
            action: "block",
            restoredPlaceholderCount: 0,
            findingCodes,
            schemaValid: true,
            finalCheckPassed: false,
            mappingsDeleted: false,
          };
        }

        if (NEVER_RESTORE_CATEGORIES.has(entry.category)) {
          continue;
        }
        if (allowedCategories && !allowedCategories.has(entry.category)) {
          continue;
        }

        workingText = workingText.split(entry.placeholder).join(entry.originalValue);
        restoredOriginalValues.add(entry.originalValue);
        restoredPlaceholderCount += 1;
      }

      if (policy.deleteMappingsAfterRestore !== false) {
        mappingsDeleted = await this.mappingVault.deleteMappings(
          context.actorUserId,
          context.organizationId,
          context.projectId,
          input.taskId,
        );
      }
    }

    // Final post-restoration check: credentials/SSNs and unapproved protected values must never slip through.
    const unapprovedFinalValues = (input.finalProtectedValues ?? []).filter(
      (val) => val.trim().length >= 3 && !restoredOriginalValues.has(val),
    );
    const finalScan = scanUntrustedOutput(workingText, unapprovedFinalValues);
    if (
      finalScan.codes.includes("raw_credential_detected") ||
      finalScan.codes.includes("raw_gov_id_detected") ||
      finalScan.codes.includes("protected_value_detected")
    ) {
      findingCodes.push("post_restore_protected_value_leak");
      await this.emitAudit(context, "firewall.inspect", {
        policyDecision: "deny",
        errorCategory: "post_restore_protected_value_leak",
      });
      return {
        action: "block",
        restoredPlaceholderCount,
        findingCodes,
        schemaValid: true,
        finalCheckPassed: false,
        mappingsDeleted,
      };
    }

    const finalAction = wasRedacted ? "redact" : "allow";
    await this.emitAudit(context, "firewall.inspect", { policyDecision: "allow" });
    return {
      action: finalAction,
      safeOutputText: workingText,
      restoredPlaceholderCount,
      findingCodes,
      schemaValid: true,
      finalCheckPassed: true,
      mappingsDeleted,
    };
  }

  private async authorize(
    context: AssetActorContext,
    minimumRole: Role,
    action: string,
  ): Promise<void> {
    assertSafeIdentifier(context.organizationId, "organizationId");
    assertSafeIdentifier(context.projectId, "projectId");
    assertSafeIdentifier(context.actorUserId, "actorUserId");
    assertSafeIdentifier(context.requestId, "requestId");

    try {
      await requireCurrentProjectRole(
        this.memberships,
        context.actorUserId,
        context.organizationId,
        context.projectId,
        minimumRole,
      );
    } catch (error) {
      if (error instanceof AuthorizationError) {
        await this.tryAudit(context, action, {
          policyDecision: "deny",
          errorCategory: "authorization_denied",
        });
      }
      throw error;
    }
  }

  private async emitAudit(
    context: AssetActorContext,
    action: string,
    fields: Pick<AuditInput, "policyDecision" | "errorCategory">,
  ): Promise<void> {
    await this.auditSink.append(
      createAuditEvent(
        {
          requestId: context.requestId,
          organizationId: context.organizationId,
          projectId: context.projectId,
          actorId: context.actorUserId,
          action,
          ...(fields.policyDecision === undefined ? {} : { policyDecision: fields.policyDecision }),
          ...(fields.errorCategory === undefined ? {} : { errorCategory: fields.errorCategory }),
        },
        this.now,
      ),
    );
  }

  private async tryAudit(
    context: AssetActorContext,
    action: string,
    fields: Pick<AuditInput, "policyDecision" | "errorCategory">,
  ): Promise<void> {
    try {
      await this.emitAudit(context, action, fields);
    } catch {
      // Preserve primary denial.
    }
  }
}

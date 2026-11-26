export type DisclosureLevel = "structural" | "abstracted" | "pseudonymized" | "selective" | "original";

export const DISCLOSURE_RANK: Readonly<Record<DisclosureLevel, number>> = {
  structural: 0,
  abstracted: 1,
  pseudonymized: 2,
  selective: 3,
  original: 4,
};

export type Role = "owner" | "administrator" | "developer" | "analyst" | "viewer";

export interface Principal {
  readonly userId: string;
  readonly organizationId: string;
  readonly projectRoles: Readonly<Record<string, Role>>;
}

export interface ResourceScope {
  readonly organizationId: string;
  readonly projectId: string;
}

export interface DisclosurePolicy {
  readonly maxDisclosure: DisclosureLevel;
  readonly allowedCategories: readonly string[];
  readonly prohibitedCategories: readonly string[];
  readonly allowedProviders: readonly string[];
  readonly requireHumanApproval: boolean;
}

export type PolicyLayer = "organization" | "project" | "asset" | "task";

export interface PolicyAtLayer {
  readonly layer: PolicyLayer;
  readonly policy: DisclosurePolicy;
}

export interface EffectivePolicy extends DisclosurePolicy {
  readonly evaluatedLayers: readonly PolicyLayer[];
}

export class AuthorizationError extends Error {
  constructor(message = "Access denied") {
    super(message);
    this.name = "AuthorizationError";
  }
}

import { AuthorizationError, type Principal, type ResourceScope, type Role } from "./types.ts";

const ROLE_RANK: Readonly<Record<Role, number>> = {
  viewer: 0,
  analyst: 1,
  developer: 2,
  administrator: 3,
  owner: 4,
};

/** Enforce tenant and project scope on the server before accessing any resource. */
export function requireProjectRole(
  principal: Principal,
  resource: ResourceScope,
  minimumRole: Role,
): void {
  if (principal.organizationId !== resource.organizationId) {
    throw new AuthorizationError();
  }

  const actualRole = principal.projectRoles[resource.projectId];
  if (!actualRole || ROLE_RANK[actualRole] < ROLE_RANK[minimumRole]) {
    throw new AuthorizationError();
  }
}

export interface MembershipRepository {
  /** Must read current membership state, not trust a potentially stale client token. */
  findProjectRole(userId: string, organizationId: string, projectId: string): Promise<Role | undefined>;
  revokeSelf(userId: string, organizationId: string, projectId: string, revokedAt: Date): Promise<boolean>;
}

/** Resolve current membership on each authorization decision so revocation takes effect. */
export async function requireCurrentProjectRole(
  repository: MembershipRepository,
  userId: string,
  organizationId: string,
  projectId: string,
  minimumRole: Role,
): Promise<void> {
  const actualRole = await repository.findProjectRole(userId, organizationId, projectId);
  if (!actualRole || ROLE_RANK[actualRole] < ROLE_RANK[minimumRole]) {
    throw new AuthorizationError();
  }
}

/** Test/local adapter only; production must use a persistent, tenant-scoped repository. */
export class InMemoryMembershipRepository implements MembershipRepository {
  private readonly memberships = new Map<string, Role>();

  grant(userId: string, organizationId: string, projectId: string, role: Role): void {
    this.memberships.set(membershipKey(userId, organizationId, projectId), role);
  }

  revoke(userId: string, organizationId: string, projectId: string): void {
    this.memberships.delete(membershipKey(userId, organizationId, projectId));
  }

  async revokeSelf(userId: string, organizationId: string, projectId: string, _revokedAt: Date): Promise<boolean> {
    const key = membershipKey(userId, organizationId, projectId);
    if (!this.memberships.has(key)) return false;
    this.memberships.delete(key);
    return true;
  }

  async findProjectRole(userId: string, organizationId: string, projectId: string): Promise<Role | undefined> {
    return this.memberships.get(membershipKey(userId, organizationId, projectId));
  }
}

function membershipKey(userId: string, organizationId: string, projectId: string): string {
  return JSON.stringify([userId, organizationId, projectId]);
}

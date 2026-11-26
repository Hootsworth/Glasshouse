import { randomUUID } from "node:crypto";
import { createAuditEvent, type AuditInput, type AuditSink } from "./audit.ts";
import type { MembershipRepository } from "./authorization.ts";
import { AuthorizationError, type Role } from "./types.ts";

export interface ProjectMembershipRecord {
  readonly organizationId: string;
  readonly projectId: string;
  readonly userId: string;
  readonly role: Role;
  readonly createdAt: Date;
}

export type MembershipPolicyErrorCode =
  | "cannot_modify_owner"
  | "cannot_grant_owner"
  | "cannot_remove_last_owner"
  | "invalid_input";

export class MembershipPolicyError extends Error {
  readonly code: MembershipPolicyErrorCode;

  constructor(code: MembershipPolicyErrorCode, message: string) {
    super(message);
    this.name = "MembershipPolicyError";
    this.code = code;
  }
}

export interface AdminMembershipRepository extends MembershipRepository {
  listProjectMembers(
    actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly ProjectMembershipRecord[]>;
  upsertProjectRole(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    targetUserId: string,
    role: Role,
    now: Date,
  ): Promise<void>;
  revokeMember(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    targetUserId: string,
    revokedAt: Date,
  ): Promise<boolean>;
}

/** Test/local admin membership repository; production must use PostgresAdminMembershipRepository. */
export class InMemoryAdminMembershipRepository implements AdminMembershipRepository {
  private readonly memberships = new Map<string, ProjectMembershipRecord>();

  grant(
    userId: string,
    organizationId: string,
    projectId: string,
    role: Role,
    createdAt = new Date(),
  ): void {
    this.memberships.set(membershipKey(userId, organizationId, projectId), {
      organizationId,
      projectId,
      userId,
      role,
      createdAt: new Date(createdAt.getTime()),
    });
  }

  revoke(userId: string, organizationId: string, projectId: string): void {
    this.memberships.delete(membershipKey(userId, organizationId, projectId));
  }

  async findProjectRole(
    userId: string,
    organizationId: string,
    projectId: string,
  ): Promise<Role | undefined> {
    return this.memberships.get(membershipKey(userId, organizationId, projectId))?.role;
  }

  async revokeSelf(
    userId: string,
    organizationId: string,
    projectId: string,
    _revokedAt: Date,
  ): Promise<boolean> {
    return this.memberships.delete(membershipKey(userId, organizationId, projectId));
  }

  async listProjectMembers(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
  ): Promise<readonly ProjectMembershipRecord[]> {
    const members: ProjectMembershipRecord[] = [];
    for (const record of this.memberships.values()) {
      if (record.organizationId === organizationId && record.projectId === projectId) {
        members.push({
          ...record,
          createdAt: new Date(record.createdAt.getTime()),
        });
      }
    }
    members.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime() || a.userId.localeCompare(b.userId));
    return members;
  }

  async upsertProjectRole(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    targetUserId: string,
    role: Role,
    now: Date,
  ): Promise<void> {
    const key = membershipKey(targetUserId, organizationId, projectId);
    const existing = this.memberships.get(key);
    this.memberships.set(key, {
      organizationId,
      projectId,
      userId: targetUserId,
      role,
      createdAt: existing ? new Date(existing.createdAt.getTime()) : new Date(now.getTime()),
    });
  }

  async revokeMember(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    targetUserId: string,
    _revokedAt: Date,
  ): Promise<boolean> {
    return this.memberships.delete(membershipKey(targetUserId, organizationId, projectId));
  }
}

export interface MembershipActorContext {
  readonly organizationId: string;
  readonly projectId: string;
  readonly actorUserId: string;
  readonly requestId: string;
}

export interface MembershipAdminServiceOptions {
  readonly repository: AdminMembershipRepository;
  readonly auditSink: AuditSink;
  readonly now?: () => Date;
}

const VALID_ROLES = new Set<string>(["owner", "administrator", "developer", "analyst", "viewer"]);

/** Server-side project membership administration enforcing anti-escalation and last-owner invariants. */
export class MembershipAdminService {
  private readonly repository: AdminMembershipRepository;
  private readonly auditSink: AuditSink;
  private readonly now: () => Date;

  constructor(options: MembershipAdminServiceOptions) {
    this.repository = options.repository;
    this.auditSink = options.auditSink;
    this.now = options.now ?? (() => new Date());
  }

  async listMembers(context: MembershipActorContext): Promise<readonly ProjectMembershipRecord[]> {
    assertContext(context);
    await this.requireAdminOrOwner(context, "membership.list");
    const members = await this.repository.listProjectMembers(
      context.actorUserId,
      context.organizationId,
      context.projectId,
    );
    await this.emitAudit(context, "membership.list", { policyDecision: "allow" });
    return members;
  }

  async grantOrUpdateRole(
    context: MembershipActorContext,
    targetUserId: string,
    targetRole: Role,
  ): Promise<void> {
    assertContext(context);
    if (typeof targetUserId !== "string" || targetUserId.trim().length === 0) {
      throw new MembershipPolicyError("invalid_input", "Target userId is required");
    }
    if (!VALID_ROLES.has(targetRole)) {
      throw new MembershipPolicyError("invalid_input", "Invalid project role");
    }

    const actorRole = await this.requireAdminOrOwner(context, "membership.grant");
    const members = await this.repository.listProjectMembers(
      context.actorUserId,
      context.organizationId,
      context.projectId,
    );
    const existingTarget = members.find((member) => member.userId === targetUserId);
    const ownerCount = members.filter((member) => member.role === "owner").length;

    if (actorRole !== "owner" && (targetRole === "owner" || existingTarget?.role === "owner")) {
      const code = targetRole === "owner" ? "cannot_grant_owner" : "cannot_modify_owner";
      await this.tryAudit(context, "membership.grant", {
        policyDecision: "deny",
        errorCategory: code,
      });
      throw new MembershipPolicyError(code, "Only a project owner can grant or modify owner memberships");
    }

    if (existingTarget?.role === "owner" && targetRole !== "owner" && ownerCount <= 1) {
      await this.tryAudit(context, "membership.grant", {
        policyDecision: "deny",
        errorCategory: "cannot_remove_last_owner",
      });
      throw new MembershipPolicyError("cannot_remove_last_owner", "Cannot demote the last project owner");
    }

    await this.repository.upsertProjectRole(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      targetUserId,
      targetRole,
      this.now(),
    );
    await this.emitAudit(context, "membership.grant", { policyDecision: "allow" });
  }

  async revokeMembership(context: MembershipActorContext, targetUserId: string): Promise<boolean> {
    assertContext(context);
    if (typeof targetUserId !== "string" || targetUserId.trim().length === 0) {
      throw new MembershipPolicyError("invalid_input", "Target userId is required");
    }

    if (targetUserId === context.actorUserId) {
      const actorRole = await this.repository.findProjectRole(
        context.actorUserId,
        context.organizationId,
        context.projectId,
      );
      if (actorRole === "owner") {
        const members = await this.repository.listProjectMembers(
          context.actorUserId,
          context.organizationId,
          context.projectId,
        );
        const ownerCount = members.filter((member) => member.role === "owner").length;
        if (ownerCount <= 1) {
          await this.tryAudit(context, "membership.revoke_self", {
            policyDecision: "deny",
            errorCategory: "cannot_remove_last_owner",
          });
          throw new MembershipPolicyError(
            "cannot_remove_last_owner",
            "Cannot revoke the last project owner",
          );
        }
      }

      const revoked = await this.repository.revokeSelf(
        context.actorUserId,
        context.organizationId,
        context.projectId,
        this.now(),
      );
      await this.emitAudit(context, "membership.revoke_self", { policyDecision: "allow" });
      return revoked;
    }

    const actorRole = await this.requireAdminOrOwner(context, "membership.revoke_admin");
    const members = await this.repository.listProjectMembers(
      context.actorUserId,
      context.organizationId,
      context.projectId,
    );
    const existingTarget = members.find((member) => member.userId === targetUserId);
    const ownerCount = members.filter((member) => member.role === "owner").length;

    if (existingTarget?.role === "owner") {
      if (actorRole !== "owner") {
        await this.tryAudit(context, "membership.revoke_admin", {
          policyDecision: "deny",
          errorCategory: "cannot_modify_owner",
        });
        throw new MembershipPolicyError("cannot_modify_owner", "Only a project owner can revoke an owner");
      }
      if (ownerCount <= 1) {
        await this.tryAudit(context, "membership.revoke_admin", {
          policyDecision: "deny",
          errorCategory: "cannot_remove_last_owner",
        });
        throw new MembershipPolicyError(
          "cannot_remove_last_owner",
          "Cannot revoke the last project owner",
        );
      }
    }

    const revoked = await this.repository.revokeMember(
      context.actorUserId,
      context.organizationId,
      context.projectId,
      targetUserId,
      this.now(),
    );
    await this.emitAudit(context, "membership.revoke_admin", { policyDecision: "allow" });
    return revoked;
  }

  private async requireAdminOrOwner(
    context: MembershipActorContext,
    action: string,
  ): Promise<"administrator" | "owner"> {
    const actualRole = await this.repository.findProjectRole(
      context.actorUserId,
      context.organizationId,
      context.projectId,
    );
    if (actualRole !== "administrator" && actualRole !== "owner") {
      await this.tryAudit(context, action, {
        policyDecision: "deny",
        errorCategory: "authorization_denied",
      });
      throw new AuthorizationError();
    }
    return actualRole;
  }

  private async emitAudit(
    context: MembershipActorContext,
    action: string,
    fields: Pick<AuditInput, "policyDecision" | "errorCategory">,
  ): Promise<void> {
    const event = createAuditEvent(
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
    );
    await this.auditSink.append(event);
  }

  private async tryAudit(
    context: MembershipActorContext,
    action: string,
    fields: Pick<AuditInput, "policyDecision" | "errorCategory">,
  ): Promise<void> {
    try {
      await this.emitAudit(context, action, fields);
    } catch {
      // Preserve primary authorization/policy error.
    }
  }
}

export interface BootstrapInput {
  readonly organizationName: string;
  readonly initialProjectName: string;
  readonly ownerExternalSubject: string;
}

export interface BootstrapContext {
  readonly provisionerId: string;
  readonly requestId: string;
}

export interface BootstrapResult {
  readonly organizationId: string;
  readonly projectId: string;
  readonly ownerUserId: string;
  readonly createdAt: Date;
}

export interface OrganizationBootstrapRepository {
  bootstrap(
    input: BootstrapInput & {
      readonly organizationId: string;
      readonly projectId: string;
      readonly ownerUserId: string;
      readonly createdAt: Date;
    },
  ): Promise<BootstrapResult>;
}

/** Test/local organization bootstrap repository; production uses a controlled provisioning role. */
export class InMemoryOrganizationBootstrapRepository implements OrganizationBootstrapRepository {
  private readonly organizations = new Map<string, { readonly name: string; readonly createdAt: Date }>();
  private readonly projects = new Map<
    string,
    { readonly organizationId: string; readonly name: string; readonly createdAt: Date }
  >();
  private readonly usersBySubject = new Map<string, string>();
  private readonly membershipRepository: InMemoryAdminMembershipRepository | undefined;

  constructor(membershipRepository?: InMemoryAdminMembershipRepository) {
    this.membershipRepository = membershipRepository;
  }

  async bootstrap(
    input: BootstrapInput & {
      readonly organizationId: string;
      readonly projectId: string;
      readonly ownerUserId: string;
      readonly createdAt: Date;
    },
  ): Promise<BootstrapResult> {
    const existingUserId = this.usersBySubject.get(input.ownerExternalSubject);
    const ownerUserId = existingUserId ?? input.ownerUserId;
    if (!existingUserId) {
      this.usersBySubject.set(input.ownerExternalSubject, ownerUserId);
    }

    this.organizations.set(input.organizationId, {
      name: input.organizationName,
      createdAt: new Date(input.createdAt.getTime()),
    });
    this.projects.set(input.projectId, {
      organizationId: input.organizationId,
      name: input.initialProjectName,
      createdAt: new Date(input.createdAt.getTime()),
    });
    this.membershipRepository?.grant(
      ownerUserId,
      input.organizationId,
      input.projectId,
      "owner",
      input.createdAt,
    );

    return {
      organizationId: input.organizationId,
      projectId: input.projectId,
      ownerUserId,
      createdAt: new Date(input.createdAt.getTime()),
    };
  }

  hasOrganization(organizationId: string): boolean {
    return this.organizations.has(organizationId);
  }

  hasProject(projectId: string): boolean {
    return this.projects.has(projectId);
  }
}

export interface OrganizationBootstrapServiceOptions {
  readonly repository: OrganizationBootstrapRepository;
  readonly auditSink: AuditSink;
  readonly now?: () => Date;
}

/** Controlled provisioning service creating an organization, initial project, and owner membership. */
export class OrganizationBootstrapService {
  private readonly repository: OrganizationBootstrapRepository;
  private readonly auditSink: AuditSink;
  private readonly now: () => Date;

  constructor(options: OrganizationBootstrapServiceOptions) {
    this.repository = options.repository;
    this.auditSink = options.auditSink;
    this.now = options.now ?? (() => new Date());
  }

  async bootstrap(context: BootstrapContext, input: BootstrapInput): Promise<BootstrapResult> {
    if (context.provisionerId.trim().length === 0 || context.requestId.trim().length === 0) {
      throw new MembershipPolicyError("invalid_input", "Provisioner context is required");
    }
    const organizationName = input.organizationName.trim();
    const initialProjectName = input.initialProjectName.trim();
    const ownerExternalSubject = input.ownerExternalSubject.trim();
    if (
      organizationName.length === 0 ||
      initialProjectName.length === 0 ||
      ownerExternalSubject.length === 0
    ) {
      throw new MembershipPolicyError(
        "invalid_input",
        "Organization name, initial project name, and owner external subject are required",
      );
    }

    const result = await this.repository.bootstrap({
      organizationId: randomUUID(),
      projectId: randomUUID(),
      ownerUserId: randomUUID(),
      organizationName,
      initialProjectName,
      ownerExternalSubject,
      createdAt: this.now(),
    });

    await this.auditSink.append(
      createAuditEvent(
        {
          requestId: context.requestId,
          organizationId: result.organizationId,
          projectId: result.projectId,
          actorId: result.ownerUserId,
          action: "organization.bootstrap",
          policyDecision: "allow",
        },
        this.now,
      ),
    );
    return result;
  }
}

function assertContext(context: MembershipActorContext): void {
  if (
    context.organizationId.trim().length === 0 ||
    context.projectId.trim().length === 0 ||
    context.actorUserId.trim().length === 0 ||
    context.requestId.trim().length === 0
  ) {
    throw new MembershipPolicyError("invalid_input", "Valid membership actor context is required");
  }
}

function membershipKey(userId: string, organizationId: string, projectId: string): string {
  return JSON.stringify([userId, organizationId, projectId]);
}

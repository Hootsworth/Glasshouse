import type { ProviderConfigRecord } from "./types.ts";

export interface ProviderConfigRepository {
  upsert(actorUserId: string, config: ProviderConfigRecord): Promise<void>;
  listByOrganization(
    actorUserId: string,
    organizationId: string,
  ): Promise<readonly ProviderConfigRecord[]>;
  findByProvider(
    actorUserId: string,
    organizationId: string,
    providerId: string,
  ): Promise<ProviderConfigRecord | undefined>;
}

/** Test/local in-memory provider configuration repository; production uses PostgresProviderConfigRepository. */
export class InMemoryProviderConfigRepository implements ProviderConfigRepository {
  private readonly configs = new Map<string, ProviderConfigRecord>();

  async upsert(_actorUserId: string, config: ProviderConfigRecord): Promise<void> {
    this.configs.set(configKey(config.organizationId, config.providerId), cloneConfig(config));
  }

  async listByOrganization(
    _actorUserId: string,
    organizationId: string,
  ): Promise<readonly ProviderConfigRecord[]> {
    const items: ProviderConfigRecord[] = [];
    for (const record of this.configs.values()) {
      if (record.organizationId === organizationId) {
        items.push(cloneConfig(record));
      }
    }
    items.sort((a, b) => a.providerId.localeCompare(b.providerId));
    return items;
  }

  async findByProvider(
    _actorUserId: string,
    organizationId: string,
    providerId: string,
  ): Promise<ProviderConfigRecord | undefined> {
    const found = this.configs.get(configKey(organizationId, providerId));
    return found ? cloneConfig(found) : undefined;
  }
}

function configKey(organizationId: string, providerId: string): string {
  return JSON.stringify([organizationId, providerId]);
}

function cloneConfig(config: ProviderConfigRecord): ProviderConfigRecord {
  return {
    ...config,
    modelAllowlist: [...config.modelAllowlist],
    models: config.models.map((model) => ({
      ...model,
      capabilities: [...model.capabilities],
    })),
    evidence: { ...config.evidence },
    createdAt: new Date(config.createdAt.getTime()),
    updatedAt: new Date(config.updatedAt.getTime()),
  };
}

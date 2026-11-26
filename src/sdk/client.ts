/**
 * Standalone Glasshouse TypeScript SDK client.
 * Communicates strictly over HTTP transport with zero imports from internal domain services.
 */

export interface SdkTransportRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Uint8Array;
  readonly timeoutMs: number;
}

export interface SdkTransportResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Uint8Array;
}

export type SdkTransport = (request: SdkTransportRequest) => Promise<SdkTransportResponse>;

export interface InProcessHttpHandler {
  handle(request: {
    readonly method: string;
    readonly url: string;
    readonly headers: Readonly<Record<string, string | undefined>>;
    readonly body: Uint8Array;
    readonly remoteKey?: string;
  }): Promise<{
    readonly status: number;
    readonly headers: Readonly<Record<string, string>>;
    readonly body: Uint8Array;
  }>;
}

export class GlasshouseApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | undefined;

  constructor(status: number, code: string, message: string, requestId?: string) {
    super(message);
    this.name = "GlasshouseApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

export type SdkDisclosureLevel =
  | "structural"
  | "abstracted"
  | "pseudonymized"
  | "selective"
  | "original";

export interface SdkDisclosurePolicy {
  readonly maxDisclosure: SdkDisclosureLevel;
  readonly allowedCategories: readonly string[];
  readonly prohibitedCategories: readonly string[];
  readonly allowedProviders: readonly string[];
  readonly requireHumanApproval: boolean;
}

export interface SdkPolicyLayer {
  readonly layer: "organization" | "project" | "asset" | "task";
  readonly policy: SdkDisclosurePolicy;
}

export interface SdkPaginationQuery {
  readonly limit?: number;
  readonly cursor?: string;
}

export interface SdkRequestOptions {
  readonly idempotencyKey?: string;
  readonly timeoutMs?: number;
}

export interface GlasshouseClientOptions {
  readonly baseUrl: string;
  readonly token: string;
  readonly transport?: SdkTransport;
  readonly defaultTimeoutMs?: number;
}

export function createFetchTransport(): SdkTransport {
  return async (request) => {
    const response = await fetch(request.url, {
      method: request.method,
      headers: request.headers,
      ...(request.method === "GET" || request.method === "HEAD" ? {} : { body: Buffer.from(request.body) }),
      redirect: "error",
      signal: AbortSignal.timeout(request.timeoutMs),
    });
    const outHeaders: Record<string, string> = {};
    response.headers.forEach((value, key) => {
      outHeaders[key.toLowerCase()] = value;
    });
    const buffer = new Uint8Array(await response.arrayBuffer());
    return {
      status: response.status,
      headers: outHeaders,
      body: buffer,
    };
  };
}

export function createInProcessTransport(handler: InProcessHttpHandler): SdkTransport {
  return async (request) => {
    const parsed = new URL(request.url, "https://glasshouse.local");
    const response = await handler.handle({
      method: request.method,
      url: `${parsed.pathname}${parsed.search}`,
      headers: request.headers,
      body: request.body,
      remoteKey: "in-process-sdk",
    });
    return {
      status: response.status,
      headers: response.headers,
      body: response.body,
    };
  };
}

export class GlasshouseClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly transport: SdkTransport;
  private readonly defaultTimeoutMs: number;
  private readonly encoder = new TextEncoder();
  private readonly decoder = new TextDecoder("utf-8");

  constructor(options: GlasshouseClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.token = options.token;
    this.transport = options.transport ?? createFetchTransport();
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 15_000;
  }

  async healthz(): Promise<{ readonly status: string; readonly service: string }> {
    return this.requestJson("GET", "/healthz", undefined, undefined, false);
  }

  async readyz(): Promise<{
    readonly status: "ready" | "degraded";
    readonly checkedAt: string;
    readonly checks: readonly Record<string, unknown>[];
  }> {
    return this.requestJson("GET", "/readyz", undefined, undefined, false);
  }

  async getUiState(projectId: string): Promise<Record<string, unknown>> {
    return this.requestJson("GET", `/v1/projects/${encodeURIComponent(projectId)}/ui-state`);
  }

  async evaluatePolicyLayers(
    projectId: string,
    layers: readonly SdkPolicyLayer[],
    options?: SdkRequestOptions,
  ): Promise<{
    readonly effectivePolicy: SdkDisclosurePolicy & { readonly evaluatedLayers: readonly string[] };
  }> {
    return this.requestJson(
      "POST",
      `/v1/projects/${encodeURIComponent(projectId)}/policies/evaluate`,
      { layers },
      options,
    );
  }

  async issueToken(
    input: { readonly scopes: readonly string[]; readonly expiresInSeconds?: number; readonly expiresAt?: string },
    options?: SdkRequestOptions,
  ): Promise<{ readonly token: string; readonly scopes: readonly string[]; readonly expiresAt: string }> {
    return this.requestJson("POST", "/v1/auth/tokens", input, options);
  }

  async revokeToken(tokenId: string): Promise<{ readonly revoked: boolean; readonly tokenId: string }> {
    return this.requestJson("DELETE", `/v1/auth/tokens/${encodeURIComponent(tokenId)}`);
  }

  async listProviders(): Promise<{ readonly providers: readonly Record<string, unknown>[] }> {
    return this.requestJson("GET", "/v1/providers");
  }

  async listMembers(projectId: string): Promise<{
    readonly members: readonly { readonly userId: string; readonly role: string; readonly createdAt: string }[];
  }> {
    return this.requestJson("GET", `/v1/projects/${encodeURIComponent(projectId)}/memberships`);
  }

  async upsertMember(
    projectId: string,
    input: { readonly userId: string; readonly role: string },
    options?: SdkRequestOptions,
  ): Promise<{ readonly updated: boolean; readonly projectId: string; readonly userId: string; readonly role: string }> {
    return this.requestJson(
      "POST",
      `/v1/projects/${encodeURIComponent(projectId)}/memberships`,
      input,
      options,
    );
  }

  async uploadAsset(
    projectId: string,
    input: {
      readonly mediaType: string;
      readonly classification: string;
      readonly bytes: Uint8Array | string;
      readonly retentionDays?: number;
    },
    options?: SdkRequestOptions,
  ): Promise<Record<string, unknown>> {
    const body = typeof input.bytes === "string" ? this.encoder.encode(input.bytes) : input.bytes;
    const headers: Record<string, string> = {
      "content-type": input.mediaType,
      "x-glasshouse-classification": input.classification,
      ...(input.retentionDays === undefined
        ? {}
        : { "x-glasshouse-retention-days": String(input.retentionDays) }),
    };
    return this.requestRaw(
      "POST",
      `/v1/projects/${encodeURIComponent(projectId)}/assets`,
      body,
      headers,
      options,
    );
  }

  async listAssets(
    projectId: string,
    pagination?: SdkPaginationQuery,
  ): Promise<{ readonly assets: readonly Record<string, unknown>[]; readonly nextCursor?: string }> {
    const query = buildQuery({
      ...(pagination?.limit === undefined ? {} : { limit: String(pagination.limit) }),
      ...(pagination?.cursor === undefined ? {} : { cursor: pagination.cursor }),
    });
    return this.requestJson("GET", `/v1/projects/${encodeURIComponent(projectId)}/assets${query}`);
  }

  async getAsset(projectId: string, assetId: string): Promise<Record<string, unknown>> {
    return this.requestJson(
      "GET",
      `/v1/projects/${encodeURIComponent(projectId)}/assets/${encodeURIComponent(assetId)}`,
    );
  }

  async scanAssetVersion(
    projectId: string,
    assetId: string,
    version: number,
    options?: SdkRequestOptions,
  ): Promise<Record<string, unknown>> {
    return this.requestJson(
      "POST",
      `/v1/projects/${encodeURIComponent(projectId)}/assets/${encodeURIComponent(assetId)}/versions/${version}/scan`,
      {},
      options,
    );
  }

  async ingestAssetVersion(
    projectId: string,
    assetId: string,
    version: number,
    options?: SdkRequestOptions,
  ): Promise<Record<string, unknown>> {
    return this.requestJson(
      "POST",
      `/v1/projects/${encodeURIComponent(projectId)}/assets/${encodeURIComponent(assetId)}/versions/${version}/ingest`,
      {},
      options,
    );
  }

  async executeTask(
    projectId: string,
    input: {
      readonly operation: string;
      readonly instruction: string;
      readonly policyVersion: string;
      readonly policyLayers: readonly SdkPolicyLayer[];
      readonly assetIds?: readonly string[];
      readonly requestedDisclosure?: SdkDisclosureLevel;
      readonly minimumUnits?: number;
    },
    options?: SdkRequestOptions,
  ): Promise<Record<string, unknown>> {
    return this.requestJson(
      "POST",
      `/v1/projects/${encodeURIComponent(projectId)}/tasks/execute`,
      input,
      options,
    );
  }

  async getTaskReceipt(projectId: string, taskId: string): Promise<Record<string, unknown>> {
    return this.requestJson(
      "GET",
      `/v1/projects/${encodeURIComponent(projectId)}/tasks/${encodeURIComponent(taskId)}/receipt`,
    );
  }

  async publishPolicy(
    projectId: string,
    input: {
      readonly scopeType: "organization" | "project" | "asset" | "task";
      readonly scopeId: string;
      readonly version: string;
      readonly policy: SdkDisclosurePolicy;
    },
    options?: SdkRequestOptions,
  ): Promise<{ readonly policy: Record<string, unknown> }> {
    return this.requestJson(
      "POST",
      `/v1/projects/${encodeURIComponent(projectId)}/policies`,
      input,
      options,
    );
  }

  async listPolicies(
    projectId: string,
  ): Promise<{ readonly policies: readonly Record<string, unknown>[] }> {
    return this.requestJson("GET", `/v1/projects/${encodeURIComponent(projectId)}/policies`);
  }

  async resolveEffectivePolicy(
    projectId: string,
    scope?: { readonly assetId?: string; readonly taskId?: string },
  ): Promise<{
    readonly effectivePolicy: SdkDisclosurePolicy & { readonly evaluatedLayers: readonly string[] };
    readonly versions: readonly Record<string, unknown>[];
  }> {
    const query = buildQuery({
      effective: "true",
      ...(scope?.assetId === undefined ? {} : { assetId: scope.assetId }),
      ...(scope?.taskId === undefined ? {} : { taskId: scope.taskId }),
    });
    return this.requestJson("GET", `/v1/projects/${encodeURIComponent(projectId)}/policies${query}`);
  }

  async queryAudit(
    projectId: string,
    filter?: {
      readonly action?: string;
      readonly policyDecision?: "allow" | "deny" | "approval_required";
      readonly since?: string;
      readonly until?: string;
      readonly limit?: number;
      readonly cursor?: string;
    },
  ): Promise<{ readonly events: readonly Record<string, unknown>[]; readonly nextCursor?: string }> {
    const query = buildQuery({
      ...(filter?.action === undefined ? {} : { action: filter.action }),
      ...(filter?.policyDecision === undefined ? {} : { policyDecision: filter.policyDecision }),
      ...(filter?.since === undefined ? {} : { since: filter.since }),
      ...(filter?.until === undefined ? {} : { until: filter.until }),
      ...(filter?.limit === undefined ? {} : { limit: String(filter.limit) }),
      ...(filter?.cursor === undefined ? {} : { cursor: filter.cursor }),
    });
    return this.requestJson("GET", `/v1/projects/${encodeURIComponent(projectId)}/audit${query}`);
  }

  async executeDeletion(
    projectId: string,
    assetId: string,
    options?: SdkRequestOptions,
  ): Promise<{ readonly job: Record<string, unknown> }> {
    return this.requestJson(
      "POST",
      `/v1/projects/${encodeURIComponent(projectId)}/deletions/${encodeURIComponent(assetId)}`,
      {},
      options,
    );
  }

  async exportProjectMetadata(projectId: string): Promise<Record<string, unknown>> {
    return this.requestJson("GET", `/v1/projects/${encodeURIComponent(projectId)}/export`);
  }

  async registerWebhook(
    projectId: string,
    input: { readonly url: string; readonly events: readonly string[] },
    options?: SdkRequestOptions,
  ): Promise<{ readonly endpoint: Record<string, unknown>; readonly signingSecret: string }> {
    return this.requestJson(
      "POST",
      `/v1/projects/${encodeURIComponent(projectId)}/webhooks`,
      input,
      options,
    );
  }

  async listWebhooks(
    projectId: string,
  ): Promise<{ readonly endpoints: readonly Record<string, unknown>[] }> {
    return this.requestJson("GET", `/v1/projects/${encodeURIComponent(projectId)}/webhooks`);
  }

  private async requestJson<T>(
    method: string,
    pathAndQuery: string,
    body?: unknown,
    options?: SdkRequestOptions,
    includeAuth = true,
  ): Promise<T> {
    const rawBody = body === undefined ? new Uint8Array(0) : this.encoder.encode(JSON.stringify(body));
    const headers: Record<string, string> =
      body === undefined ? {} : { "content-type": "application/json; charset=utf-8" };
    return this.requestRaw<T>(method, pathAndQuery, rawBody, headers, options, includeAuth);
  }

  private async requestRaw<T>(
    method: string,
    pathAndQuery: string,
    body: Uint8Array,
    extraHeaders: Readonly<Record<string, string>>,
    options?: SdkRequestOptions,
    includeAuth = true,
  ): Promise<T> {
    const headers: Record<string, string> = {
      ...extraHeaders,
      ...(includeAuth ? { authorization: `Bearer ${this.token}` } : {}),
      ...(options?.idempotencyKey === undefined ? {} : { "idempotency-key": options.idempotencyKey }),
    };

    const response = await this.transport({
      method,
      url: `${this.baseUrl}${pathAndQuery}`,
      headers,
      body,
      timeoutMs: options?.timeoutMs ?? this.defaultTimeoutMs,
    });

    const text = this.decoder.decode(response.body);
    let parsed: unknown = undefined;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text) as unknown;
      } catch {
        parsed = undefined;
      }
    }

    if (response.status >= 400) {
      const errorObj =
        parsed && typeof parsed === "object" && "error" in parsed
          ? (parsed as { readonly error?: { readonly code?: unknown; readonly message?: unknown; readonly requestId?: unknown } }).error
          : undefined;
      const code = typeof errorObj?.code === "string" ? errorObj.code : `http_${response.status}`;
      const message =
        typeof errorObj?.message === "string"
          ? errorObj.message
          : `Request failed with status ${response.status}`;
      const requestId =
        typeof errorObj?.requestId === "string"
          ? errorObj.requestId
          : response.headers["x-request-id"];
      throw new GlasshouseApiError(response.status, code, message, requestId);
    }

    return parsed as T;
  }
}

function buildQuery(params: Readonly<Record<string, string>>): string {
  const entries = Object.entries(params);
  if (entries.length === 0) return "";
  const search = new URLSearchParams(entries);
  return `?${search.toString()}`;
}

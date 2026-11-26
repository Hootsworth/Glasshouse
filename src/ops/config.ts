export type DeploymentEnvironment = "development" | "staging" | "production";
export type ConfiguredDeploymentPosture =
  | "local_trusted_process"
  | "external_api"
  | "attested_confidential_compute";

export interface RuntimeConfig {
  readonly env: DeploymentEnvironment;
  readonly port: number;
  readonly publicBaseUrl: string;
  readonly deploymentPosture: ConfiguredDeploymentPosture;
  readonly allowInMemoryAdapters: boolean;
  readonly requireAttestation: boolean;
  readonly uiEnabled: boolean;
  readonly databaseUrl?: string;
  readonly kmsKeyName?: string;
  readonly objectStoreBucket?: string;
  readonly metricsBearerTokenConfigured: boolean;
  readonly maxUploadBytes: number;
  readonly requestTimeoutMs: number;
  readonly rateLimitMaxRequests: number;
  readonly rateLimitWindowMs: number;
}

export interface RedactedRuntimeConfigSummary {
  readonly env: DeploymentEnvironment;
  readonly port: number;
  readonly publicBaseUrl: string;
  readonly deploymentPosture: ConfiguredDeploymentPosture;
  readonly allowInMemoryAdapters: boolean;
  readonly requireAttestation: boolean;
  readonly uiEnabled: boolean;
  readonly databaseConfigured: boolean;
  readonly kmsConfigured: boolean;
  readonly objectStoreConfigured: boolean;
  readonly metricsBearerTokenConfigured: boolean;
  readonly maxUploadBytes: number;
  readonly requestTimeoutMs: number;
}

export class ConfigValidationError extends Error {
  readonly code = "invalid_runtime_config";

  constructor(message: string) {
    super(message);
    this.name = "ConfigValidationError";
  }
}

export function parseRuntimeConfig(
  envMap: Readonly<Record<string, string | undefined>>,
): RuntimeConfig {
  const rawEnv = (envMap.GLASSHOUSE_ENV ?? envMap.NODE_ENV ?? "development").trim().toLowerCase();
  if (rawEnv !== "development" && rawEnv !== "staging" && rawEnv !== "production") {
    throw new ConfigValidationError(`Unsupported GLASSHOUSE_ENV '${rawEnv}'`);
  }
  const env = rawEnv as DeploymentEnvironment;

  const rawPosture = (envMap.GLASSHOUSE_DEPLOYMENT_POSTURE ?? "local_trusted_process").trim();
  if (
    rawPosture !== "local_trusted_process" &&
    rawPosture !== "external_api" &&
    rawPosture !== "attested_confidential_compute"
  ) {
    throw new ConfigValidationError(`Unsupported deployment posture '${rawPosture}'`);
  }
  const deploymentPosture = rawPosture as ConfiguredDeploymentPosture;

  const port = parseIntInRange(envMap.GLASSHOUSE_PORT ?? "8443", "GLASSHOUSE_PORT", 1, 65_535);
  const maxUploadBytes = parseIntInRange(
    envMap.GLASSHOUSE_MAX_UPLOAD_BYTES ?? "10485760",
    "GLASSHOUSE_MAX_UPLOAD_BYTES",
    1024,
    26_214_400,
  );
  const requestTimeoutMs = parseIntInRange(
    envMap.GLASSHOUSE_REQUEST_TIMEOUT_MS ?? "30000",
    "GLASSHOUSE_REQUEST_TIMEOUT_MS",
    1000,
    120_000,
  );
  const rateLimitMaxRequests = parseIntInRange(
    envMap.GLASSHOUSE_RATE_LIMIT_MAX ?? "120",
    "GLASSHOUSE_RATE_LIMIT_MAX",
    1,
    100_000,
  );
  const rateLimitWindowMs = parseIntInRange(
    envMap.GLASSHOUSE_RATE_LIMIT_WINDOW_MS ?? "60000",
    "GLASSHOUSE_RATE_LIMIT_WINDOW_MS",
    1000,
    3_600_000,
  );

  const publicBaseUrl = (envMap.GLASSHOUSE_PUBLIC_BASE_URL ?? "http://127.0.0.1:8443").trim();
  let parsedBaseUrl: URL;
  try {
    parsedBaseUrl = new URL(publicBaseUrl);
  } catch {
    throw new ConfigValidationError("GLASSHOUSE_PUBLIC_BASE_URL must be a valid URL");
  }

  const allowInMemoryAdapters = parseBoolFlag(
    envMap.GLASSHOUSE_ALLOW_IN_MEMORY_ADAPTERS,
    env === "development",
  );
  const requireAttestation = parseBoolFlag(
    envMap.GLASSHOUSE_REQUIRE_ATTESTATION,
    false,
  );
  const uiEnabled = parseBoolFlag(envMap.GLASSHOUSE_UI_ENABLED, true);

  const databaseUrl = nonEmptyOrUndefined(envMap.GLASSHOUSE_DATABASE_URL);
  const kmsKeyName = nonEmptyOrUndefined(envMap.GLASSHOUSE_KMS_KEY_NAME);
  const objectStoreBucket = nonEmptyOrUndefined(envMap.GLASSHOUSE_OBJECT_STORE_BUCKET);
  const metricsBearerToken = nonEmptyOrUndefined(envMap.GLASSHOUSE_METRICS_TOKEN);

  if (requireAttestation && deploymentPosture === "local_trusted_process") {
    throw new ConfigValidationError(
      "Attestation requirement cannot be satisfied under local_trusted_process posture",
    );
  }

  if (env === "staging" || env === "production") {
    if (allowInMemoryAdapters) {
      throw new ConfigValidationError(
        `In-memory adapters cannot be enabled in ${env} environment`,
      );
    }
    if (!databaseUrl) {
      throw new ConfigValidationError(`GLASSHOUSE_DATABASE_URL is required in ${env}`);
    }
    if (!kmsKeyName) {
      throw new ConfigValidationError(`GLASSHOUSE_KMS_KEY_NAME is required in ${env}`);
    }
    if (!objectStoreBucket) {
      throw new ConfigValidationError(`GLASSHOUSE_OBJECT_STORE_BUCKET is required in ${env}`);
    }
    if (!metricsBearerToken) {
      throw new ConfigValidationError(`GLASSHOUSE_METRICS_TOKEN is required in ${env}`);
    }
  }

  if (env === "production" && parsedBaseUrl.protocol !== "https:") {
    throw new ConfigValidationError("GLASSHOUSE_PUBLIC_BASE_URL must use HTTPS in production");
  }

  return {
    env,
    port,
    publicBaseUrl: parsedBaseUrl.toString().replace(/\/+$/, ""),
    deploymentPosture,
    allowInMemoryAdapters,
    requireAttestation,
    uiEnabled,
    ...(databaseUrl === undefined ? {} : { databaseUrl }),
    ...(kmsKeyName === undefined ? {} : { kmsKeyName }),
    ...(objectStoreBucket === undefined ? {} : { objectStoreBucket }),
    metricsBearerTokenConfigured: metricsBearerToken !== undefined,
    maxUploadBytes,
    requestTimeoutMs,
    rateLimitMaxRequests,
    rateLimitWindowMs,
  };
}

export function summarizeRuntimeConfig(config: RuntimeConfig): RedactedRuntimeConfigSummary {
  return {
    env: config.env,
    port: config.port,
    publicBaseUrl: config.publicBaseUrl,
    deploymentPosture: config.deploymentPosture,
    allowInMemoryAdapters: config.allowInMemoryAdapters,
    requireAttestation: config.requireAttestation,
    uiEnabled: config.uiEnabled,
    databaseConfigured: config.databaseUrl !== undefined,
    kmsConfigured: config.kmsKeyName !== undefined,
    objectStoreConfigured: config.objectStoreBucket !== undefined,
    metricsBearerTokenConfigured: config.metricsBearerTokenConfigured,
    maxUploadBytes: config.maxUploadBytes,
    requestTimeoutMs: config.requestTimeoutMs,
  };
}

function parseBoolFlag(raw: string | undefined, defaultValue: boolean): boolean {
  if (raw === undefined) return defaultValue;
  const normalized = raw.trim().toLowerCase();
  if (normalized === "true" || normalized === "1") return true;
  if (normalized === "false" || normalized === "0") return false;
  throw new ConfigValidationError(`Invalid boolean flag value '${raw}'`);
}

function parseIntInRange(raw: string, name: string, min: number, max: number): number {
  if (!/^-?\d+$/.test(raw.trim())) {
    throw new ConfigValidationError(`${name} must be an integer`);
  }
  const value = Number.parseInt(raw.trim(), 10);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new ConfigValidationError(`${name} must be between ${min} and ${max}`);
  }
  return value;
}

function nonEmptyOrUndefined(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  return trimmed.length === 0 ? undefined : trimmed;
}

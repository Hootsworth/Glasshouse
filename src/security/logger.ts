export type LogLevel = "debug" | "info" | "warn" | "error";

export interface OperationalLogInput {
  readonly level: LogLevel;
  readonly component: string;
  readonly event: string;
  readonly requestId?: string;
  readonly organizationId?: string;
  readonly projectId?: string;
  readonly actorId?: string;
  readonly method?: string;
  readonly pathTemplate?: string;
  readonly statusCode?: number;
  readonly durationMs?: number;
  readonly errorCategory?: string;
}

export interface OperationalLogEntry {
  readonly timestamp: string;
  readonly level: LogLevel;
  readonly component: string;
  readonly event: string;
  readonly requestId?: string;
  readonly organizationId?: string;
  readonly projectId?: string;
  readonly actorId?: string;
  readonly method?: string;
  readonly pathTemplate?: string;
  readonly statusCode?: number;
  readonly durationMs?: number;
  readonly errorCategory?: string;
}

export interface LogSink {
  write(entry: OperationalLogEntry): void;
}

const VALID_LEVELS = new Set<string>(["debug", "info", "warn", "error"]);
const MAX_FIELD_LENGTH = 128;

/**
 * Construct a strictly allowlisted operational log record.
 * Arbitrary properties, query strings, control characters, and raw content are never copied.
 */
export function createOperationalLogEntry(
  input: OperationalLogInput,
  now: () => Date = () => new Date(),
): OperationalLogEntry {
  const level: LogLevel = VALID_LEVELS.has(input.level) ? input.level : "info";
  const statusCode =
    input.statusCode !== undefined &&
    Number.isInteger(input.statusCode) &&
    input.statusCode >= 100 &&
    input.statusCode <= 599
      ? input.statusCode
      : undefined;
  const durationMs =
    input.durationMs !== undefined && Number.isFinite(input.durationMs) && input.durationMs >= 0
      ? Math.round(input.durationMs)
      : undefined;

  return {
    timestamp: now().toISOString(),
    level,
    component: sanitizeLogString(input.component),
    event: sanitizeLogString(input.event),
    ...(input.requestId === undefined ? {} : { requestId: sanitizeLogString(input.requestId) }),
    ...(input.organizationId === undefined
      ? {}
      : { organizationId: sanitizeLogString(input.organizationId) }),
    ...(input.projectId === undefined ? {} : { projectId: sanitizeLogString(input.projectId) }),
    ...(input.actorId === undefined ? {} : { actorId: sanitizeLogString(input.actorId) }),
    ...(input.method === undefined ? {} : { method: sanitizeLogString(input.method).toUpperCase() }),
    ...(input.pathTemplate === undefined
      ? {}
      : { pathTemplate: sanitizePathTemplate(input.pathTemplate) }),
    ...(statusCode === undefined ? {} : { statusCode }),
    ...(durationMs === undefined ? {} : { durationMs }),
    ...(input.errorCategory === undefined
      ? {}
      : { errorCategory: sanitizeLogString(input.errorCategory) }),
  };
}

/** Test/local in-memory operational log sink. */
export class InMemoryLogSink implements LogSink {
  private readonly records: OperationalLogEntry[] = [];

  get entries(): readonly OperationalLogEntry[] {
    return this.records;
  }

  write(entry: OperationalLogEntry): void {
    this.records.push(entry);
  }
}

export interface WritableLogStream {
  write(chunk: string): unknown;
}

/** Line-delimited JSON operational log sink targeting stdout or an injected stream. */
export class JsonStreamLogSink implements LogSink {
  private readonly stream: WritableLogStream;

  constructor(stream: WritableLogStream = process.stdout) {
    this.stream = stream;
  }

  write(entry: OperationalLogEntry): void {
    this.stream.write(`${JSON.stringify(entry)}\n`);
  }
}

/** Structured operational logger enforcing allowlisted fields. */
export class OperationalLogger {
  private readonly sink: LogSink;
  private readonly now: () => Date;

  constructor(sink: LogSink, now: () => Date = () => new Date()) {
    this.sink = sink;
    this.now = now;
  }

  log(input: OperationalLogInput): void {
    this.sink.write(createOperationalLogEntry(input, this.now));
  }

  info(input: Omit<OperationalLogInput, "level">): void {
    this.log({ ...input, level: "info" });
  }

  warn(input: Omit<OperationalLogInput, "level">): void {
    this.log({ ...input, level: "warn" });
  }

  error(input: Omit<OperationalLogInput, "level">): void {
    this.log({ ...input, level: "error" });
  }
}

function sanitizeLogString(value: string): string {
  return value.replace(/[\r\n\0]/g, "").slice(0, MAX_FIELD_LENGTH);
}

function sanitizePathTemplate(value: string): string {
  const cleaned = value.replace(/[\r\n\0]/g, "");
  const queryIdx = cleaned.indexOf("?");
  const hashIdx = cleaned.indexOf("#");
  let cutAt = cleaned.length;
  if (queryIdx >= 0 && queryIdx < cutAt) cutAt = queryIdx;
  if (hashIdx >= 0 && hashIdx < cutAt) cutAt = hashIdx;
  const base = cleaned.slice(0, cutAt);
  if (/^\/[A-Za-z0-9_/:.-]{0,127}$/.test(base)) {
    return base;
  }
  return "/invalid-path-template";
}

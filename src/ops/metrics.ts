const ALLOWED_LABEL_KEYS = new Set([
  "method",
  "path_template",
  "status_class",
  "decision",
  "action",
  "check",
]);

const METRIC_NAME_REGEX = /^[a-z][a-z0-9_]{1,63}$/;

export interface ReadinessProbe {
  readonly name: string;
  readonly check: () => Promise<{ readonly ok: boolean; readonly detail: string }>;
}

export interface ReadinessCheckOutcome {
  readonly name: string;
  readonly ok: boolean;
  readonly detail: string;
  readonly durationMs: number;
}

export interface ReadinessReport {
  readonly status: "ready" | "degraded";
  readonly checkedAt: string;
  readonly checks: readonly ReadinessCheckOutcome[];
}

export class MetricsRegistry {
  private readonly counters = new Map<string, number>();
  private readonly histogramSums = new Map<string, { sumMs: number; count: number }>();

  incCounter(
    name: string,
    labels: Readonly<Record<string, string>> = {},
    delta = 1,
  ): void {
    assertValidMetricName(name);
    if (!Number.isFinite(delta) || delta < 0) {
      throw new Error("Counter delta must be a non-negative finite number");
    }
    const key = formatSeriesKey(name, labels);
    this.counters.set(key, (this.counters.get(key) ?? 0) + delta);
  }

  observeDurationMs(
    name: string,
    labels: Readonly<Record<string, string>>,
    durationMs: number,
  ): void {
    assertValidMetricName(name);
    const bounded = Number.isFinite(durationMs) && durationMs >= 0 ? durationMs : 0;
    const key = formatSeriesKey(name, labels);
    const current = this.histogramSums.get(key) ?? { sumMs: 0, count: 0 };
    this.histogramSums.set(key, {
      sumMs: current.sumMs + bounded,
      count: current.count + 1,
    });
  }

  getCounterValue(name: string, labels: Readonly<Record<string, string>> = {}): number {
    return this.counters.get(formatSeriesKey(name, labels)) ?? 0;
  }

  renderPrometheusMetrics(): string {
    const lines: string[] = [];
    for (const [series, value] of [...this.counters.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      lines.push(`${series} ${value}`);
    }
    for (const [series, summary] of [...this.histogramSums.entries()].sort((a, b) =>
      a[0].localeCompare(b[0]),
    )) {
      const splitIdx = series.indexOf("{");
      const baseName = splitIdx >= 0 ? series.slice(0, splitIdx) : series;
      const labelSuffix = splitIdx >= 0 ? series.slice(splitIdx) : "";
      lines.push(`${baseName}_sum${labelSuffix} ${summary.sumMs}`);
      lines.push(`${baseName}_count${labelSuffix} ${summary.count}`);
    }
    return lines.length === 0 ? "# no metrics recorded\n" : `${lines.join("\n")}\n`;
  }
}

export class ReadinessChecker {
  private readonly probes: readonly ReadinessProbe[];
  private readonly probeTimeoutMs: number;
  private readonly now: () => Date;

  constructor(options: {
    readonly probes: readonly ReadinessProbe[];
    readonly probeTimeoutMs?: number;
    readonly now?: () => Date;
  }) {
    this.probes = [...options.probes];
    this.probeTimeoutMs = options.probeTimeoutMs ?? 2000;
    this.now = options.now ?? (() => new Date());
  }

  async checkAll(): Promise<ReadinessReport> {
    const checks: ReadinessCheckOutcome[] = [];

    for (const probe of this.probes) {
      const startMs = Date.now();
      let outcome: { readonly ok: boolean; readonly detail: string };
      try {
        outcome = await runWithTimeout(probe.check(), this.probeTimeoutMs);
      } catch (error) {
        const isTimeout = error instanceof Error && error.message === "probe_timeout";
        outcome = {
          ok: false,
          detail: isTimeout ? "probe_timed_out" : "probe_failed",
        };
      }
      checks.push({
        name: sanitizeValue(probe.name),
        ok: outcome.ok,
        detail: sanitizeValue(outcome.detail),
        durationMs: Math.max(0, Date.now() - startMs),
      });
    }

    const allHealthy = checks.every((item) => item.ok);
    return {
      status: allHealthy ? "ready" : "degraded",
      checkedAt: this.now().toISOString(),
      checks,
    };
  }
}

async function runWithTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error("probe_timeout")), timeoutMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

function assertValidMetricName(name: string): void {
  if (!METRIC_NAME_REGEX.test(name)) {
    throw new Error(`Invalid metric name '${name}'`);
  }
}

function formatSeriesKey(name: string, labels: Readonly<Record<string, string>>): string {
  const entries = Object.entries(labels);
  if (entries.length === 0) return name;
  const formatted = entries
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([key, value]) => {
      if (!ALLOWED_LABEL_KEYS.has(key)) {
        throw new Error(`Disallowed metric label '${key}'`);
      }
      return `${key}="${sanitizeValue(value).replace(/"/g, "'")}"`;
    });
  return `${name}{${formatted.join(",")}}`;
}

function sanitizeValue(raw: string): string {
  return raw.replace(/[\r\n\0\\]/g, "").slice(0, 96);
}

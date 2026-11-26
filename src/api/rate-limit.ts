export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly resetAtMs: number;
  readonly retryAfterSeconds?: number;
}

export interface RateLimiter {
  check(key: string, nowMs?: number): Promise<RateLimitDecision>;
}

export interface InMemoryRateLimiterOptions {
  readonly maxRequests: number;
  readonly windowMs: number;
  readonly maxTrackedKeys?: number;
}

interface Bucket {
  count: number;
  resetAtMs: number;
}

/**
 * Bounded in-memory fixed-window rate limiter for single-process local/test use.
 * Distributed production deployments should back RateLimiter with a shared store.
 */
export class InMemoryRateLimiter implements RateLimiter {
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly maxTrackedKeys: number;
  private readonly buckets = new Map<string, Bucket>();

  constructor(options: InMemoryRateLimiterOptions) {
    if (!Number.isInteger(options.maxRequests) || options.maxRequests < 1) {
      throw new Error("RateLimiter maxRequests must be a positive integer");
    }
    if (!Number.isInteger(options.windowMs) || options.windowMs < 100) {
      throw new Error("RateLimiter windowMs must be at least 100 ms");
    }
    const maxTrackedKeys = options.maxTrackedKeys ?? 10_000;
    if (!Number.isInteger(maxTrackedKeys) || maxTrackedKeys < 1) {
      throw new Error("RateLimiter maxTrackedKeys must be a positive integer");
    }

    this.maxRequests = options.maxRequests;
    this.windowMs = options.windowMs;
    this.maxTrackedKeys = maxTrackedKeys;
  }

  async check(key: string, nowMs = Date.now()): Promise<RateLimitDecision> {
    const normalizedKey = key.slice(0, 128);
    const existing = this.buckets.get(normalizedKey);

    if (!existing || nowMs >= existing.resetAtMs) {
      if (!existing && this.buckets.size >= this.maxTrackedKeys) {
        this.prune(nowMs);
      }
      const resetAtMs = nowMs + this.windowMs;
      this.buckets.set(normalizedKey, { count: 1, resetAtMs });
      return {
        allowed: true,
        remaining: this.maxRequests - 1,
        resetAtMs,
      };
    }

    if (existing.count >= this.maxRequests) {
      return {
        allowed: false,
        remaining: 0,
        resetAtMs: existing.resetAtMs,
        retryAfterSeconds: Math.max(1, Math.ceil((existing.resetAtMs - nowMs) / 1000)),
      };
    }

    existing.count += 1;
    return {
      allowed: true,
      remaining: this.maxRequests - existing.count,
      resetAtMs: existing.resetAtMs,
    };
  }

  private prune(nowMs: number): void {
    for (const [key, bucket] of this.buckets.entries()) {
      if (nowMs >= bucket.resetAtMs) {
        this.buckets.delete(key);
      }
    }
    while (this.buckets.size >= this.maxTrackedKeys) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey === undefined) break;
      this.buckets.delete(oldestKey);
    }
  }
}

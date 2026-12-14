import { systemClock, type Clock } from "../internal/clock.js";
import { MAX_RATE_LIMIT_PER_MINUTE } from "./jwt.js";

/**
 * Per-identity request budgets for the management API.
 *
 * The failed-authentication throttle in the server stops somebody guessing keys. This stops
 * somebody *holding* one from using it without limit: a reporting job stuck in a loop, a
 * dashboard opened on forty screens, a leaked key being drained. Each admitted identity (a
 * key's name, a token's subject, the client certificate) has a token bucket that holds one
 * minute's allowance and refills evenly; each tenant a key or token is bound to can have a
 * bucket of its own on top, shared by every identity bound to it, so one customer's staff
 * cannot between them take the API away from the others.
 *
 * Buckets are kept for identities that authenticated, so the set is as large as the set of
 * keys and token subjects in use, and is bounded anyway (`MAX_RATE_BUCKETS`), least recently
 * used first. A bucket that is dropped and recreated starts full: the bound trades a little
 * leniency for memory, never the other way round.
 *
 * @experimental
 */

/**
 * Most buckets held at once.
 *
 * @experimental
 */
export const MAX_RATE_BUCKETS = 10_000;

interface Bucket {
  tokens: number;
  updated: number;
  /** The capacity, in requests: one minute's allowance. */
  capacity: number;
}

/** @experimental */
export interface ManagementRateLimitOptions {
  /** Requests per minute for an identity with no limit of its own. 0: unlimited. */
  perMinute: number;
  /** Requests per minute per tenant, across every identity bound to it. 0: unlimited. */
  tenantPerMinute?: number;
  /** Ceiling on buckets. Default `MAX_RATE_BUCKETS`. */
  maxBuckets?: number;
  clock?: Clock;
}

/** @experimental */
export type RateDecision = { ok: true } | { ok: false; retryAfterSeconds: number; limit: "identity" | "tenant" };

/** @experimental */
export class ManagementRateLimiter {
  private readonly buckets = new Map<string, Bucket>();
  private readonly perMinute: number;
  private readonly tenantPerMinute: number;
  private readonly maxBuckets: number;
  private readonly clock: Clock;

  constructor(options: ManagementRateLimitOptions) {
    for (const [name, value] of [
      ["rate_limit", options.perMinute],
      ["tenant_rate_limit", options.tenantPerMinute ?? 0],
    ] as const) {
      if (!Number.isInteger(value) || value < 0 || value > MAX_RATE_LIMIT_PER_MINUTE) throw new Error(`management ${name} must be a whole number from 0 to ${MAX_RATE_LIMIT_PER_MINUTE}, got ${value}`);
    }
    this.perMinute = options.perMinute;
    this.tenantPerMinute = options.tenantPerMinute ?? 0;
    this.maxBuckets = Math.max(1, options.maxBuckets ?? MAX_RATE_BUCKETS);
    this.clock = options.clock ?? systemClock;
  }

  /** True when no limit can ever apply: no default, no tenant limit. Per-identity limits may still. */
  get idle(): boolean {
    return this.perMinute === 0 && this.tenantPerMinute === 0;
  }

  /** Buckets held now. */
  get size(): number {
    return this.buckets.size;
  }

  /**
   * Spends one request for `identity` and each of its `tenants`, or says how long to wait.
   * Nothing is spent unless every bucket involved has a request left, so a refusal for the
   * tenant does not also cost the identity.
   *
   * `perMinute` is the identity's own limit: undefined takes the default, 0 is unlimited.
   */
  take(identity: string, perMinute: number | undefined, tenants?: ReadonlySet<string>): RateDecision {
    const now = this.clock.now();
    const own = perMinute ?? this.perMinute;
    const involved: Array<{ bucket: Bucket; limit: "identity" | "tenant" }> = [];
    if (own > 0) involved.push({ bucket: this.bucket(`id:${identity}`, own, now), limit: "identity" });
    if (this.tenantPerMinute > 0) for (const tenant of tenants ?? []) involved.push({ bucket: this.bucket(`tenant:${tenant}`, this.tenantPerMinute, now), limit: "tenant" });
    let wait = 0;
    let limit: "identity" | "tenant" = "identity";
    for (const { bucket, limit: which } of involved) {
      if (bucket.tokens >= 1) continue;
      const seconds = ((1 - bucket.tokens) * 60) / bucket.capacity;
      if (seconds > wait) {
        wait = seconds;
        limit = which;
      }
    }
    if (wait > 0) return { ok: false, retryAfterSeconds: Math.max(1, Math.ceil(wait)), limit };
    for (const { bucket } of involved) bucket.tokens -= 1;
    return { ok: true };
  }

  /** The bucket for a key, refilled to now, created full, and marked most recently used. */
  private bucket(key: string, capacity: number, now: number): Bucket {
    let bucket = this.buckets.get(key);
    if (bucket === undefined) {
      bucket = { tokens: capacity, updated: now, capacity };
    } else {
      this.buckets.delete(key);
      // A limit changed by a reload takes effect at once, without granting a fresh minute.
      if (bucket.capacity !== capacity) {
        bucket.tokens = Math.min(bucket.tokens, capacity);
        bucket.capacity = capacity;
      }
      const elapsed = Math.max(0, now - bucket.updated);
      bucket.tokens = Math.min(capacity, bucket.tokens + (elapsed * capacity) / 60_000);
      bucket.updated = now;
    }
    this.buckets.set(key, bucket);
    while (this.buckets.size > this.maxBuckets) {
      const oldest = this.buckets.keys().next().value;
      if (oldest === undefined) break;
      this.buckets.delete(oldest);
    }
    return bucket;
  }
}

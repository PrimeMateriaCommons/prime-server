/**
 * Sovereign mail rate limiter (E7).
 *
 * Per-address and per-IP token bucket rate limiting for `/avmail/relay`,
 * `/avmail/inbox/*`, and `/api/mail/deliver`.
 */

export interface RateLimitConfig {
  /** Maximum tokens in the bucket (burst capacity). */
  capacity: number;
  /** Tokens refilled per second. */
  refillPerSec: number;
}

interface Bucket {
  tokens: number;
  lastRefillMs: number;
}

export class TokenBucketLimiter {
  private readonly capacity: number;
  private readonly refillPerSec: number;
  private readonly buckets = new Map<string, Bucket>();

  constructor(config: RateLimitConfig = { capacity: 20, refillPerSec: 2 }) {
    this.capacity = config.capacity;
    this.refillPerSec = config.refillPerSec;
  }

  /**
   * Attempt to consume `cost` tokens for `key`.
   * Returns `{ allowed: true, remaining }` or `{ allowed: false, retryAfterMs }`.
   */
  consume(
    key: string,
    cost = 1,
    nowMs = Date.now(),
  ): { allowed: true; remaining: number } | { allowed: false; retryAfterMs: number } {
    let bucket = this.buckets.get(key);
    if (!bucket) {
      bucket = { tokens: this.capacity, lastRefillMs: nowMs };
      this.buckets.set(key, bucket);
    } else {
      const elapsedSec = Math.max(0, (nowMs - bucket.lastRefillMs) / 1000);
      bucket.tokens = Math.min(this.capacity, bucket.tokens + elapsedSec * this.refillPerSec);
      bucket.lastRefillMs = nowMs;
    }

    if (bucket.tokens >= cost) {
      bucket.tokens -= cost;
      return { allowed: true, remaining: Math.floor(bucket.tokens) };
    }

    const deficit = cost - bucket.tokens;
    const retryAfterMs = Math.ceil((deficit / this.refillPerSec) * 1000);
    return { allowed: false, retryAfterMs };
  }

  /** Reset all buckets (useful for tests). */
  reset(): void {
    this.buckets.clear();
  }
}

export const defaultIpLimiter = new TokenBucketLimiter({ capacity: 60, refillPerSec: 5 });
export const defaultAddressLimiter = new TokenBucketLimiter({ capacity: 30, refillPerSec: 2 });

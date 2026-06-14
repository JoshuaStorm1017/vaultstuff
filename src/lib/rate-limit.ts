/**
 * A tiny in-memory token-bucket rate limiter, keyed by client IP + bucket name.
 * It exists to blunt brute-force id enumeration on read and spam on create — not
 * as a hard security boundary (a serious deployment puts a real limiter at the
 * edge). It needs no external store, matching the suite's zero-credentials rule.
 *
 * Process-local: fine for the single-node, self-hosted target. Resets on restart.
 */

type Bucket = { tokens: number; updatedAt: number };

const buckets = new Map<string, Bucket>();

// Periodically evict stale buckets so the map can't grow without bound.
let lastSweep = 0;
function sweep(now: number) {
  if (now - lastSweep < 60_000) return;
  lastSweep = now;
  for (const [k, b] of buckets) {
    if (now - b.updatedAt > 600_000) buckets.delete(k);
  }
}

/**
 * @returns true if the action is allowed (a token was available), false if the
 *          caller is over their limit for this bucket.
 */
export function rateLimit(
  key: string,
  opts: { capacity: number; refillPerSec: number }
): boolean {
  const now = Date.now();
  sweep(now);
  const b = buckets.get(key) ?? { tokens: opts.capacity, updatedAt: now };
  // Refill based on elapsed time, capped at capacity.
  const elapsedSec = (now - b.updatedAt) / 1000;
  b.tokens = Math.min(opts.capacity, b.tokens + elapsedSec * opts.refillPerSec);
  b.updatedAt = now;
  if (b.tokens < 1) {
    buckets.set(key, b);
    return false;
  }
  b.tokens -= 1;
  buckets.set(key, b);
  return true;
}

/** Best-effort client IP from common proxy headers (self-host friendly). */
export function clientIp(req: Request): string {
  const xff = req.headers.get("x-forwarded-for");
  if (xff) return xff.split(",")[0]!.trim();
  return req.headers.get("x-real-ip") ?? "local";
}

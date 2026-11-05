import type { Context, MiddlewareHandler } from "hono";

export interface RateLimitOptions {
  windowMs: number;
  max: number;
  keyPrefix?: string;
}

interface Bucket {
  count: number;
  resetAt: number;
}

function clientKey(context: Context, prefix: string): string {
  const forwarded = context.req.header("x-forwarded-for");
  const ip =
    forwarded?.split(",")[0]?.trim() ||
    context.req.header("x-real-ip") ||
    "unknown";

  return `${prefix}:${ip}`;
}

export function createRateLimiter(options: RateLimitOptions): MiddlewareHandler {
  const windowMs = Math.max(1_000, Math.trunc(options.windowMs));
  const max = Math.max(1, Math.trunc(options.max));
  const prefix = options.keyPrefix ?? "default";
  const buckets = new Map<string, Bucket>();

  const cleanup = (now: number): void => {
    if (buckets.size < 5_000) {
      return;
    }
    for (const [key, bucket] of buckets) {
      if (bucket.resetAt <= now) {
        buckets.delete(key);
      }
    }
  };

  return async (context, next) => {
    const now = Date.now();
    const key = clientKey(context, prefix);
    const current = buckets.get(key);
    const bucket =
      current && current.resetAt > now
        ? current
        : { count: 0, resetAt: now + windowMs };

    bucket.count += 1;
    buckets.set(key, bucket);
    cleanup(now);

    if (bucket.count > max) {
      const retryAfter = Math.max(
        1,
        Math.ceil((bucket.resetAt - now) / 1_000),
      );
      context.header("Retry-After", String(retryAfter));
      return context.json({ error: "rate_limited" }, 429);
    }

    await next();
  };
}

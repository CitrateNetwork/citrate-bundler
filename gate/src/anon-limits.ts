/**
 * Rate limits with exponential lockout for ANONYMOUS callers (owner decision 2026-12-09T20:09Z).
 *
 * Same rule as the sponsor service's limiter (sponsor/src/limits.ts `hitRate`), in the gate's own
 * Redis namespace: fixed windows (INCR + EXPIRE); the first request over a window earns a strike
 * and locks the id out for base * 2^(strikes-1) seconds, capped; strikes decay after a quiet day.
 * While locked out every request is refused with the time left, before any other work.
 *
 * Every Redis error refuses (fail closed): a broken limiter must not open the anonymous path.
 */

export interface AnonLimitsRedis {
  incr(key: string): Promise<number>;
  expire(key: string, seconds: number): Promise<number>;
  set(key: string, value: string, mode: 'EX', seconds: number): Promise<unknown>;
  ttl(key: string): Promise<number>;
}

export interface AnonRateRule {
  limit: number;
  windowSec: number;
  backoffBaseSec: number;
  backoffMaxSec: number;
}

export type AnonLimitResult =
  | { ok: true }
  | { ok: false; retryAfterSec: number; reason: 'rate_limited' | 'locked_out' | 'limiter_unavailable' };

const PREFIX = 'bundler:anon:';
const STRIKE_TTL_SEC = 24 * 3600;

export async function hitAnonRate(
  redis: AnonLimitsRedis,
  bucket: 'ip' | 'account',
  id: string,
  rule: AnonRateRule,
  nowMs: number = Date.now(),
): Promise<AnonLimitResult> {
  const lockKey = `${PREFIX}lock:${bucket}:${id}`;
  try {
    const left = await redis.ttl(lockKey);
    if (left > 0) return { ok: false, retryAfterSec: left, reason: 'locked_out' };
    const window = Math.floor(nowMs / (rule.windowSec * 1000));
    const key = `${PREFIX}rl:${bucket}:${id}:${window}`;
    const used = await redis.incr(key);
    if (used === 1) await redis.expire(key, rule.windowSec * 2);
    if (used <= rule.limit) return { ok: true };
    if (used === rule.limit + 1) {
      const strikeKey = `${PREFIX}strike:${bucket}:${id}`;
      const strikes = await redis.incr(strikeKey);
      await redis.expire(strikeKey, STRIKE_TTL_SEC);
      const lock = Math.min(rule.backoffMaxSec, rule.backoffBaseSec * 2 ** Math.min(strikes - 1, 30));
      await redis.set(lockKey, String(strikes), 'EX', lock);
      return { ok: false, retryAfterSec: lock, reason: 'locked_out' };
    }
    const windowLeft = rule.windowSec - Math.floor((nowMs / 1000) % rule.windowSec);
    return { ok: false, retryAfterSec: windowLeft, reason: 'rate_limited' };
  } catch {
    return { ok: false, retryAfterSec: 60, reason: 'limiter_unavailable' };
  }
}

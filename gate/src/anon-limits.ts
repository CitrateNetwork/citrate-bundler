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
  bucket: 'ip' | 'account' | 'est_ip',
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

/**
 * A plain fixed window with NO strike and NO lockout (REVIEWER-C3 C3-1): what a caller can spend
 * here can never escalate into a lockout of anyone, so it is safe to key by data an attacker
 * knows (a member's sender address), scoped to the caller's IP bucket.
 */
export async function hitWindow(
  redis: AnonLimitsRedis,
  bucket: 'est_sender',
  id: string,
  limit: number,
  windowSec: number,
  nowMs: number = Date.now(),
): Promise<AnonLimitResult> {
  try {
    const window = Math.floor(nowMs / (windowSec * 1000));
    const key = `${PREFIX}win:${bucket}:${id}:${window}`;
    const used = await redis.incr(key);
    if (used === 1) await redis.expire(key, windowSec * 2);
    if (used <= limit) return { ok: true };
    return { ok: false, retryAfterSec: windowSec - Math.floor((nowMs / 1000) % windowSec), reason: 'rate_limited' };
  } catch {
    return { ok: false, retryAfterSec: 60, reason: 'limiter_unavailable' };
  }
}

/**
 * The anonymous per-IP bucket id: an IPv4 address as is, an IPv6 address by its /64 (one
 * subscriber usually holds a whole /64, so per-address buckets would be free to multiply).
 * IPv4-mapped IPv6 counts as the IPv4 address. Anything unparsable is used verbatim.
 */
export function ipBucket(ip: string): string {
  const t = ip.trim().toLowerCase();
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(t);
  if (mapped) return mapped[1] as string;
  if (!t.includes(':')) return t;
  const noZone = t.split('%')[0] as string;
  const halves = noZone.split('::');
  if (halves.length > 2) return t;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (tail.length && /\./.test(tail[tail.length - 1] as string)) return t; // embedded IPv4 tail: leave verbatim
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? head.length !== 8 : missing < 1) return t;
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return t;
  return `${groups.slice(0, 4).map((g) => g.padStart(4, '0')).join(':')}::/64`;
}

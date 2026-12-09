/**
 * Abuse limits for the sponsorship service (sponsorship policy rules 3 and 4).
 *
 * Rate limits (per account and per IP): fixed windows in Redis (INCR + EXPIRE). A caller who
 * goes over its window earns a strike and is locked out for base * 2^(strikes-1) seconds,
 * capped; strikes decay after a quiet day. While locked out every request is refused with the
 * time left, before any work is done.
 *
 * Daily budget: the sum of `maxCost` of every op the service signed in the UTC day, counted in
 * gwei (ceil) so a Redis 64-bit counter covers any realistic budget. The cost is reserved
 * BEFORE signing (INCRBY) and released if the reservation overshoots or the signing fails, so
 * concurrent requests can never commit more than the cap. maxCost is the EntryPoint's upper
 * bound for the op, so the budget is conservative.
 *
 * Every Redis error refuses (fail closed): a broken limiter must not turn the paymaster
 * deposit into an open tap.
 */

export interface LimitsRedis {
  incr(key: string): Promise<number>;
  incrby(key: string, n: number): Promise<number>;
  decrby(key: string, n: number): Promise<number>;
  expire(key: string, seconds: number): Promise<number>;
  set(key: string, value: string, mode: 'EX', seconds: number): Promise<unknown>;
  ttl(key: string): Promise<number>;
  get(key: string): Promise<string | null>;
}

export interface RateRule {
  /** Requests allowed per window. */
  limit: number;
  windowSec: number;
}

export interface BackoffRule {
  baseSec: number;
  maxSec: number;
}

export type LimitResult = { ok: true } | { ok: false; retryAfterSec: number; reason: 'rate_limited' | 'locked_out' | 'limiter_unavailable' };

const PREFIX = 'sponsor:';
const STRIKE_TTL_SEC = 24 * 3600;

export async function hitRate(
  redis: LimitsRedis,
  bucket: string,
  id: string,
  rule: RateRule,
  backoff: BackoffRule,
  nowMs: number = Date.now(),
): Promise<LimitResult> {
  const lockKey = `${PREFIX}lock:${bucket}:${id}`;
  try {
    const left = await redis.ttl(lockKey);
    if (left > 0) return { ok: false, retryAfterSec: left, reason: 'locked_out' };
    const window = Math.floor(nowMs / (rule.windowSec * 1000));
    const key = `${PREFIX}rl:${bucket}:${id}:${window}`;
    const used = await redis.incr(key);
    if (used === 1) await redis.expire(key, rule.windowSec * 2);
    if (used <= rule.limit) return { ok: true };
    // Over the window: one strike per excursion (the first refused request), exponential lockout.
    if (used === rule.limit + 1) {
      const strikeKey = `${PREFIX}strike:${bucket}:${id}`;
      const strikes = await redis.incr(strikeKey);
      await redis.expire(strikeKey, STRIKE_TTL_SEC);
      const lock = Math.min(backoff.maxSec, backoff.baseSec * 2 ** Math.min(strikes - 1, 30));
      await redis.set(lockKey, String(strikes), 'EX', lock);
      return { ok: false, retryAfterSec: lock, reason: 'locked_out' };
    }
    const windowLeft = rule.windowSec - Math.floor((nowMs / 1000) % rule.windowSec);
    return { ok: false, retryAfterSec: windowLeft, reason: 'rate_limited' };
  } catch {
    return { ok: false, retryAfterSec: 60, reason: 'limiter_unavailable' };
  }
}

const GWEI = 1_000_000_000n;

export function weiToGweiCeil(wei: bigint): number {
  const g = (wei + GWEI - 1n) / GWEI;
  if (g > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('amount too large for the budget counter');
  return Number(g);
}

export function utcDay(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 10).replace(/-/g, '');
}

export interface BudgetReservation {
  release(): Promise<void>;
}

export type BudgetResult =
  | { ok: true; reservation: BudgetReservation }
  | { ok: false; reason: 'daily_budget_spent' | 'limiter_unavailable' };

/** Reserve `costWei` against today's budget of `capWei`. */
export async function reserveBudget(
  redis: LimitsRedis,
  costWei: bigint,
  capWei: bigint,
  nowMs: number = Date.now(),
): Promise<BudgetResult> {
  const key = `${PREFIX}budget:${utcDay(nowMs)}`;
  let n: number;
  let cap: number;
  try {
    n = weiToGweiCeil(costWei);
    cap = Math.floor(Number(capWei / GWEI));
  } catch {
    return { ok: false, reason: 'daily_budget_spent' };
  }
  try {
    const total = await redis.incrby(key, n);
    if (total === n) await redis.expire(key, 2 * 24 * 3600);
    if (total > cap) {
      await redis.decrby(key, n);
      return { ok: false, reason: 'daily_budget_spent' };
    }
  } catch {
    return { ok: false, reason: 'limiter_unavailable' };
  }
  let released = false;
  return {
    ok: true,
    reservation: {
      async release() {
        if (released) return;
        released = true;
        try {
          await redis.decrby(key, n);
        } catch {
          // A lost release only makes the day's budget tighter (fail safe).
        }
      },
    },
  };
}

/** Today's spent budget in wei (gwei-rounded), for /healthz. */
export async function budgetUsedWei(redis: LimitsRedis, nowMs: number = Date.now()): Promise<bigint> {
  const v = await redis.get(`${PREFIX}budget:${utcDay(nowMs)}`);
  return v ? BigInt(v) * GWEI : 0n;
}

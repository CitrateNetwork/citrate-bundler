import { describe, expect, it } from 'vitest';

import { loadConfig } from '../src/config.js';
import { budgetUsedWei, hitRate, reserveBudget, utcDay, weiToGweiCeil, type LimitsRedis } from '../src/limits.js';
import { baseEnv, memRedis } from './helpers.js';

const rule = { limit: 2, windowSec: 60 };
const backoff = { baseSec: 10, maxSec: 100 };
const T0 = Date.UTC(2026, 11, 9, 8, 0, 0);

describe('rate limits with exponential lockout', () => {
  it('allows the window, then locks out with a doubling, capped penalty', async () => {
    const r = memRedis();
    expect((await hitRate(r, 'ip', 'a', rule, backoff, T0)).ok).toBe(true);
    expect((await hitRate(r, 'ip', 'a', rule, backoff, T0)).ok).toBe(true);
    const first = await hitRate(r, 'ip', 'a', rule, backoff, T0);
    expect(first).toEqual({ ok: false, retryAfterSec: 10, reason: 'locked_out' });
    // Still locked: refused before counting.
    const again = await hitRate(r, 'ip', 'a', rule, backoff, T0);
    expect(again.ok).toBe(false);
    expect(again.ok ? '' : again.reason).toBe('locked_out');
    // Another identity is unaffected.
    expect((await hitRate(r, 'ip', 'b', rule, backoff, T0)).ok).toBe(true);
  });

  it('the second excursion locks twice as long, never past the cap', async () => {
    const r = memRedis();
    const strikes: number[] = [];
    for (let k = 0; k < 6; k++) {
      await r.flushall();
      // keep the strike counter: re-seed it as the decayed state would be
      await (r as unknown as { set(k: string, v: string): Promise<unknown> }).set('sponsor:strike:ip:c', String(k));
      const t = T0 + k * 3600_000;
      await hitRate(r, 'ip', 'c', rule, backoff, t);
      await hitRate(r, 'ip', 'c', rule, backoff, t);
      const res = await hitRate(r, 'ip', 'c', rule, backoff, t);
      strikes.push(res.ok ? 0 : res.retryAfterSec);
    }
    expect(strikes).toEqual([10, 20, 40, 80, 100, 100]);
  });

  it('fails closed when Redis errors', async () => {
    const broken = new Proxy({}, { get: () => async () => { throw new Error('down'); } }) as LimitsRedis;
    const res = await hitRate(broken, 'ip', 'a', rule, backoff, T0);
    expect(res.ok ? '' : res.reason).toBe('limiter_unavailable');
    const b = await reserveBudget(broken, 1n, 10n ** 18n, T0);
    expect(b.ok ? '' : b.reason).toBe('limiter_unavailable');
  });
});

describe('daily budget', () => {
  const GWEI = 1_000_000_000n;
  it('reserves up to the cap and never past it', async () => {
    const r = memRedis();
    const cap = 10n * GWEI;
    const a = await reserveBudget(r, 6n * GWEI, cap, T0);
    expect(a.ok).toBe(true);
    const b = await reserveBudget(r, 5n * GWEI, cap, T0);
    expect(b.ok ? '' : b.reason).toBe('daily_budget_spent');
    expect(await budgetUsedWei(r, T0)).toBe(6n * GWEI);
    const c = await reserveBudget(r, 4n * GWEI, cap, T0);
    expect(c.ok).toBe(true);
    expect(await budgetUsedWei(r, T0)).toBe(10n * GWEI);
  });

  it('a released reservation returns to the budget once', async () => {
    const r = memRedis();
    const a = await reserveBudget(r, 3n * GWEI, 10n * GWEI, T0);
    if (!a.ok) throw new Error('expected a reservation');
    await a.reservation.release();
    await a.reservation.release();
    expect(await budgetUsedWei(r, T0)).toBe(0n);
  });

  it('rounds up to whole gwei and resets per UTC day', async () => {
    expect(weiToGweiCeil(1n)).toBe(1);
    expect(weiToGweiCeil(GWEI)).toBe(1);
    expect(weiToGweiCeil(GWEI + 1n)).toBe(2);
    expect(utcDay(T0)).toBe('20261209');
    const r = memRedis();
    expect((await reserveBudget(r, 10n * GWEI, 10n * GWEI, T0)).ok).toBe(true);
    expect((await reserveBudget(r, GWEI, 10n * GWEI, T0)).ok).toBe(false);
    expect((await reserveBudget(r, GWEI, 10n * GWEI, T0 + 24 * 3600_000)).ok).toBe(true);
  });
});

describe('config (fail closed)', () => {
  it('loads the full policy', () => {
    const c = loadConfig(baseEnv());
    expect(c.allowRules).toHaveLength(3);
    expect(c.rpcTls).toBe('required');
    expect(c.pmVerificationGas).toBe(150_000n);
  });

  it.each([
    ['PAYMASTER_ADDRESS', undefined],
    ['PAYMASTER_ADDRESS', '0x0000000000000000000000000000000000000000'],
    ['PQ_ACCOUNT_FACTORY', 'nope'],
    ['PAYMASTER_SPONSOR_SEED_FILE', ''],
    ['SPONSOR_ALLOW_RULES', '[]'],
    ['SPONSOR_DAILY_BUDGET_WEI', undefined],
    ['SPONSOR_DAILY_BUDGET_WEI', '0'],
    ['SPONSOR_DEPOSIT_FLOOR_WEI', '1e18'],
    ['SPONSOR_MAX_COST_PER_OP_WEI', (10n ** 19n).toString()],
    ['PAYMASTER_CHAIN_ID', '0'],
    ['PAYMASTER_RPC_TLS', 'off'],
    ['SPONSOR_VALIDITY_SEC', '7200'],
    ['SPONSOR_REDIS_URL', undefined],
  ])('refuses %s=%s', (k, v) => {
    expect(() => loadConfig(baseEnv({ [k]: v }))).toThrow(/Refusing to start/);
  });

  it('production refuses the non-PQ TLS fallback and plain http', () => {
    expect(() => loadConfig(baseEnv({ NODE_ENV: 'production', PAYMASTER_RPC_TLS: 'preferred' }))).toThrow(/required in production/);
    expect(() => loadConfig(baseEnv({ NODE_ENV: 'production', PAYMASTER_RPC_ALLOW_PLAINTEXT_LOCAL: 'true' }))).toThrow(
      /refused in production/,
    );
    expect(loadConfig(baseEnv({ NODE_ENV: 'production' })).production).toBe(true);
  });
});

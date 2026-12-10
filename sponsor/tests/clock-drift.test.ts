/**
 * REVIEWER-C2 on #21: an optional limit on how far the chain clock may be from the host clock.
 * Signing follows chain time (the paymaster checks block.timestamp); a large gap means a stalled
 * or wrong chain (or a wrong host clock), so with SPONSOR_MAX_CHAIN_CLOCK_DRIFT_SEC set the sponsor
 * refuses to sign and /healthz degrades. Unset: no limit (devnets whose clock runs on a slot grid).
 */
import { describe, expect, it } from 'vitest';
import { toHex } from 'viem';

import { loadConfig } from '../src/config.js';
import { createLogger } from '../src/log.js';
import { health } from '../src/server.js';
import { createSponsor, SponsorError } from '../src/sponsor.js';
import { baseEnv, CHAIN_ID, ENTRY_POINT, FakeChain, memRedis, rpcOp, testConfig, testKey, KYC_VERIFIED } from './helpers.js';

const WALL = Date.UTC(2026, 11, 9, 8, 0, 0);
const CID = toHex(CHAIN_ID);

function setup(drift: bigint, limit?: string) {
  const key = testKey();
  const chain = new FakeChain(key);
  chain.chainTime = BigInt(WALL / 1000) + drift;
  const config = testConfig(limit === undefined ? {} : { SPONSOR_MAX_CHAIN_CLOCK_DRIFT_SEC: limit });
  const redis = memRedis();
  const log = createLogger(() => {});
  const sponsor = createSponsor({ kyc: KYC_VERIFIED, config, key, chain, redis, log, now: () => WALL });
  return { sponsor, chain, config, key, redis, log };
}

describe('chain-vs-host clock drift limit', () => {
  it('is off by default (a devnet slot clock may run far from the host)', async () => {
    const { sponsor } = setup(-30n * 86_400n);
    await expect(sponsor.sign([rpcOp(), ENTRY_POINT, CID, {}], 'ip')).resolves.toBeDefined();
  });

  it('refuses beyond the limit in either direction, signs within it', async () => {
    await expect(setup(301n, '300').sponsor.sign([rpcOp(), ENTRY_POINT, CID, {}], 'ip')).rejects.toMatchObject({
      reason: 'chain_clock_drift',
    });
    await expect(setup(-301n, '300').sponsor.sign([rpcOp(), ENTRY_POINT, CID, {}], 'ip')).rejects.toBeInstanceOf(SponsorError);
    await expect(setup(300n, '300').sponsor.sign([rpcOp(), ENTRY_POINT, CID, {}], 'ip')).resolves.toBeDefined();
  });

  it('degrades /healthz when over the limit', async () => {
    const s = setup(3_600n, '300');
    const h = await health({ ...s, sponsor: s.sponsor, now: () => WALL });
    expect(h.ok).toBe(false);
    expect(h.checks.clockDriftSec).toBe('3600');
  });

  it('the limit must be a sane positive integer', () => {
    expect(() => loadConfig(baseEnv({ SPONSOR_MAX_CHAIN_CLOCK_DRIFT_SEC: '0' }))).toThrow();
    expect(() => loadConfig(baseEnv({ SPONSOR_MAX_CHAIN_CLOCK_DRIFT_SEC: 'x' }))).toThrow();
    expect(loadConfig(baseEnv({ SPONSOR_MAX_CHAIN_CLOCK_DRIFT_SEC: '300' })).maxChainClockDriftSec).toBe(300);
    expect(loadConfig(baseEnv()).maxChainClockDriftSec).toBeNull();
  });
});

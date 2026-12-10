/**
 * The paymaster checks validUntil / validAfter against block.timestamp, so the sponsor's window
 * must come from the chain's clock, not the host's: on a chain whose time differs from the host
 * (found on a node devnet whose block time ran ~11 months behind wall clock: every sponsorship
 * was "AA32 paymaster expired or not due"), a wall-clock window can never validate.
 */
import { describe, expect, it } from 'vitest';
import { slice, toHex } from 'viem';

import { createLogger } from '../src/log.js';
import { createSponsor, SponsorError } from '../src/sponsor.js';
import { CHAIN_ID, ENTRY_POINT, FakeChain, memRedis, rpcOp, testConfig, testKey, KYC_VERIFIED } from './helpers.js';

const WALL = Date.UTC(2026, 11, 9, 8, 0, 0);
const CID = toHex(CHAIN_ID);

function setup(chainTime: bigint | null) {
  const key = testKey();
  const chain = new FakeChain(key);
  chain.chainTime = chainTime;
  const sponsor = createSponsor({ kyc: KYC_VERIFIED, config: testConfig(), key, chain, redis: memRedis(), log: createLogger(() => {}), now: () => WALL });
  return { sponsor, chain };
}

describe('the validity window follows chain time', () => {
  it('uses the latest block timestamp, not the host clock', async () => {
    const chainNow = BigInt(WALL / 1000) - 30n * 86_400n;
    const { sponsor } = setup(chainNow);
    const data = (await sponsor.sign([rpcOp(), ENTRY_POINT, CID, {}], 'ip')).paymasterData;
    expect(BigInt(slice(data, 0, 6))).toBe(chainNow + 600n);
    expect(BigInt(slice(data, 6, 12))).toBe(chainNow - 60n);
  });

  it('refuses when the chain time cannot be read', async () => {
    const { sponsor, chain } = setup(null);
    chain.failTime = true;
    await expect(sponsor.sign([rpcOp(), ENTRY_POINT, CID, {}], 'ip')).rejects.toBeInstanceOf(SponsorError);
  });
});

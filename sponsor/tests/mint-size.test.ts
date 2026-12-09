/**
 * Owner round 8 item 5: a member's STARK mint is sponsored like any other op, but its
 * callData carries a ~622 KB proof. The service admits callData over MAX_BYTES_FIELD only
 * when it is exactly execute(SPONSOR_MINT_CONTRACT, 0, mint(...)) (selector 0x0c8e0e23) and
 * the allow rules admit it, up to MAX_MINT_CALL_DATA_BYTES; the HTTP body may then reach
 * MAX_LARGE_BODY_BYTES for the two pm_ methods only. Test keys only.
 */
import { describe, expect, it } from 'vitest';
import { encodeFunctionData, toHex, type Hex } from 'viem';

import { encodeCreateAccount } from '../src/account-origin.js';
import { PQ_ACCOUNT_EXEC_ABI } from '../src/calldata-policy.js';
import { loadConfig } from '../src/config.js';
import { createLogger } from '../src/log.js';
import { createSponsor, SponsorError } from '../src/sponsor.js';
import { MAX_BYTES_FIELD, MAX_MINT_CALL_DATA_BYTES, parseRpcUserOp } from '../src/userop.js';
import { MAX_LARGE_BODY_BYTES } from '../src/server.js';
import { baseEnv, CHAIN_ID, creation, ENTRY_POINT, FakeChain, MEMBER_SBT, MINT_SELECTOR, memRedis, rpcOp, testKey } from './helpers.js';

const CID = toHex(CHAIN_ID);
const T0 = Date.UTC(2026, 11, 9, 8, 0, 0);
const OTHER = '0x3333333333333333333333333333333333333333';

function call(target: string, inner: Hex): Hex {
  return encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: 'execute', args: [target as Hex, 0n, inner] });
}
const proofSized = (n: number) => (MINT_SELECTOR + 'ab'.repeat(n)) as Hex;

function setup(env: Record<string, string> = {}) {
  const key = testKey();
  const chain = new FakeChain(key);
  const c = creation(4);
  const sender = chain.deploy(c);
  const config = loadConfig(baseEnv({ SPONSOR_MINT_CONTRACT: MEMBER_SBT, ...env }));
  const sponsor = createSponsor({ config, key, chain, redis: memRedis(), log: createLogger(() => undefined), now: () => T0 });
  const op = (callData: Hex) => rpcOp({ sender, factory: undefined, factoryData: undefined, nonce: '0x1', callData, callGasLimit: '0x30d40' });
  const ctx = { pqAccount: { factoryData: encodeCreateAccount(c) } };
  return { sponsor, op, ctx };
}

async function outcome(p: Promise<unknown>): Promise<string> {
  try {
    await p;
    return 'ok';
  } catch (e) {
    if (e instanceof SponsorError) return e.reason;
    throw e;
  }
}

describe('mint-sized callData', () => {
  it('pins the caps', () => {
    expect(MAX_BYTES_FIELD).toBe(16 * 1024);
    expect(MAX_MINT_CALL_DATA_BYTES).toBe(960 * 1024);
    expect(MAX_LARGE_BODY_BYTES).toBe(3 * 1024 * 1024);
  });

  it('parse accepts up to the mint cap only when asked', () => {
    const big = rpcOp({ callData: call(MEMBER_SBT, proofSized(622_038)) });
    expect(() => parseRpcUserOp(big)).toThrow(/too large/);
    expect(parseRpcUserOp(big, { maxCallData: MAX_MINT_CALL_DATA_BYTES }).callData.length).toBeGreaterThan(1_000_000);
    expect(() => parseRpcUserOp(rpcOp({ callData: call(MEMBER_SBT, proofSized(990_000)) }), { maxCallData: MAX_MINT_CALL_DATA_BYTES })).toThrow(/too large/);
  });

  it('sponsors a 622 KB mint to the configured mint contract', async () => {
    const { sponsor, op, ctx } = setup();
    expect(await outcome(sponsor.sign([op(call(MEMBER_SBT, proofSized(622_038))), ENTRY_POINT, CID, ctx], 'ip'))).toBe('ok');
  });

  it('refuses large callData to anything else, a large non-mint selector, or with no mint contract configured', async () => {
    const s = setup();
    expect(await outcome(s.sponsor.sign([s.op(call(OTHER, proofSized(50_000))), ENTRY_POINT, CID, s.ctx], 'ip'))).toBe('call_data_too_large');
    const notMint = ('0xdeadbeef' + 'ab'.repeat(50_000)) as Hex;
    expect(await outcome(s.sponsor.sign([s.op(call(MEMBER_SBT, notMint)), ENTRY_POINT, CID, s.ctx], 'ip'))).toBe('call_data_too_large');
    const n = setup({ SPONSOR_MINT_CONTRACT: '' });
    expect(await outcome(n.sponsor.sign([n.op(call(MEMBER_SBT, proofSized(50_000))), ENTRY_POINT, CID, n.ctx], 'ip'))).toBe('call_data_too_large');
    // small calls are unaffected
    expect(await outcome(s.sponsor.sign([s.op(call(MEMBER_SBT, MINT_SELECTOR)), ENTRY_POINT, CID, s.ctx], 'ip'))).toBe('ok');
  });
});

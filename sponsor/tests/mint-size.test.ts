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
import { MAX_BYTES_FIELD, MAX_INIT_CODE_BYTES, MAX_MINT_CALL_DATA_BYTES, MAX_SIGNATURE_BYTES, parseRpcUserOp, wholeOpBytes } from '../src/userop.js';
import { MAX_LARGE_BODY_BYTES } from '../src/server.js';
import { accountOf, baseEnv, CHAIN_ID, creation, ENTRY_POINT, FakeChain, MEMBER_SBT, MINT_SELECTOR, memRedis, rpcOp, testKey, KYC_VERIFIED } from './helpers.js';

const CID = toHex(CHAIN_ID);
const T0 = Date.UTC(2026, 11, 9, 8, 0, 0);
const OTHER = '0x3333333333333333333333333333333333333333';

function call(target: string, inner: Hex): Hex {
  return encodeFunctionData({ abi: PQ_ACCOUNT_EXEC_ABI, functionName: 'execute', args: [target as Hex, 0n, inner] });
}
/** A member mint to the setup's account (`to` is the first argument; the sponsor requires to == sender). */
const MINT_TO = `${MINT_SELECTOR}${accountOf(creation(4)).slice(2).toLowerCase().padStart(64, '0')}` as Hex;
const proofSized = (n: number) => (MINT_TO + 'ab'.repeat(Math.max(0, n - 32))) as Hex;

function setup(env: Record<string, string> = {}) {
  const key = testKey();
  const chain = new FakeChain(key);
  const c = creation(4);
  const sender = chain.deploy(c);
  const config = loadConfig(baseEnv({ SPONSOR_MINT_CONTRACT: MEMBER_SBT, ...env }));
  const sponsor = createSponsor({ kyc: KYC_VERIFIED, config, key, chain, redis: memRedis(), log: createLogger(() => undefined), now: () => T0 });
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
    expect(await outcome(s.sponsor.sign([s.op(call(MEMBER_SBT, MINT_TO)), ENTRY_POINT, CID, s.ctx], 'ip'))).toBe('ok');
  });
});

describe('whole-op shape (REVIEWER-C2 item 3)', () => {
  it('refuses callData that only decodes leniently (trailing bytes or a skewed offset)', async () => {
    const { sponsor, op, ctx } = setup();
    const good = call(MEMBER_SBT, MINT_TO);
    expect(await outcome(sponsor.sign([op(`${good}${'00'.repeat(32)}` as Hex), ENTRY_POINT, CID, ctx], 'ip'))).toBe('call_data_not_canonical');
    const skew = (good.slice(0, 2 + 8 + 64 * 2) + (0x80).toString(16).padStart(64, '0') + good.slice(2 + 8 + 64 * 3)) as Hex;
    expect(await outcome(sponsor.sign([op(skew), ENTRY_POINT, CID, ctx], 'ip'))).not.toBe('ok');
    const bigMint = call(MEMBER_SBT, proofSized(622_038));
    expect(await outcome(sponsor.sign([op(`${bigMint}${'00'.repeat(64)}` as Hex), ENTRY_POINT, CID, ctx], 'ip'))).toBe('call_data_not_canonical');
  });

  it('caps initCode at the chain bound and counts the whole op against the chain caps', async () => {
    expect(MAX_INIT_CODE_BYTES).toBe(4 * 1024);
    const c = creation(5);
    const { sponsor } = setup();
    const factoryData = (encodeCreateAccount(c) + '00'.repeat(4200)) as Hex;
    const r = await outcome(sponsor.sign([rpcOp({ sender: '0x' + '12'.repeat(20), factoryData }), ENTRY_POINT, CID], 'ip'));
    expect(r).toMatch(/init_code_too_large|invalid|too large/);
    // a mint whose WHOLE op (with the paymaster data and the largest signature) is over the
    // chain's 960 KiB cap is refused even though its callData alone is under it
    expect(wholeOpBytes({ initCode: 0, callData: 950 * 1024, paymasterAndData: 5325, signature: MAX_SIGNATURE_BYTES })).toBeGreaterThan(960 * 1024);
    const s2 = setup();
    expect(await outcome(s2.sponsor.sign([s2.op(call(MEMBER_SBT, proofSized(950 * 1024))), ENTRY_POINT, CID, s2.ctx], 'ip'))).toBe('op_over_chain_size_cap');
  });
});

